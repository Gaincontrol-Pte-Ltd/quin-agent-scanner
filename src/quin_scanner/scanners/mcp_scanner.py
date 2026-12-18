from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any

from quin_scanner.file_index import FileIndex
from quin_scanner.inventory.evidence import ToolSite
from quin_scanner.inventory.mcp_sites import CODE_SUFFIXES, LooseTool, McpServerSite, mcp_sites
from quin_scanner.inventory.scope import scope_of
from quin_scanner.models import MCPServer, ScanFinding
from quin_scanner.repo_accessor import RepoAccessor
from quin_scanner.scanners.base import BaseScanner

# Known MCP config file locations
_MCP_CONFIG_GLOBS = [
    "**/.mcp.json",
    "**/mcp.json",
    "**/.cursor/mcp.json",
    "**/.cursor/settings.json",
    "**/.claude/settings.json",
    "**/claude_desktop_config.json",
    "**/.config/claude/claude_desktop_config.json",
    "**/cline_mcp_settings.json",
    "**/.roo/mcp.json",
    "**/.vscode/mcp.json",
]

# Capability signals read from a server's name and its tool names (#120). Each identifier (the server name, or one tool
# name) is split into lowercase words (snake_case, kebab-case, camelCase, dots), and a signal fires when the identifier
# has one of its ``words``, or a word from both sides of one of its ``pairs`` (an action and what it acts on).
# Whole words, not substrings: substrings matched "node" in open_nodes, "file" in profile and "run" in run_agent.
_CAPABILITY_RULES: dict[str, dict[str, Any]] = {
    "internet_access": {
        "words": {"fetch", "http", "https", "browse", "browser", "browsing", "crawl", "crawler",
                  "scrape", "scraper", "download", "webpage", "website", "curl", "wget", "puppeteer", "playwright",
                  "selenium", "websearch", "webfetch"},
        "pairs": [({"web", "internet", "online"}, {"search", "page", "pages", "request", "content", "access"}),
                  ({"navigate", "open", "visit", "get", "read", "load"}, {"page", "url", "urls", "site", "tab"})],
    },
    "file_write": {
        "words": {"filesystem", "mkdir", "rmdir"},
        "pairs": [({"write", "edit", "delete", "remove", "move", "rename", "create", "append", "save", "upload",
                    "overwrite", "patch", "copy"}, {"file", "files", "directory", "directories", "dir", "folder", "path"})],
    },
    "code_execution": {
        "words": {"exec", "eval", "shell", "bash", "zsh", "powershell", "terminal", "repl", "subprocess", "interpreter"},
        "pairs": [({"run", "execute", "exec"}, {"command", "commands", "cmd", "code", "script", "scripts", "python",
                                                "javascript", "js", "process", "program", "notebook", "cell"})],
    },
    "credential_access": {
        "words": {"vault", "keychain", "keyring", "credential", "credentials", "password", "passwords", "1password",
                  "bitwarden", "lastpass", "secrets"},
        "pairs": [({"secret"}, {"manager", "store", "value", "key", "keys"}),
                  ({"api", "access", "private", "ssh"}, {"key", "keys", "token", "tokens"})],
    },
}


def _words(identifier: str) -> set[str]:
    """The lowercase words of a name: ``editFile`` / ``edit-file`` / ``edit_file`` → {edit, file}."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", identifier)
    return {w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w}


def classify_mcp_capabilities(server_name: str, tools: list[str]) -> dict[str, list[str]]:
    """The capability signals of an MCP server, each with the identifiers (server name or tool names) that raised it,
    in rule order. A signal raised only by the server name lists the name."""
    found: dict[str, list[str]] = {}
    for identifier in [server_name, *tools]:
        words = _words(identifier)
        for signal, rule in _CAPABILITY_RULES.items():
            if words & rule["words"] or any(words & a and words & b for a, b in rule["pairs"]):
                hits = found.setdefault(signal, [])
                if identifier not in hits:
                    hits.append(identifier)
    return {signal: found[signal] for signal in _CAPABILITY_RULES if signal in found}


def infer_transport(server_cfg: dict) -> str:
    """The transport of one MCP server entry, read from its configuration: ``stdio``, ``http``, ``sse`` or ``unknown``.

    An explicit ``type`` (or ``transport``) wins; otherwise a ``command`` means a local process (stdio) and a ``url`` means a
    remote one (``sse`` when the address ends in ``/sse``, else streamable ``http``)."""
    declared = server_cfg.get("type") or server_cfg.get("transport")
    if isinstance(declared, dict):
        declared = declared.get("type")
    declared = str(declared or "").strip().lower().replace("_", "-")
    if declared == "stdio":
        return "stdio"
    if declared == "sse":
        return "sse"
    if declared in ("http", "streamable-http", "streamablehttp"):
        return "http"
    if server_cfg.get("command"):
        return "stdio"
    url = str(server_cfg.get("url") or server_cfg.get("serverUrl") or server_cfg.get("httpUrl") or "").strip()
    if url:
        return "sse" if url.split("?")[0].rstrip("/").endswith("/sse") else "http"
    return "unknown"


def _servers_in(raw: str) -> dict:
    """The ``mcpServers`` (Claude Desktop, Cursor, ...) or ``servers`` (VS Code) mapping of an MCP config file, or {}."""
    try:
        data = json.loads(raw)
    except Exception:
        return {}
    servers = (data.get("mcpServers") or data.get("servers") or {}) if isinstance(data, dict) else {}
    return servers if isinstance(servers, dict) else {}


def discover_mcp_servers(accessor: RepoAccessor, file_index: FileIndex) -> list[MCPServer]:
    """The MCP servers declared in the repository's config files, with the name (the key of the entry) and the transport read from
    the configuration itself. The orchestrator used to derive both from the scanner's finding text, which never contains the
    transport and put a script path in the name: 0 of 6 servers in ten real repositories had the right transport."""
    paths: set[str] = set()
    for glob in _MCP_CONFIG_GLOBS:
        paths.update(file_index.files_matching(glob))
    found: list[MCPServer] = []
    for path in sorted(paths):
        try:
            raw = accessor.read_file(path)
        except Exception:
            continue
        for name, cfg in _servers_in(raw).items():
            if isinstance(cfg, dict):
                found.append(MCPServer(name=str(name), transport=infer_transport(cfg), source_file=path))
    return found


# Cheap text filter before parsing: every server file and every file that registers tools on one contains one of these.
_CODE_MARKERS = ("mcp", "MCP", "modelcontextprotocol", ".tool")
_MANIFESTS = {"python": ("pyproject.toml", "package.json"), "typescript": ("package.json", "pyproject.toml"),
              "javascript": ("package.json", "pyproject.toml")}


def _manifest_name(accessor: RepoAccessor, path: str) -> str | None:
    """The package name declared by a ``pyproject.toml`` (``[project]`` or ``[tool.poetry]``) or ``package.json``."""
    try:
        raw = accessor.read_file(path)
    except Exception:
        return None
    try:
        if path.endswith(".json"):
            data = json.loads(raw)
            name = data.get("name") if isinstance(data, dict) else None
        else:
            import tomllib
            data = tomllib.loads(raw)
            name = (data.get("project") or {}).get("name") or ((data.get("tool") or {}).get("poetry") or {}).get("name")
    except Exception:
        return None
    return name.strip() if isinstance(name, str) and name.strip() else None


def _fallback_name(accessor: RepoAccessor, files: set[str], site: McpServerSite) -> str:
    """For a server without a literal name: the nearest package name, else its directory name (file stem at the root)."""
    parts = PurePosixPath(site.file_path).parts[:-1]
    for depth in range(len(parts), -1, -1):
        directory = "/".join(parts[:depth])
        for manifest in _MANIFESTS[site.language]:
            candidate = f"{directory}/{manifest}" if directory else manifest
            if candidate in files:
                name = _manifest_name(accessor, candidate)
                if name:
                    return name
    return parts[-1] if parts else PurePosixPath(site.file_path).stem


def _family(language: str) -> str:
    return "python" if language == "python" else "js"


def _link_loose(tool: LooseTool, servers: list[McpServerSite]) -> McpServerSite | None:
    """The server a tool registered on another file's server belongs to: same variable name and language family, and
    the same scope when one qualifies (a production tool file is not linked to a server built in a test), in the
    nearest directory (most shared leading directories). Never repository-wide unless the server is at the root; a tie
    leaves the tool unlinked."""
    scope = scope_of(tool.file_path)
    same_scope = [s for s in servers if scope_of(s.file_path) == scope]
    return _nearest_server(tool, same_scope) or _nearest_server(tool, servers)


def _nearest_server(tool: LooseTool, servers: list[McpServerSite]) -> McpServerSite | None:
    here = PurePosixPath(tool.file_path).parts[:-1]
    ranked: list[tuple[int, McpServerSite]] = []
    for server in servers:
        if server.var != tool.receiver or _family(server.language) != _family(tool.language):
            continue
        there = PurePosixPath(server.file_path).parts[:-1]
        shared = 0
        for a, b in zip(here, there):
            if a != b:
                break
            shared += 1
        if shared or not there:
            ranked.append((shared, server))
    if not ranked:
        return None
    best = max(shared for shared, _ in ranked)
    nearest = [server for shared, server in ranked if shared == best]
    return nearest[0] if len(nearest) == 1 else None


def discover_implemented_mcp_servers(
    accessor: RepoAccessor, file_index: FileIndex,
) -> tuple[list[MCPServer], list[ToolSite]]:
    """The MCP servers the repository implements (``source: code``) and their tools as tool definition sites.

    Test and example code is included and tagged by ``scope``. Output is sorted, so it does not depend on file order.
    """
    sites: list[McpServerSite] = []
    loose: list[LooseTool] = []
    for path in sorted(file_index.all_files()):
        if PurePosixPath(path).suffix.lower() not in CODE_SUFFIXES:
            continue
        try:
            text = accessor.read_file(path)
        except Exception:
            continue
        if not any(marker in text for marker in _CODE_MARKERS):
            continue
        try:
            found, unlinked = mcp_sites(text, path)
        except Exception:
            continue   # one unparseable file never costs the rest
        sites.extend(found)
        loose.extend(unlinked)
    files = set(file_index.all_files())
    servers, server_of = _group_servers(accessor, files, sites)
    # A tool is defined where it is registered: in the server's file, or in the file of a linked loose tool.
    tool_sites = [
        ToolSite(name=t.name, kind="mcp", file_path=site.file_path, line=t.line, server=server_of[id(site)])
        for site in sites for t in site.tools
    ]
    for tool in loose:
        linked = _link_loose(tool, sites)
        if linked is not None:
            server = server_of[id(linked)]
            server.tools = sorted(set(server.tools) | {tool.name})
            tool_sites.append(ToolSite(name=tool.name, kind="mcp", file_path=tool.file_path, line=tool.line, server=server))
    return servers, tool_sites


def _group_servers(
    accessor: RepoAccessor, files: set[str], sites: list[McpServerSite],
) -> tuple[list[MCPServer], dict[int, MCPServer]]:
    """One entry per literal server name, file, scope, language and SDK (#121): a test file that builds the same server in each
    test case lists it once, with every constructor line in ``lines``, the union of the tools, and the transport the
    constructions agree on (else ``unknown``). Returns the sorted servers and, for each site (by ``id``), its entry."""
    groups: dict[tuple[str, str, str, str, str, int | None], list[McpServerSite]] = {}
    for site in sites:
        name = site.name or _fallback_name(accessor, files, site)
        # Only a literal name says two constructions are the same server. Unnamed ones (the name falls back to the
        # package or directory) stay separate: two factories in one file are usually two different servers.
        apart = None if site.name else (site.line or 0)
        key = (name, site.file_path, scope_of(site.file_path), site.language, site.sdk, apart)
        groups.setdefault(key, []).append(site)
    servers: list[MCPServer] = []
    server_of: dict[int, MCPServer] = {}
    for (name, path, scope, language, sdk, _apart), members in groups.items():
        lines = sorted({s.line for s in members if s.line is not None})
        transports = {s.transport for s in members}
        server = MCPServer(
            name=name, transport=transports.pop() if len(transports) == 1 else "unknown", source_file=path,
            source="code", line=lines[0] if lines else None, scope=scope, language=language, sdk=sdk,
            tools=sorted({t.name for s in members for t in s.tools}), lines=lines if len(lines) > 1 else [],
        )
        servers.append(server)
        for site in members:
            server_of[id(site)] = server
    servers.sort(key=lambda s: (s.source_file, s.line or 0, s.name, s.sdk))
    return servers, server_of


def implemented_mcp_risk_findings(servers: list[MCPServer]) -> list[ScanFinding]:
    """One ``mcp_risk`` finding per capability signal of each MCP server the repository implements (``source: code``),
    at the server's constructor line. The text names the scope (production, test or example) and the tools that raised
    the signal, so a test server's findings can be told apart and checked."""
    findings: list[ScanFinding] = []
    for server in servers:
        if server.source != "code":
            continue
        for signal, hits in classify_mcp_capabilities(server.name, server.tools).items():
            shown = ", ".join(hits[:5]) + (f" and {len(hits) - 5} more" if len(hits) > 5 else "")
            findings.append(ScanFinding(
                scanner_name="MCPScanner",
                category="mcp_risk",
                file_path=server.source_file,
                line_number=server.line,
                match_text=(f"Implemented MCP server '{server.name}' ({server.scope or 'production'}) has "
                            f"{signal.replace('_', ' ')} capability: {shown}")[:300],
                capability_tag="tool-use",
                confidence=0.85,
            ))
    return findings


class MCPScanner(BaseScanner):
    """Detects MCP (Model Context Protocol) server configurations."""

    def name(self) -> str:
        return "MCPScanner"

    def scan(self, accessor: RepoAccessor, file_index: FileIndex) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        mcp_paths: set[str] = set()
        for glob in _MCP_CONFIG_GLOBS:
            mcp_paths.update(file_index.files_matching(glob))

        for path in sorted(mcp_paths):
            findings.extend(self._scan_mcp_config(accessor, path))
        return findings

    def _scan_mcp_config(self, accessor: RepoAccessor, path: str) -> list[ScanFinding]:
        findings = []
        try:
            raw = accessor.read_file(path)
        except Exception:
            return findings

        # MCP configs have a "mcpServers" key (Claude Desktop format)
        # or "servers" key (other formats)
        servers = _servers_in(raw)

        for server_name, server_cfg in servers.items():
            if not isinstance(server_cfg, dict):
                continue

            tools = server_cfg.get("tools", []) or []
            if isinstance(tools, dict):
                tools = list(tools.keys())
            if not isinstance(tools, list):
                tools = []

            risk_signals = classify_mcp_capabilities(str(server_name), [str(t) for t in tools])
            capability_tag = "tool-use"

            # Build match text summary
            cmd = server_cfg.get("command", "")
            args = server_cfg.get("args", [])
            match_text = f"MCP server: {server_name}"
            if cmd:
                match_text += f" (command: {cmd})"
            if args:
                match_text += f" args: {' '.join(str(a) for a in args[:5])}"

            findings.append(ScanFinding(
                scanner_name=self.name(),
                category="mcp_server",
                file_path=path,
                line_number=None,
                match_text=match_text[:300],
                capability_tag=capability_tag,
                confidence=0.95,
            ))

            # Add a finding per high-risk signal for visibility
            for signal in risk_signals:
                findings.append(ScanFinding(
                    scanner_name=self.name(),
                    category="mcp_risk",
                    file_path=path,
                    line_number=None,
                    match_text=f"MCP server '{server_name}' has {signal.replace('_', ' ')} capability",
                    capability_tag="tool-use",
                    confidence=0.85,
                ))

        return findings
