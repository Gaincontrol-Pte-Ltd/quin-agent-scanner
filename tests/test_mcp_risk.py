"""MCP risk findings (#120 item 5): capability signals from server and tool names, for configured and implemented servers.

The rules match whole words. The old substring table flagged write_email as file write, get_secret_word as credential
access, run_agent as code execution and open_nodes ("node") as code execution; on the quality corpus 13 of its 21
findings for implemented servers were wrong."""
from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from quin_scanner.cli import cli
from quin_scanner.models import MCPServer, ScanFinding
from quin_scanner.orchestrator import ScanOrchestrator, _extract_mcp_servers
from quin_scanner.scanners.mcp_scanner import classify_mcp_capabilities, implemented_mcp_risk_findings


@pytest.mark.parametrize("name,tools,expected", [
    ("filesystem", [], {"file_write": ["filesystem"]}),
    ("files", ["read_file", "edit_file", "move_file"], {"file_write": ["edit_file", "move_file"]}),
    ("ops", ["run_command", "runPython", "exec"], {"code_execution": ["run_command", "runPython", "exec"]}),
    ("web", ["fetch", "browser_navigate", "web_search"], {"internet_access": ["fetch", "browser_navigate", "web_search"]}),
    ("keys", ["list_secrets", "getApiKey", "secret-store"], {"credential_access": ["list_secrets", "getApiKey", "secret-store"]}),
    ("mcp-fetch", ["fetch"], {"internet_access": ["mcp-fetch", "fetch"]}),
    ("shell-files", ["bash", "write_file"], {"file_write": ["write_file"], "code_execution": ["shell-files", "bash"]}),
])
def test_capabilities_and_the_names_that_raised_them(name, tools, expected):
    assert classify_mcp_capabilities(name, tools) == expected


@pytest.mark.parametrize("name,tools", [
    ("Email Tools", ["write_email", "schedule_meeting"]),       # write, but not a file
    ("Echo Server", ["get_secret_word", "add"]),               # "secret" alone is not a credential store
    ("hosting", ["run_agent", "run_agent_manually"]),          # run, but not a command or code
    ("memory-server", ["open_nodes", "search_nodes"]),          # "node" inside a word; search is not internet access
    ("everything", ["trigger-url-elicitation", "get_profile"]),  # "url" with no action; "file" inside "profile"
    ("time", ["get_current_time"]),
])
def test_words_inside_other_words_or_without_an_object_raise_nothing(name, tools):
    assert classify_mcp_capabilities(name, tools) == {}


def _server(**kw) -> MCPServer:
    base = dict(name="ops", transport="unknown", source_file="srv/server.py", source="code", line=3, scope="production",
                tools=["run_command", "write_file"])
    return MCPServer(**{**base, **kw})


def test_implemented_findings_name_the_scope_and_tools_at_the_constructor_line():
    findings = implemented_mcp_risk_findings([_server(), _server(name="fake", scope="test", tools=["fetch"], line=9)])
    assert [(f.category, f.file_path, f.line_number, f.match_text) for f in findings] == [
        ("mcp_risk", "srv/server.py", 3, "Implemented MCP server 'ops' (production) has file write capability: write_file"),
        ("mcp_risk", "srv/server.py", 3, "Implemented MCP server 'ops' (production) has code execution capability: run_command"),
        ("mcp_risk", "srv/server.py", 9, "Implemented MCP server 'fake' (test) has internet access capability: fetch"),
    ]
    assert {(f.scanner_name, f.capability_tag, f.confidence) for f in findings} == {("MCPScanner", "tool-use", 0.85)}


def test_a_long_tool_list_is_shortened_and_configured_servers_are_left_to_the_scanner():
    tools = [f"edit_file_{i}" for i in range(7)]
    findings = implemented_mcp_risk_findings([_server(tools=tools), _server(source="config")])
    assert len(findings) == 1
    assert findings[0].match_text.endswith("edit_file_0, edit_file_1, edit_file_2, edit_file_3, edit_file_4 and 2 more")


def test_deduplication_keeps_every_mcp_finding_of_a_config_file():
    # config findings have no line: keyed on location alone, only the first server of each file survived
    def f(category, text, scanner="MCPScanner"):
        return ScanFinding(scanner_name=scanner, category=category, file_path=".mcp.json", line_number=None,
                           match_text=text, capability_tag="tool-use", confidence=0.95)
    findings = [f("mcp_server", "MCP server: a"), f("mcp_risk", "MCP server 'a' has file write capability"),
                f("mcp_server", "MCP server: b"), f("mcp_server", "MCP server: b")]
    kept = ScanOrchestrator._deduplicate(findings)
    assert sorted(x.match_text for x in kept) == [
        "MCP server 'a' has file write capability", "MCP server: a", "MCP server: b"]


def test_the_fallback_server_list_skips_risk_findings():
    risk = ScanFinding(scanner_name="MCPScanner", category="mcp_risk", file_path=".mcp.json", line_number=None,
                       match_text="MCP server 'a' has file write capability", capability_tag="tool-use", confidence=0.85)
    assert _extract_mcp_servers([risk]) == []


_SERVER = '''from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ops")

@mcp.tool()
def run_command(cmd: str) -> str:
    return cmd

@mcp.tool()
def write_email(to: str) -> None:
    pass
'''

_TEST_SERVER = '''from mcp.server.fastmcp import FastMCP

def test_fetching():
    m = FastMCP("fake")
    @m.tool()
    def fetch(url: str) -> str:
        return url
'''


def test_the_report_lists_risks_for_configured_and_implemented_servers(tmp_path):
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "filesystem": {"command": "npx"}, "fetch": {"command": "uvx"}, "notes": {"command": "notes"}}}))
    (tmp_path / "srv").mkdir()
    (tmp_path / "srv" / "server.py").write_text(_SERVER)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_server.py").write_text(_TEST_SERVER)
    out = tmp_path / "report.json"
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--no-llm", "--no-vuln-check", "-f", str(out)])
    assert res.exit_code == 0, res.output
    report = json.loads(out.read_text())
    mcp = sorted((a["category"], a["file_path"], a["match_text"]) for a in report["artifacts"]
                 if a["category"] in ("mcp_server", "mcp_risk"))
    assert mcp == [
        ("mcp_risk", ".mcp.json", "MCP server 'fetch' has internet access capability"),
        ("mcp_risk", ".mcp.json", "MCP server 'filesystem' has file write capability"),
        ("mcp_risk", "srv/server.py", "Implemented MCP server 'ops' (production) has code execution capability: run_command"),
        ("mcp_risk", "tests/test_server.py", "Implemented MCP server 'fake' (test) has internet access capability: fetch"),
        ("mcp_server", ".mcp.json", "MCP server: fetch (command: uvx)"),
        ("mcp_server", ".mcp.json", "MCP server: filesystem (command: npx)"),
        ("mcp_server", ".mcp.json", "MCP server: notes (command: notes)"),
    ]
    assert sorted(s["name"] for s in report["mcp_servers"]) == ["fake", "fetch", "filesystem", "notes", "ops"]
    assert sum(1 for i in report["inventory"] if i["category"] == "mcp_risk") == 4
