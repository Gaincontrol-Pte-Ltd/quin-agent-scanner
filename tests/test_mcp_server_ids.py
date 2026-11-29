"""Stable IDs for MCP servers and the server of each implemented MCP tool (#122); same-named implemented servers in one
file are one entry (#121); the HTML MCP table has a scope filter."""
from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import replace

import pytest
from click.testing import CliRunner

from quin_scanner.cli import cli
from quin_scanner.cyclonedx import build_bom
from quin_scanner.file_index import FileIndex
from quin_scanner.inventory import ToolSite, assign_mcp_server_ids, resolve_inventory
from quin_scanner.models import MCPServer, ScanReport, ToolUsage
from quin_scanner.report import ReportGenerator
from quin_scanner.repo_accessor import LocalRepoAccessor
from quin_scanner.scanners.mcp_scanner import discover_implemented_mcp_servers
from tests.cyclonedx_support import bom_errors

TS_IMPORT = 'import { McpServer } from "@modelcontextprotocol/server";\n'
STDIO_IMPORT = 'import { StdioServerTransport } from "@modelcontextprotocol/server/stdio.js";\n'


def _code(name, path, line, **fields):
    return MCPServer(name=name, source_file=path, source="code", line=line, language="python", sdk="mcp", **fields)


def _ids(servers):
    assign_mcp_server_ids(servers)
    return [s.id for s in servers]


def _write(root, files):
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")


def _discover(tmp_path, files):
    _write(tmp_path, files)
    accessor = LocalRepoAccessor(tmp_path)
    index = FileIndex(accessor)
    index.build()
    return discover_implemented_mcp_servers(accessor, index)


# ── IDs ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_unique_name_is_mcp_name():
    assert _ids([MCPServer(name="docs", source_file=".mcp.json"), _code("git", "src/git/server.py", 515)]) == [
        "mcp:docs", "mcp:git",
    ]


def test_a_name_in_several_files_carries_the_path():
    servers = [_code("s", "b/test.ts", 3), _code("s", "a/test.ts", 9), _code("other", "a/test.ts", 1)]
    assert _ids(servers) == ["mcp:s@b/test.ts", "mcp:s@a/test.ts", "mcp:other"]


def test_a_name_twice_in_one_file_is_numbered_by_line():
    servers = [_code("s", "t.py", 30), _code("s", "t.py", 10), _code("s", "u.py", 5)]
    assert _ids(servers) == ["mcp:s@t.py#2", "mcp:s@t.py#1", "mcp:s@u.py"]


def test_same_line_is_numbered_by_source_then_transport():
    servers = [_code("s", "t.py", 4, transport="stdio"), _code("s", "t.py", 4, transport="http")]
    assert _ids(servers) == ["mcp:s@t.py#2", "mcp:s@t.py#1"]


def test_config_and_code_servers_share_the_namespace():
    servers = [MCPServer(name="fs", transport="stdio", source_file=".mcp.json"),
               MCPServer(name="fs", transport="stdio", source_file=".vscode/mcp.json"),
               _code("fs", "src/fs/server.py", 12), _code("git", "src/git/server.py", 3)]
    assert _ids(servers) == ["mcp:fs@.mcp.json", "mcp:fs@.vscode/mcp.json", "mcp:fs@src/fs/server.py", "mcp:git"]


def test_ids_contain_no_line_number_unless_numbered():
    servers = [_code("a", "x.py", 42), _code("b", "x.py", 7), _code("b", "y.py", 8)]
    for server_id in _ids(servers):
        assert "42" not in server_id and "#" not in server_id and ":7" not in server_id


def test_names_that_would_repeat_an_id_stay_unique():
    # A name containing "@" is not escaped, so it can spell another entry's ID; the second gets a counter.
    servers = [_code("a@x.py", "y.py", 1), _code("a", "x.py", 1), _code("a", "z.py", 1)]
    ids = _ids(servers)
    assert len(set(ids)) == 3
    assert sorted(ids) == ["mcp:a@x.py", "mcp:a@x.py#2", "mcp:a@z.py"]


def test_ids_do_not_depend_on_input_order():
    base = [MCPServer(name="s", source_file=".mcp.json"), _code("s", "t.py", 30), _code("s", "t.py", 10),
            _code("s", "u.py", 1), _code("x", "t.py", 2)]
    expected = None
    for order in itertools.permutations(range(len(base))):
        servers = [replace(base[i]) for i in order]
        assign_mcp_server_ids(servers)
        got = sorted((s.source_file, s.line or 0, s.id) for s in servers)
        expected = expected or got
        assert got == expected
    assert [i for _, _, i in expected] == ["mcp:s@.mcp.json", "mcp:x", "mcp:s@t.py#1", "mcp:s@t.py#2", "mcp:s@u.py"]


def test_id_serialised_for_both_sources_and_absent_when_unset():
    assert MCPServer(name="c", id="mcp:c").to_dict()["id"] == "mcp:c"
    assert _code("i", "i.py", 1, id="mcp:i").to_dict()["id"] == "mcp:i"
    assert "id" not in MCPServer(name="c").to_dict()


# ── server_id ────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_tool_links_to_the_id_of_its_server():
    server = _code("demo", "srv.py", 2)
    assign_mcp_server_ids([server])
    inventory = resolve_inventory([], [ToolSite(name="search", kind="mcp", file_path="srv.py", line=4, server=server),
                                       ToolSite(name="plain", kind="@tool", file_path="tools.py", line=1)])
    by_name = {t.tool_name: t for t in inventory.tools}
    assert by_name["search"].server_id == "mcp:demo"
    assert by_name["search"].to_dict()["server_id"] == "mcp:demo"
    assert by_name["plain"].server_id is None and "server_id" not in by_name["plain"].to_dict()


def test_a_tool_registered_on_two_servers_in_one_file_has_no_server_id():
    a, b = _code("a", "srv.py", 2), _code("b", "srv.py", 3)
    assign_mcp_server_ids([a, b])
    inventory = resolve_inventory([], [ToolSite(name="t", kind="mcp", file_path="srv.py", line=4, server=a),
                                       ToolSite(name="t", kind="mcp", file_path="srv.py", line=5, server=b)])
    assert [t.server_id for t in inventory.tools] == [None]


def test_discovery_links_tools_in_other_files_to_the_grouped_server(tmp_path):
    servers, tool_sites = _discover(tmp_path, {
        "src/everything/server/index.ts": TS_IMPORT + 'const server = new McpServer({ name: "everything" });\n'
                                          'registerEcho(server);\n',
        "src/everything/tools/echo.ts": TS_IMPORT + 'export const registerEcho = (server: McpServer) => '
                                        'server.registerTool("echo", {}, async () => ({ content: [] }));\n',
    })
    assign_mcp_server_ids(servers)
    inventory = resolve_inventory([], tool_sites)
    assert [(t.tool_name, t.source_file, t.server_id) for t in inventory.tools] == [
        ("echo", "src/everything/tools/echo.ts", "mcp:everything"),
    ]


# ── Grouping (#121) ──────────────────────────────────────────────────────────────────────────────────────────────────

TEST_FILE = TS_IMPORT + STDIO_IMPORT + (
    'it("a", async () => {\n  const server = new McpServer({ name: "s", version: "1" });\n'
    '  server.registerTool("b_tool", {}, async () => ({ content: [] }));\n'
    '  await server.connect(new StdioServerTransport());\n});\n'
    'it("b", async () => {\n  const server = new McpServer({ name: "s", version: "1" });\n'
    '  server.registerTool("a_tool", {}, async () => ({ content: [] }));\n'
    '  server.registerTool("b_tool", {}, async () => ({ content: [] }));\n'
    '  await server.connect(new StdioServerTransport());\n});\n'
    'it("c", async () => {\n  const server = new McpServer({ name: "s", version: "1" });\n'
    '  await server.connect(new StdioServerTransport());\n});\n'
)


def test_same_named_servers_in_one_file_are_one_entry(tmp_path):
    servers, tool_sites = _discover(tmp_path, {"src/__tests__/a.test.ts": TEST_FILE})
    (server,) = servers
    assert (server.name, server.scope, server.line, server.lines) == ("s", "test", 4, [4, 9, 15])
    assert server.tools == ["a_tool", "b_tool"]
    assert server.transport == "stdio"
    data = server.to_dict()
    assert data["line"] == 4 and data["lines"] == [4, 9, 15]
    # Every registration is still evidence, and all of them point at the one entry.
    assert {id(s.server) for s in tool_sites} == {id(server)}


def test_unnamed_servers_in_one_file_are_not_merged(tmp_path):
    # Without a literal name the entry falls back to the package name; two such factories are usually two servers.
    source = (
        "from mcp.server.fastmcp import FastMCP\n"
        "def make_calc(name):\n    return FastMCP(name)\n"
        "def make_greet(name):\n    return FastMCP(name)\n"
    )
    servers, _ = _discover(tmp_path, {"pyproject.toml": '[project]\nname = "pkg"\n', "src/pkg/servers.py": source})
    assert [(s.name, s.line, s.lines) for s in servers] == [("pkg", 3, []), ("pkg", 5, [])]
    assign_mcp_server_ids(servers)
    assert [s.id for s in servers] == ["mcp:pkg@src/pkg/servers.py#1", "mcp:pkg@src/pkg/servers.py#2"]


def test_one_constructor_has_no_lines(tmp_path):
    (server,), _ = _discover(tmp_path, {"srv.ts": TS_IMPORT + 'const server = new McpServer({ name: "one" });\n'})
    assert server.lines == [] and "lines" not in server.to_dict()


def test_transport_is_unknown_when_the_constructions_disagree(tmp_path):
    body = TS_IMPORT + STDIO_IMPORT + (
        'function a() {\n  const server = new McpServer({ name: "s" });\n'
        '  server.connect(new StdioServerTransport());\n}\n'
        'function b() {\n  const server = new McpServer({ name: "s" });\n}\n'
    )
    (server,), _ = _discover(tmp_path, {"srv.ts": body})
    assert server.lines == [4, 8] and server.transport == "unknown"


def test_different_files_scopes_and_names_are_not_merged(tmp_path):
    one = TS_IMPORT + 'const server = new McpServer({ name: "s" });\n'
    servers, _ = _discover(tmp_path, {
        "src/__tests__/a.test.ts": one, "src/__tests__/b.test.ts": one, "examples/demo.ts": one,
        "src/server.ts": one + 'const other = new McpServer({ name: "t" });\n',
    })
    assert sorted((s.source_file, s.name, s.scope) for s in servers) == [
        ("examples/demo.ts", "s", "example"), ("src/__tests__/a.test.ts", "s", "test"),
        ("src/__tests__/b.test.ts", "s", "test"), ("src/server.ts", "s", "production"), ("src/server.ts", "t", "production"),
    ]
    assign_mcp_server_ids(servers)
    assert sorted(s.id for s in servers) == [
        "mcp:s@examples/demo.ts", "mcp:s@src/__tests__/a.test.ts", "mcp:s@src/__tests__/b.test.ts",
        "mcp:s@src/server.ts", "mcp:t",
    ]


def test_different_sdks_in_one_file_stay_apart_and_are_numbered(tmp_path):
    servers, _ = _discover(tmp_path, {"srv.py": "from fastmcp import FastMCP as A\nfrom mcp.server.fastmcp import FastMCP as B\n"
                                                "a = A('s')\nb = B('s')\n"})
    assert sorted((s.sdk, s.line) for s in servers) == [("fastmcp", 3), ("mcp", 4)]
    assign_mcp_server_ids(servers)
    assert sorted((s.line, s.id) for s in servers) == [(3, "mcp:s@srv.py#1"), (4, "mcp:s@srv.py#2")]


# ── End to end ───────────────────────────────────────────────────────────────────────────────────────────────────────

REPO = {
    ".mcp.json": '{"mcpServers": {"s": {"command": "npx"}, "docs": {"type": "http", "url": "https://x.example/mcp"}}}',
    "src/server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('demo')\n@mcp.tool()\ndef search(q): ...\n",
    "src/__tests__/a.test.ts": TEST_FILE,
    "src/__tests__/b.test.ts": TS_IMPORT + 'const server = new McpServer({ name: "s" });\n'
                               'server.registerTool("c_tool", {}, async () => ({ content: [] }));\n',
}


def _scan(tmp_path, fmt="json") -> str:
    repo = tmp_path / "repo"
    _write(repo, REPO)
    out = tmp_path / f"report.{fmt}"
    result = CliRunner().invoke(cli, ["scan", str(repo), "--no-llm", "--no-vuln-check", "-o", fmt, "-f", str(out)])
    assert result.exit_code == 0, result.output
    return out.read_text(encoding="utf-8")


def test_cli_report_ids_grouping_and_links(tmp_path):
    report = json.loads(_scan(tmp_path))
    servers = {s["id"]: s for s in report["mcp_servers"]}
    assert sorted(servers) == [
        "mcp:demo", "mcp:docs", "mcp:s@.mcp.json", "mcp:s@src/__tests__/a.test.ts", "mcp:s@src/__tests__/b.test.ts",
    ]
    assert servers["mcp:s@src/__tests__/a.test.ts"]["lines"] == [4, 9, 15]
    assert "lines" not in servers["mcp:s@src/__tests__/b.test.ts"]
    links = sorted((t["tool_name"], t.get("server_id")) for t in report["tool_usages"] if t["tool_type"] == "mcp_tool")
    assert links == [("a_tool", "mcp:s@src/__tests__/a.test.ts"), ("b_tool", "mcp:s@src/__tests__/a.test.ts"),
                     ("c_tool", "mcp:s@src/__tests__/b.test.ts"), ("search", "mcp:demo")]
    # Test servers are listed but do not count towards MCP risk (#116).
    from tests.test_report_schema import _validate_report
    _validate_report(report)


def test_cli_ids_do_not_depend_on_the_hash_seed(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, REPO)
    outputs = set()
    for seed in ("0", "7", "123"):
        out = tmp_path / f"r{seed}.json"
        env = {**os.environ, "PYTHONHASHSEED": seed, "NO_COLOR": "1"}
        subprocess.run([sys.executable, "-c", "from quin_scanner.cli import cli; cli()", "scan", str(repo), "--no-llm",
                        "--no-vuln-check", "-o", "json", "-f", str(out)], env=env, check=True, capture_output=True)
        report = json.loads(out.read_text(encoding="utf-8"))
        outputs.add(json.dumps([report["mcp_servers"], report["tool_usages"]], sort_keys=True))
    assert len(outputs) == 1


def test_cli_bom_uses_server_ids_and_links_tools(tmp_path):
    bom = json.loads(_scan(tmp_path, "cyclonedx"))
    assert bom_errors(bom) == []
    services = {s["bom-ref"] for s in bom["services"]}
    assert services == {
        "mcp:demo", "mcp:docs", "mcp:s@.mcp.json", "mcp:s@src/__tests__/a.test.ts", "mcp:s@src/__tests__/b.test.ts",
    }
    refs = [c["bom-ref"] for c in bom.get("components", [])] + [s["bom-ref"] for s in bom["services"]] + ["repo"]
    assert len(refs) == len(set(refs))
    deps = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    assert all(target in refs for targets in deps.values() for target in targets)
    assert deps["mcp:s@src/__tests__/a.test.ts"] == ["tool:a_tool", "tool:b_tool"]
    assert deps["mcp:demo"] == ["tool:search"]
    assert deps["mcp:docs"] == []
    grouped = next(s for s in bom["services"] if s["bom-ref"] == "mcp:s@src/__tests__/a.test.ts")
    props = {p["name"]: p["value"] for p in grouped["properties"]}
    assert props["quin:line"] == "4" and props["quin:lines"] == "4,9,15"


def test_bom_service_refs_fall_back_to_the_name_and_stay_unique():
    report = ScanReport(repo_path=".", scan_timestamp="2026-11-29T00:00:00+00:00", is_ai_application=True,
                        confidence=1.0, capability_tags=[], artifacts=[])
    report.mcp_servers = [MCPServer(name="a"), MCPServer(name="a", source_file="x"), MCPServer(name="b", id="mcp:b")]
    report.tool_usages = [ToolUsage(tool_name="t", id="tool:t", tool_type="mcp_tool", server_id="mcp:b")]
    bom = build_bom(report)
    assert bom_errors(bom) == []
    assert sorted(s["bom-ref"] for s in bom["services"]) == ["mcp:a", "mcp:a#2", "mcp:b"]
    assert {"ref": "mcp:b", "dependsOn": ["tool:t"]} in bom["dependencies"]


# ── Schema ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_new_fields_validate_and_are_documented():
    from tests.test_report_schema import REPORT_SCHEMA, _rich_report, _undocumented, _validate_report

    report = _rich_report()
    report.mcp_servers = [_code("s", "t.ts", 4, lines=[4, 9], id="mcp:s"), MCPServer(name="c", id="mcp:c")]
    report.tool_usages = [ToolUsage(tool_name="t", tool_type="mcp_tool", id="tool:t", server_id="mcp:s")]
    data = report.to_dict()
    _validate_report(data)
    assert _undocumented(data, REPORT_SCHEMA, REPORT_SCHEMA) == []


def test_a_1_0_report_without_the_new_fields_still_validates():
    from tests.test_report_schema import _rich_report, _validate_report

    data = _rich_report().to_dict()
    data["schema_version"] = "1.0"
    data["mcp_servers"] = [{"name": "n", "transport": "stdio", "source_file": "mcp.json"}]
    data["tool_usages"] = [{"tool_name": "t", "tool_type": "mcp_tool", "service_category": "", "source_file": "a.py",
                            "line_number": 1}]
    _validate_report(data)


# ── HTML ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _html_report() -> ScanReport:
    report = ScanReport(repo_path=".", scan_timestamp="2026-11-29T00:00:00+00:00", is_ai_application=True,
                        confidence=1.0, capability_tags=[], artifacts=[])
    report.mcp_servers = [
        MCPServer(name="cfg", transport="stdio", source_file=".mcp.json", id="mcp:cfg"),
        MCPServer(name="<img src=x onerror=1>", source_file="src/__tests__/a.test.ts", source="code", line=4,
                  lines=[4, 9, 15], scope="test", language="typescript", sdk="@modelcontextprotocol/server", id="mcp:x"),
        MCPServer(name="ex", source_file="examples/e.py", source="code", line=2, scope="example", language="python",
                  sdk="mcp", id="mcp:ex"),
    ]
    report.tool_usages = [ToolUsage(tool_name="t", tool_type="mcp_tool", source_file="src/srv.py", line_number=3,
                                    id="tool:t", scope="production")]
    return report


def test_html_mcp_table_has_a_scope_filter_and_escapes():
    html = ReportGenerator.to_html(_html_report())
    assert 'id="mcp-scope-filter"' in html and "data-mcp-scope" in html
    assert 'aria-label="Filter MCP servers and tools by scope"' in html
    assert "<img src=x onerror=1>" not in html


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_html_mcp_scope_filter_behaviour_in_node():
    html = ReportGenerator.to_html(_html_report())
    data = re.search(r"window\.__REPORT_DATA__ = (.*?);\n</script>", html, re.S).group(1)

    def grab(pattern):
        return re.search(pattern, html, re.S).group(0)

    src = "\n".join([
        grab(r"function esc\(s\)\{.*?\n  \}"),
        grab(r"function truncPath\(p,n\)\{.*?\n  \}"),
        grab(r"function TableEngine\(.*?(?=\n  /\* Tab panels)"),
        grab(r"\(function renderToolsMcp\(\)\{.*?\n  \}\)\(\);"),
    ])
    stub = """
var els = {};
function mk() { return {innerHTML: "", _h: null, addEventListener: function (t, f) { this._h = f; },
  contains: function () { return true; }, querySelectorAll: function () { return []; },
  querySelector: function () { return null; }}; }
function $(id) { return els[id] || (els[id] = mk()); }
var D = """ + data + ";\n"
    script = stub + src + """
var out = {filter: els["mcp-scope-filter"].innerHTML, table: els["mcp-table-wrap"].innerHTML};
els["mcp-scope-filter"]._h({target: {closest: function () { return {dataset: {mcpScope: "test"}}; }}});
out.testFilter = els["mcp-scope-filter"].innerHTML; out.testTable = els["mcp-table-wrap"].innerHTML;
els["mcp-scope-filter"]._h({target: {closest: function () { return {dataset: {mcpScope: "all"}}; }}});
out.allTable = els["mcp-table-wrap"].innerHTML;
process.stdout.write(JSON.stringify(out));
"""
    out = json.loads(subprocess.run(["node", "-e", script], check=True, capture_output=True, encoding="utf-8").stdout)
    # Production by default: the configured server and the production tool; test and example rows are hidden.
    assert 'data-mcp-scope="production" aria-pressed="true">Production (2)' in out["filter"]
    assert "Test (1)" in out["filter"] and "Example (1)" in out["filter"] and "All (4)" in out["filter"]
    assert ">cfg<" in out["table"] and ">t<" in out["table"] and "onerror" not in out["table"] and ">ex<" not in out["table"]
    assert 'data-mcp-scope="test" aria-pressed="true"' in out["testFilter"]
    # The grouped server: its name escaped, its first line and how many more.
    assert "&lt;img src=x onerror=1&gt;" in out["testTable"] and "<img" not in out["testTable"]
    assert "a.test.ts:4 (+2)" in out["testTable"] and "lines 4, 9, 15" in out["testTable"]
    assert ">cfg<" not in out["testTable"]
    assert ">cfg<" in out["allTable"] and ">ex<" in out["allTable"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_html_mcp_filter_defaults_to_all_without_production_rows():
    report = _html_report()
    report.mcp_servers = report.mcp_servers[1:]
    report.tool_usages = []
    html = ReportGenerator.to_html(report)
    data = re.search(r"window\.__REPORT_DATA__ = (.*?);\n</script>", html, re.S).group(1)
    src = "\n".join(re.search(p, html, re.S).group(0) for p in (
        r"function esc\(s\)\{.*?\n  \}", r"function truncPath\(p,n\)\{.*?\n  \}", r"function TableEngine\(.*?(?=\n  /\* Tab panels)",
        r"\(function renderToolsMcp\(\)\{.*?\n  \}\)\(\);",
    ))
    script = ("var els={};function $(id){return els[id]||(els[id]={innerHTML:'',addEventListener:function(){},"
              "contains:function(){return true},querySelectorAll:function(){return []},querySelector:function(){return null}})}"
              "var D=" + data + ";\n" + src + "\nprocess.stdout.write(els['mcp-scope-filter'].innerHTML);")
    out = subprocess.run(["node", "-e", script], check=True, capture_output=True, encoding="utf-8").stdout
    assert 'data-mcp-scope="all" aria-pressed="true">All (2)' in out
