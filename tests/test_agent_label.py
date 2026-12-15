"""#118: a weak CrewAI agent gets a display-only label (its literal role=); identity, IDs and grouping do not change."""
from __future__ import annotations

import ast
import dataclasses
import json
import re
import shutil
import subprocess

import pytest
from jsonschema import Draft202012Validator

from quin_scanner.cyclonedx import build_bom
from quin_scanner.inventory.python_sites import agent_sites
from quin_scanner.inventory.resolver import fallback, resolve
from quin_scanner.models import AgentProfile, RiskIndicator, ScanReport
from quin_scanner.report import ReportGenerator
from quin_scanner.sarif import to_sarif
from tests.cyclonedx_support import bom_errors
from tests.test_report_schema import REPORT_SCHEMA

HOSTILE = "<img src=x onerror=1>"


def _sites(source: str, path: str = "crew.py"):
    return agent_sites(ast.parse(source), path)


def _labels(source: str) -> list[str | None]:
    return [a.label for a in resolve(_sites(source), []).agents]


# --- evidence ---------------------------------------------------------------------------------


def test_crewai_agent_without_a_name_is_labelled_with_its_role():
    inv = resolve(_sites('from crewai import Agent\nr = Agent(role="Senior Researcher", goal="g", backstory="b")\n'), [])
    (agent,) = inv.agents
    assert (agent.id, agent.name, agent.identity, agent.label) == ("agent:@crew.py#1", "", "weak", "Senior Researcher")
    assert agent.to_dict()["label"] == "Senior Researcher"


@pytest.mark.parametrize("header,call", [
    ("import crewai\n", "crewai.Agent"),
    ("import crewai as cr\n", "cr.Agent"),
    ("from crewai.agent import Agent\n", "Agent"),
])
def test_module_and_alias_import_forms(header, call):
    assert _labels(f'{header}r = {call}(role="Writer", backstory="b")\n') == ["Writer"]


def test_an_agent_with_a_name_gets_no_label():
    (agent,) = resolve(_sites('from crewai import Agent\nr = Agent(name="boss", role="Manager", backstory="b")\n'), []).agents
    assert (agent.name, agent.identity, agent.label) == ("boss", "strong", None)
    assert "label" not in agent.to_dict()


def test_agent_from_another_package_gets_no_label():
    assert _labels('from mylib import Agent\nr = Agent(role="Writer", backstory="b")\n') == [None]
    assert _labels('r = Agent(role="Writer", backstory="b")\n') == [None]  # not imported at all
    assert _labels('import mylib\nr = mylib.Agent(role="Writer", backstory="b")\n') == [None]


def test_non_literal_role_gets_no_label():
    assert _labels('from crewai import Agent\nr = Agent(role=ROLE, backstory="b")\n') == [None]
    assert _labels('from crewai import Agent\nr = Agent(role=f"R {x}", backstory="b")\n') == [None]


@pytest.mark.parametrize("raw,expected", [
    ("  Senior \\n  Researcher  ", "Senior Researcher"),
    ("'Writer'", "Writer"),
    ('\\" Lead  Analyst \\"', "Lead Analyst"),
    ("   ", None),
])
def test_label_is_normalised_like_names(raw, expected):
    assert _labels(f'from crewai import Agent\nr = Agent(role="{raw}", backstory="b")\n') == [expected]


def test_label_never_changes_ids_grouping_or_flags():
    source = (
        "from crewai import Agent\n"
        'a = Agent(role="Writer", backstory="one")\n'
        'b = Agent(role="Writer", backstory="two")\n'
        'c = Agent(name="Writer", backstory="three")\n'
        'd = Agent(name="Writer", backstory="four")\n'
        "for x in xs:\n"
        '    e = Agent(role="Looper", backstory="five", tools=[search])\n'
    )
    sites = _sites(source, "src/crew.py") + _sites(source, "src/other.py")
    with_label = resolve(sites, [])
    without = resolve([dataclasses.replace(s, label=None) for s in sites], [])

    def strip(inv):
        return [{k: v for k, v in a.to_dict().items() if k != "label"} for a in inv.agents], \
               [r.to_dict() for r in inv.relationships]

    assert strip(with_label) == strip(without)
    assert [a.label for a in without.agents if a.label] == []
    labelled = {a.id: a.label for a in with_label.agents if a.label}
    assert labelled == {
        "agent:@src/crew.py#1": "Writer", "agent:@src/crew.py#2": "Writer", "agent:@src/crew.py#3": "Looper",
        "agent:@src/other.py#1": "Writer", "agent:@src/other.py#2": "Writer", "agent:@src/other.py#3": "Looper",
    }
    # Two named "Writer" agents still collide; the unnamed "Writer" roles do not join them or each other.
    assert all("name_collision" in a.flags for a in with_label.agents if a.name == "Writer")
    assert all(not a.flags or a.flags == ["name_collision"] for a in with_label.agents)


def test_label_does_not_depend_on_site_order():
    sites = _sites('from crewai import Agent\na = Agent(role="A", backstory="x")\nb = Agent(role="B", backstory="y")\n')
    assert [a.to_dict() for a in resolve(sites, []).agents] == [a.to_dict() for a in resolve(sites[::-1], []).agents]


def test_fallback_keeps_the_label():
    inv = fallback(_sites('from crewai import Agent\na = Agent(role="Writer", backstory="x")\n'))
    assert [(a.id, a.label) for a in inv.agents] == [("agent:@crew.py#1", "Writer")]


# --- outputs ----------------------------------------------------------------------------------


def _report() -> ScanReport:
    weak = AgentProfile(
        name="", agent_type="unknown", goal="", id="agent:@crew.py#1", identity="weak", label=HOSTILE,
        risk_signals=[RiskIndicator(signal="Unbounded delegation", severity="medium", threat_id="T006")],
    )
    plain = AgentProfile(name="", agent_type="unknown", goal="", id="agent:@crew.py#2", identity="weak")
    strong = AgentProfile(name="boss", agent_type="unknown", goal="", id="agent:boss")
    return ScanReport(repo_path="/tmp/demo", scan_timestamp="2026-11-29T00:00:00+00:00", is_ai_application=True,
                      confidence=0.9, agents=[weak, plain, strong])


def test_report_with_a_label_validates_against_the_schema():
    data = json.loads(json.dumps(_report().to_dict()))
    Draft202012Validator(REPORT_SCHEMA).validate(data)
    assert [a.get("label") for a in data["agents"]] == [HOSTILE, None, None]
    assert REPORT_SCHEMA["$defs"]["agent"]["properties"]["label"]["type"] == "string"
    assert "label" not in REPORT_SCHEMA["$defs"]["agent"].get("required", [])


def test_bom_uses_the_label_as_name_and_keeps_the_id_as_bom_ref():
    bom = build_bom(_report())
    assert bom_errors(bom) == []
    components = {c["bom-ref"]: c for c in bom["components"]}
    weak = components["agent:@crew.py#1"]
    assert weak["name"] == HOSTILE
    assert {"name": "quin:label", "value": HOSTILE} in weak["properties"]
    assert components["agent:@crew.py#2"]["name"] == "agent:@crew.py#2"
    assert all(p["name"] != "quin:label" for p in components["agent:@crew.py#2"]["properties"])
    assert all(p["name"] != "quin:label" for p in components["agent:boss"]["properties"])


def test_sarif_names_an_unnamed_agent_by_its_label():
    sarif = json.loads(to_sarif(_report()))
    assert sarif["runs"][0]["results"][0]["message"]["text"].startswith(f"[agent: {HOSTILE}] ")


def test_html_report_embeds_the_title_helper():
    html = ReportGenerator.to_html(_report())
    assert "agentTitle(a)" in html and ".agent-card__hint{" in html
    assert "(role, unnamed)" in html


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_html_agent_title_escapes_the_label_in_node():
    html = ReportGenerator.to_html(_report())
    src = "\n".join([
        re.search(r"function esc\(s\)\{.*?\n  \}", html, re.S).group(0),
        re.search(r"function agentTitle\(a\)\{.*?\n  \}", html, re.S).group(0),
    ])
    script = src + """
process.stdout.write(JSON.stringify([
  agentTitle({name: "", label: "<img src=x onerror=1>"}),
  agentTitle({name: "boss", label: "ignored"}),
  agentTitle({name: ""}),
]));
"""
    out = subprocess.run(["node", "-e", script], check=True, capture_output=True, encoding="utf-8").stdout
    labelled, named, unnamed = json.loads(out)
    assert "<img" not in labelled and labelled.startswith("&lt;img src=x onerror=1&gt; ")
    assert "(role, unnamed)" in labelled
    assert named == "boss"
    assert unnamed == "Unnamed Agent"
