"""HTML report details checked outside a browser: tooltip layout and the risk card's counts (#124)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

from quin_scanner.html_template import HTML_TEMPLATE


def test_hidden_help_tooltips_take_no_space():
    # A visibility:hidden tooltip still widens the page; at 320-375 px the card tooltips made it scroll sideways.
    css = re.search(r"\.help-icon__tip\{[^}]*\}", HTML_TEMPLATE).group(0)
    assert "display:none" in css and "visibility:hidden" not in css
    assert ".help-icon:hover .help-icon__tip,.help-icon:focus .help-icon__tip{display:block}" in HTML_TEMPLATE
    # Shown tooltips are nudged back inside the viewport.
    assert 'document.addEventListener("focusin",fit)' in HTML_TEMPLATE


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_agent_specific_count_is_never_negative():
    def grab(pattern):
        return re.search(pattern, HTML_TEMPLATE, re.S).group(0)

    src = "\n".join([grab(r"function riskSignalText\(r\)\{.*?\n  \}"), grab(r"function deriveRisk\(\)\{.*?\n  \}")])
    script = src + """
function run(d){ D = d; var r = deriveRisk(); return [r.level, r.repoCount, r.agentCount, r.count]; }
var D;
var same = {signal: "Pipes a remote script into a shell"};
process.stdout.write(JSON.stringify([
  run({confidence: 0.99, risk_signals: [same, same, same, {signal: "Unrestricted shell"}],
       agents: [{risk_signals: [{signal: "Unrestricted shell"}, {signal: "Excessive tools"}]}]}),
  run({confidence: 0.99, risk_signals: [], agents: [{risk_signals: [{signal: "a"}]}, {risk_signals: [{signal: "a"}]}]}),
]));
"""
    out = subprocess.run(["node", "-e", script], check=True, capture_output=True, encoding="utf-8").stdout
    repeated, agents_only = json.loads(out)
    # 4 listed cross-cutting entries (3 repeated), 1 agent signal that is not cross-cutting, 3 distinct overall.
    assert repeated == ["High", 4, 1, 3]
    assert agents_only == ["Medium", 0, 1, 1]
