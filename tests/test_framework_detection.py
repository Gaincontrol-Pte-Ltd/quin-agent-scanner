"""Tests for framework detection and version extraction."""
from __future__ import annotations


from quin_scanner.models import ScanFinding
from quin_scanner.orchestrator import (
    _detect_framework,
    _extract_framework_version,
    _parse_version_tuple,
)


def _finding(scanner_name, match_text, file_path="src/main.py", confidence=0.8):
    return ScanFinding(
        scanner_name=scanner_name,
        category="test",
        file_path=file_path,
        line_number=1,
        match_text=match_text,
        capability_tag="llm-api",
        confidence=confidence,
    )


class TestDetectFramework:
    def test_dependency_crewai(self):
        findings = [_finding("DependencyScanner", "crewai>=0.80.0")]
        assert _detect_framework(findings) == "CrewAI"

    def test_dependency_langchain(self):
        findings = [_finding("DependencyScanner", "langchain>=0.1.0")]
        assert _detect_framework(findings) == "LangChain"

    def test_dependency_openai_agents(self):
        findings = [_finding("DependencyScanner", "openai-agents>=0.1")]
        assert _detect_framework(findings) == "OpenAI Agents SDK"

    def test_code_pattern_metagpt(self):
        findings = [_finding("CodePatternScanner", "from metagpt.roles import Role")]
        assert _detect_framework(findings) == "MetaGPT"

    def test_code_pattern_autogen(self):
        findings = [_finding("CodePatternScanner", "from autogen_agentchat import Agent")]
        assert _detect_framework(findings) == "AutoGen"

    def test_code_pattern_vercel_ai(self):
        findings = [_finding("CodePatternScanner", "from '@ai-sdk/openai'")]
        assert _detect_framework(findings) == "Vercel AI SDK"

    def test_dependency_google_adk(self):
        findings = [_finding("DependencyScanner", "google-adk>=1.0.0")]
        assert _detect_framework(findings) == "Google ADK"

    def test_code_pattern_google_adk(self):
        findings = [_finding("CodePatternScanner", "from google.adk.agents import LlmAgent")]
        assert _detect_framework(findings) == "Google ADK"

    def test_file_marker_root_agent_yaml(self):
        findings = [_finding("FrameworkMarkerScanner", "root_agent.yaml", file_path="my_agent/root_agent.yaml")]
        assert _detect_framework(findings) == "Google ADK"

    def test_dependency_strands_agents(self):
        findings = [_finding("DependencyScanner", "strands-agents>=1.0.0")]
        assert _detect_framework(findings) == "Strands Agents"

    def test_code_pattern_strands(self):
        findings = [_finding("CodePatternScanner", "from strands import Agent, tool")]
        assert _detect_framework(findings) == "Strands Agents"

    def test_dependency_agent_framework(self):
        findings = [_finding("DependencyScanner", "agent-framework>=1.0.0")]
        assert _detect_framework(findings) == "Microsoft Agent Framework"

    def test_code_pattern_agent_framework(self):
        findings = [_finding("CodePatternScanner", "from agent_framework import Agent, tool")]
        assert _detect_framework(findings) == "Microsoft Agent Framework"

    def test_dependency_deepagents(self):
        findings = [_finding("DependencyScanner", "deepagents>=0.1.0")]
        assert _detect_framework(findings) == "LangChain Deep Agents"

    def test_code_pattern_deepagents(self):
        findings = [_finding("CodePatternScanner", "from deepagents import create_deep_agent")]
        assert _detect_framework(findings) == "LangChain Deep Agents"

    def test_dependency_agno(self):
        findings = [_finding("DependencyScanner", "agno>=1.0.0")]
        assert _detect_framework(findings) == "Agno"

    def test_code_pattern_agno(self):
        findings = [_finding("CodePatternScanner", "from agno.agent import Agent")]
        assert _detect_framework(findings) == "Agno"

    def test_dependency_smolagents(self):
        findings = [_finding("DependencyScanner", "smolagents>=1.0.0")]
        assert _detect_framework(findings) == "smolagents"

    def test_code_pattern_smolagents(self):
        for match_text in ("from smolagents import CodeAgent", "import smolagents", "from smolagents.agents import ToolCallingAgent"):
            findings = [_finding("CodePatternScanner", match_text)]
            assert _detect_framework(findings) == "smolagents"

    def test_smolagents_near_miss(self):
        findings = [
            _finding("DependencyScanner", "smolagents_extra>=1.0"),
            _finding("CodePatternScanner", "import smolagents_extra"),
        ]
        assert _detect_framework(findings) == "unknown"

    def test_smolagents_declared_package(self):
        assert _detect_framework([], {"smolagents"}) == "smolagents"

    def test_dependency_mastra(self):
        findings = [_finding("DependencyScanner", "@mastra/core@^1.0.0")]
        assert _detect_framework(findings) == "Mastra"

    def test_code_pattern_mastra(self):
        findings = [_finding("CodePatternScanner", "import { Agent } from '@mastra/core/agent'")]
        assert _detect_framework(findings) == "Mastra"

    def test_no_findings_returns_unknown(self):
        assert _detect_framework([]) == "unknown"

    def test_unrelated_findings_returns_unknown(self):
        findings = [_finding("DependencyScanner", "requests>=2.0")]
        assert _detect_framework(findings) == "unknown"

    def test_file_marker_skips_example_dirs(self):
        """File markers in example/demo directories should not count."""
        findings = [_finding("FrameworkMarkerScanner", "crew.py", file_path="examples/crew.py")]
        # Should not detect as CrewAI since it's in an examples directory
        result = _detect_framework(findings)
        # The marker is in a secondary dir so it should be skipped
        assert result == "unknown"

    def test_code_pattern_beats_dependency_for_metagpt(self):
        """Code pattern imports should take priority over package name for self-imports."""
        findings = [
            _finding("DependencyScanner", "langchain>=0.1.0"),
            _finding("CodePatternScanner", "from metagpt.roles import Role"),
        ]
        assert _detect_framework(findings) == "MetaGPT"


class TestExtractFrameworkVersion:
    def test_exact_pin(self):
        findings = [_finding("DependencyScanner", "crewai==0.80.0")]
        assert _extract_framework_version("CrewAI", findings) == "0.80.0"

    def test_gte_specifier(self):
        findings = [_finding("DependencyScanner", "crewai>=0.80.0")]
        assert _extract_framework_version("CrewAI", findings) == "0.80.0"

    def test_tilde_specifier(self):
        findings = [_finding("DependencyScanner", "crewai~=0.80.0")]
        assert _extract_framework_version("CrewAI", findings) == "0.80.0"

    def test_multiple_versions_picks_highest(self):
        findings = [
            _finding("DependencyScanner", "crewai>=0.70.0"),
            _finding("DependencyScanner", "crewai>=0.80.0"),
        ]
        assert _extract_framework_version("CrewAI", findings) == "0.80.0"

    def test_no_version_returns_none(self):
        findings = [_finding("DependencyScanner", "crewai")]
        assert _extract_framework_version("CrewAI", findings) is None

    def test_unknown_framework_returns_none(self):
        findings = [_finding("DependencyScanner", "crewai>=0.80.0")]
        assert _extract_framework_version("unknown", findings) is None

    def test_no_matching_package(self):
        findings = [_finding("DependencyScanner", "requests>=2.0")]
        assert _extract_framework_version("CrewAI", findings) is None


class TestParseVersionTuple:
    def test_simple(self):
        assert _parse_version_tuple("1.2.3") == (1, 2, 3)

    def test_two_parts(self):
        assert _parse_version_tuple("1.2") == (1, 2)

    def test_comparison(self):
        assert _parse_version_tuple("0.80.0") > _parse_version_tuple("0.70.0")
        assert _parse_version_tuple("1.0.0") > _parse_version_tuple("0.99.99")
