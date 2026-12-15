from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from quin_scanner.redaction import redact_secrets
from quin_scanner.schema import REPORT_SCHEMA_VERSION


@dataclass
class ScanFinding:
    scanner_name: str
    category: str
    file_path: str
    line_number: int | None
    match_text: str
    capability_tag: str
    confidence: float

    def __post_init__(self) -> None:
        # Whatever a scanner captured from a scanned repository is stored, reported and sent to an LLM: no credentials in it.
        self.match_text = redact_secrets(self.match_text)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner_name": self.scanner_name,
            "category": self.category,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "match_text": self.match_text,
            "capability_tag": self.capability_tag,
            "confidence": self.confidence,
        }


@dataclass
class EvidenceRef:
    """Pointer back to the scanner finding (or external source) that triggered a risk signal.

    For LLM-emitted KRIs: file_path / line_number / scanner come from a ScanFinding.
    For CVE-promoted entries: file_path is empty, source_url carries the advisory URL.
    """
    file_path: str = ""
    line_number: int | None = None
    scanner: str = ""
    source_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "scanner": self.scanner,
            "source_url": self.source_url,
        }


@dataclass
class RiskIndicator:
    """A single risk indicator grounded in the threat taxonomy."""
    signal: str                          # KRI text from taxonomy
    recommended_controls: list[str] = field(default_factory=list)  # e.g. ["C003: Access Control & Least Privilege"]
    threat_id: str | None = None         # e.g. "T001" — the originating threat in the taxonomy
    severity: str = "medium"             # "critical" | "high" | "medium" | "low" | "info"
    evidence_refs: list[EvidenceRef] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "recommended_controls": self.recommended_controls,
            "threat_id": self.threat_id,
            "severity": self.severity,
            "evidence_refs": [e.to_dict() for e in self.evidence_refs],
        }


@dataclass
class ClassificationResult:
    """Result from the classification pass (Pass 1)."""
    system_types: list[str] = field(default_factory=list)       # e.g. ["agentic_ai", "mcp_enabled"]
    relevant_threats: list[str] = field(default_factory=list)    # e.g. ["T001", "T005", "T006"]


@dataclass
class InstanceTool:
    """A tool passed to one agent instance, linked to its definition when one was found."""
    name: str
    tool_id: str | None = None
    resolved: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "tool_id": self.tool_id, "resolved": self.resolved}


@dataclass
class AgentInstance:
    """A place in the code that creates an agent, with what is passed there."""
    id: str
    file: str
    line: int | None
    scope: str = "production"            # "production" | "test" | "example"
    multiplicity: str = "one"            # "many" when created inside a loop or comprehension
    model: str | None = None             # redacted literal or reference ("env:MODEL", "var:settings.llm")
    tools: list[InstanceTool] = field(default_factory=list)
    tools_known: bool = True             # False when the tools are not statically known (e.g. tools=get_tools())

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "file": self.file,
            "line": self.line,
            "scope": self.scope,
            "multiplicity": self.multiplicity,
            "model": self.model,
            "tools": [t.to_dict() for t in self.tools],
            "tools_known": self.tools_known,
        }


@dataclass
class AgentProfile:
    name: str
    agent_type: str                      # "supervisor" | "utility" | "worker" | "unknown"
    goal: str
    capabilities: list[str] = field(default_factory=list)
    risk_signals: list[RiskIndicator] = field(default_factory=list)
    skills: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)   # union of the instances' tools
    source_file: str = ""                            # the definition site
    id: str = ""                                     # "agent:<name>", "agent:<name>@<path>", "agent:@<path>#<n>"
    identity: str = "strong"                         # "strong" (literal name) | "weak"
    scope: str = "production"                        # production if any instance is, else test, else example
    flags: list[str] = field(default_factory=list)   # name_collision, tool_divergence, model_divergence, ambiguous_instance
    provenance: dict[str, str] = field(default_factory=dict)   # field name -> "static" | "llm"
    instances: list[AgentInstance] = field(default_factory=list)
    # Display only (#118): a weak agent's human-readable label, e.g. a CrewAI role. Not part of identity or ID.
    label: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "agent_type": self.agent_type,
            "goal": self.goal,
            "capabilities": self.capabilities,
            "risk_signals": [r.to_dict() if isinstance(r, RiskIndicator) else r for r in self.risk_signals],
            "skills": self.skills,
            "tools": self.tools,
            "source_file": self.source_file,
            "id": self.id,
            "identity": self.identity,
            "scope": self.scope,
            "flags": self.flags,
            "provenance": self.provenance,
            "instances": [i.to_dict() for i in self.instances],
        }
        if self.label:
            data["label"] = self.label
        return data

    @property
    def display_name(self) -> str:
        """The name, else the label (display only), else ""."""
        return self.name or self.label or ""


@dataclass
class AgentToolRelationship:
    """A tool reference explicitly configured on a detected agent."""
    agent_name: str
    tool_name: str
    source_file: str
    line_number: int | None
    tool_source_file: str = ""
    tool_line_number: int | None = None
    evidence: str = "explicit_tools_argument"
    agent_id: str = ""
    instance_id: str = ""
    tool_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_name": self.agent_name,
            "tool_name": self.tool_name,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "tool_source_file": self.tool_source_file,
            "tool_line_number": self.tool_line_number,
            "evidence": self.evidence,
            "agent_id": self.agent_id,
            "instance_id": self.instance_id,
            "tool_id": self.tool_id,
        }


@dataclass
class MCPServer:
    name: str
    transport: str = "unknown"           # "stdio" | "http" | "sse" | "unknown"
    source_file: str = ""
    source: str = "config"               # "config": named in a client config file; "code": implemented in the repository
    # Only for source "code" (and only serialised then):
    line: int | None = None
    scope: str = "production"            # "production" | "test" | "example"
    language: str = ""                   # "python" | "typescript" | "javascript"
    sdk: str = ""                        # the package the server class comes from: "mcp", "fastmcp", "@modelcontextprotocol/sdk", ...
    tools: list[str] = field(default_factory=list)
    # Every constructor line, sorted, when several same-named servers in one file are one entry (#121); else empty.
    lines: list[int] = field(default_factory=list)
    # "mcp:<name>", "mcp:<name>@<path>" when several entries share the name, "...#<n>" when they also share the file (#122).
    id: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "transport": self.transport,
            "source_file": self.source_file,
            "source": self.source,
        }
        if self.id:
            data["id"] = self.id
        if self.source == "code":
            data.update({
                "line": self.line,
                "scope": self.scope,
                "language": self.language,
                "sdk": self.sdk,
                "tools": list(self.tools),
            })
            if len(self.lines) > 1:
                data["lines"] = list(self.lines)
        return data


@dataclass
class InfraProfile:
    platform: str                        # "kubernetes" | "terraform" | "docker-compose" | ...
    details: list[str] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "details": self.details,
            "source_files": self.source_files,
        }


@dataclass
class ToolUsage:
    tool_name: str
    tool_type: str = "tool_definition"   # "tool_definition" | "external_service" | "skill" | "mcp_tool"
    service_category: str = ""           # only for external_service: "web_search", "web_browsing", etc.
    source_file: str = ""
    line_number: int | None = None
    id: str = ""                         # "tool:<name>", or "tool:<name>@<path>" when two files define the name
    scope: str = "production"
    server_id: str | None = None         # mcp_tool only: the ID of the implemented MCP server it is registered on (#122)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "tool_name": self.tool_name,
            "tool_type": self.tool_type,
            "service_category": self.service_category,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "id": self.id,
            "scope": self.scope,
        }
        if self.server_id:
            data["server_id"] = self.server_id
        return data


@dataclass
class LLMInferredItem:
    """An agent or tool the LLM suggested that has no static evidence: reported, never part of the inventory."""
    name: str
    evidence: str = ""
    file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "evidence": self.evidence, "file": self.file}


@dataclass
class AgentEnrichment:
    """What the LLM may add to a verified agent, merged by its ID."""
    agent_type: str = "unknown"
    goal: str = ""
    capabilities: list[str] = field(default_factory=list)
    risk_signals: list[RiskIndicator] = field(default_factory=list)


@dataclass
class SynthesisResult:
    """Internal result from SynthesisAgent — not serialised directly."""
    is_ai_application: bool
    framework: str
    summary: str
    enrichment: dict[str, AgentEnrichment] = field(default_factory=dict)    # agent id → fields
    tool_enrichment: dict[str, str] = field(default_factory=dict)           # tool id → service_category
    suggested_agents: list[LLMInferredItem] = field(default_factory=list)
    suggested_tools: list[LLMInferredItem] = field(default_factory=list)
    risk_signals: list[RiskIndicator] = field(default_factory=list)  # repo-level risks
    confidence_adjustment: float = 0.0   # -0.1 to +0.1, applied to static confidence


# Kept for backward compatibility — replaced by AgentProfile in new reports.
@dataclass
class AgentIntentSummary:
    prompt_location: str
    agent_name: str
    goal: str
    capabilities: list[str] = field(default_factory=list)
    risk_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "prompt_location": self.prompt_location,
            "agent_name": self.agent_name,
            "goal": self.goal,
            "capabilities": self.capabilities,
            "risk_signals": self.risk_signals,
        }


def _controls_catalog(labels: list[str]) -> dict[str, Any]:
    from quin_scanner.regulatory import controls_catalog  # local import: avoids a cycle with risk_taxonomy/regulatory

    return controls_catalog(labels)


def _make_agent_id(prompt_location: str) -> str:
    return hashlib.sha256(prompt_location.encode()).hexdigest()[:16]


@dataclass
class ModelUsage:
    provider: str          # e.g., "openai", "anthropic", "google"
    model_name: str        # e.g., "gpt-4o", "claude-sonnet-4-20250514"
    source: str            # "code", "config", "env_var", "routing"
    file_path: str
    line_number: int
    role: str = "unknown"  # "primary", "fallback", "embedding", "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model_name": self.model_name,
            "source": self.source,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "role": self.role,
        }


@dataclass
class EndpointUsage:
    """Address of an LLM inference endpoint. Credentials are always redacted."""
    url: str                 # redacted URL, or the (redacted) code expression when unresolved
    host: str
    kind: str                # "hosted_provider" | "local" | "private" | "remote" | "unknown" | "unresolved"
    source: str              # "code" | "config" | "env_var"
    file_path: str
    line_number: int | None
    key: str = ""            # kwarg / config key the address came from
    resolved_from: str = ""  # "file:line" of the config value a code expression was resolved to
    ref_key: str = ""        # internal: config key referenced by an unresolved expression
    ref_suffix: str = ""     # internal: path suffix appended in the expression

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "host": self.host,
            "kind": self.kind,
            "source": self.source,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "key": self.key,
            "resolved_from": self.resolved_from,
        }


@dataclass
class Vulnerability:
    """A known vulnerability affecting the detected framework+version."""
    cve_id: str | None                       # "CVE-2024-1234" or GHSA-... or None
    severity: str                            # "critical" | "high" | "medium" | "low" | "unknown"
    cvss_score: float | None                 # 0.0–10.0
    published: str | None                    # ISO date string
    summary: str                             # short human description
    source: str                              # "osv" | "web:perplexity" | "web:gemini" | ...
    source_url: str | None                   # canonical advisory URL
    affected_versions: str | None = None     # e.g. ">=0.80.0,<0.90.0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "published": self.published,
            "summary": self.summary,
            "source": self.source,
            "source_url": self.source_url,
            "affected_versions": self.affected_versions,
        }


@dataclass
class GovernanceInfo:
    """Zino SDK governance classification (only produced with --detect-zino)."""
    zino_detected: bool
    status: str                          # "governed" | "declared_only" | "ungoverned" | "not_applicable"
    evidence_kinds: list[str] = field(default_factory=list)   # "dependency" | "import" | "integration" | "plugin" | "config"
    packages: list[str] = field(default_factory=list)         # Zino packages declared as dependencies
    evidence: list[ScanFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "zino_detected": self.zino_detected,
            "status": self.status,
            "evidence_kinds": self.evidence_kinds,
            "packages": self.packages,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class SkillRecord:
    """An Agent Skill package (or a synthetic MCP tool-definition / instruction-file record) found in a repo."""
    id: str
    name: str
    description: str
    root_path: str
    skill_md_path: str
    ecosystem: str = "generic"           # "claude" | "codex" | "opencode" | "generic" | "mcp" | "instructions"
    allowed_tools: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    frontmatter_valid: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "root_path": self.root_path,
            "skill_md_path": self.skill_md_path,
            "ecosystem": self.ecosystem,
            "allowed_tools": self.allowed_tools,
            "files": self.files,
            "frontmatter_valid": self.frontmatter_valid,
        }


@dataclass
class SkillFinding:
    """A single rule hit inside a skill, with redacted evidence."""
    rule_id: str                         # e.g. "SK-PI-001"
    skill_id: str
    severity: str                        # "critical" | "high" | "medium" | "low" | "info"
    category: str
    title: str
    file_path: str
    line_number: int | None
    evidence: str
    threat_id: str                       # taxonomy threat, e.g. "T001"
    confidence: float = 0.8
    llm_verdict: str = "none"            # "confirmed" | "disputed" | "none"
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "skill_id": self.skill_id,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "threat_id": self.threat_id,
            "confidence": self.confidence,
            "llm_verdict": self.llm_verdict,
            "explanation": self.explanation,
        }


@dataclass
class SkillAssessment:
    """Per-skill result: the record, its findings, and a deterministic risk score."""
    record: SkillRecord
    findings: list[SkillFinding] = field(default_factory=list)
    risk_score: int = 0
    verdict: str = "SAFE"                # "SAFE" | "CAUTION" | "HIGH_RISK"
    finding_counts: dict[str, int] = field(default_factory=dict)
    top_rule_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "finding_counts": self.finding_counts,
            "top_rule_ids": self.top_rule_ids,
        }


@dataclass
class ScanReport:
    repo_path: str
    scan_timestamp: str
    is_ai_application: bool
    confidence: float
    capability_tags: list[str] = field(default_factory=list)
    artifacts: list[ScanFinding] = field(default_factory=list)
    # New synthesis fields
    framework: str = "unknown"
    summary: str = ""
    agents: list[AgentProfile] = field(default_factory=list)
    tool_usages: list[ToolUsage] = field(default_factory=list)
    risk_signals: list[RiskIndicator] = field(default_factory=list)  # repo-level risks
    mcp_servers: list[MCPServer] = field(default_factory=list)
    infra: InfraProfile | None = None
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    # Existing fields
    model_usages: list[ModelUsage] = field(default_factory=list)
    agent_tool_relationships: list[AgentToolRelationship] = field(default_factory=list)
    llm_inferred_agents: list[LLMInferredItem] = field(default_factory=list)
    llm_inferred_tools: list[LLMInferredItem] = field(default_factory=list)
    inventory: list[dict[str, Any]] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    llm_endpoints: list[EndpointUsage] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # Content hashes of the source files (file_fingerprint.py): lets a running agent be matched to this repository.
    file_hashes: list[dict[str, str]] = field(default_factory=list)
    # Populated only when Zino detection is requested (--detect-zino).
    governance: GovernanceInfo | None = None
    skills: list[SkillAssessment] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = self._base_dict()
        if self.governance is not None:
            d["governance"] = self.governance.to_dict()
        return d

    def _control_labels(self) -> list[str]:
        """Control labels named by repo- and agent-level risk signals, in report order."""
        labels = [label for signal in self.risk_signals for label in signal.recommended_controls]
        for agent in self.agents:
            labels.extend(
                label for signal in agent.risk_signals if isinstance(signal, RiskIndicator)
                for label in signal.recommended_controls
            )
        return labels

    def _base_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "repo_path": self.repo_path,
            "scan_timestamp": self.scan_timestamp,
            "is_ai_application": self.is_ai_application,
            "confidence": self.confidence,
            "capability_tags": self.capability_tags,
            "framework": self.framework,
            "summary": self.summary,
            "agents": [a.to_dict() for a in self.agents],
            "tool_usages": [t.to_dict() for t in self.tool_usages],
            "risk_signals": [r.to_dict() for r in self.risk_signals],
            "controls": _controls_catalog(self._control_labels()),
            "mcp_servers": [m.to_dict() for m in self.mcp_servers],
            "infra": self.infra.to_dict() if self.infra else None,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "artifacts": [f.to_dict() for f in self.artifacts],
            "model_usages": [m.to_dict() for m in self.model_usages],
            "agent_tool_relationships": [r.to_dict() for r in self.agent_tool_relationships],
            "llm_inferred_agents": [i.to_dict() for i in self.llm_inferred_agents],
            "llm_inferred_tools": [i.to_dict() for i in self.llm_inferred_tools],
            "inventory": self.inventory,
            "coverage": self.coverage,
            "llm_endpoints": [e.to_dict() for e in self.llm_endpoints],
            "metadata": self.metadata,
            "skills": [s.to_dict() for s in self.skills],
            "file_hashes": self.file_hashes,
        }
