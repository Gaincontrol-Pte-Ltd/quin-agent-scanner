from __future__ import annotations

import dataclasses
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable, NamedTuple
from datetime import datetime, timezone

from quin_scanner.config import ScannerConfig
from quin_scanner.file_index import FileIndex
from quin_scanner.llm.classification_agent import ClassificationAgent
from quin_scanner.llm.synthesis_agent import SynthesisAgent
from quin_scanner.risk_taxonomy import get_control_label
from quin_scanner.rules.kri_predicates import CLOUD_LLM_PROVIDERS, EvidenceFacts
from quin_scanner.models import (
    AgentProfile,
    ClassificationResult,
    EvidenceRef,
    InfraProfile,
    LLMInferredItem,
    MCPServer,
    RiskIndicator,
    ScanFinding,
    ScanReport,
    SynthesisResult,
    ToolUsage,
    Vulnerability,
)
from quin_scanner.inventory.evidence import clean_name
from quin_scanner.inventory import (
    AgentSite,
    Inventory,
    ToolSite,
    assign_mcp_server_ids,
    fallback_inventory,
    resolve_inventory,
)
from quin_scanner.vuln_checker import VulnChecker, parse_framework_ref
from quin_scanner.repo_accessor import RepoAccessor
from quin_scanner.file_fingerprint import compute_file_fingerprint
from quin_scanner.scanners.zino import ZinoScanner, classify_governance
from quin_scanner.scanners.mcp_scanner import (
    discover_implemented_mcp_servers,
    discover_mcp_servers,
    implemented_mcp_risk_findings,
)
from quin_scanner.scanners.base import BaseScanner, EvidenceProducer
from quin_scanner.scanners.ci_scanner import CIScanner
from quin_scanner.scanners.code_pattern import CodePatternScanner
from quin_scanner.scanners.config_scanner import ConfigScanner
from quin_scanner.scanners.dependency import DependencyScanner
from quin_scanner.scanners.dockerfile import DockerfileScanner
from quin_scanner.scanners.file_structure import FileStructureScanner
from quin_scanner.scanners.framework import FrameworkMarkerScanner
from quin_scanner.scanners.iac import IaCScanner
from quin_scanner.scanners.jupyter import JupyterScanner
from quin_scanner.scanners.mcp_scanner import MCPScanner
from quin_scanner.scanners.prompt_discovery import PromptDiscoveryScanner
from quin_scanner.scanners.agent_instance_scanner import AgentInstanceScanner
from quin_scanner.scanners.tool_definition_scanner import ToolDefinitionScanner
from quin_scanner.scanners.skills import SkillScanner
from quin_scanner.scanners.skills.baseline import (
    BaselineResult,
    apply_baseline,
    baseline_metadata,
    load_baseline,
)
from quin_scanner.scanners.skills.llm_review import review_skills
from quin_scanner.scanners.skills.promotion import promote_skill_findings

_print_lock = threading.Lock()

_SNIPPET_CAP = 500      # max characters per match_text snippet
_TOP_N_DEFAULT = 5      # top findings per scanner
_TOP_N_PROMPT = 10      # higher cap for PromptDiscoveryScanner


# Shared read cache limits (UTF-8 bytes). Files over the per-file limit are never cached; once
# the total budget is spent, later files are simply not cached (no eviction).
_READ_CACHE_MAX_FILE_BYTES = 1024 * 1024
_READ_CACHE_MAX_TOTAL_BYTES = 50 * 1024 * 1024
# A file this large is data, not source or configuration. Scanners read whole files and run regexes over them, so one such file
# can dominate a scan (a 162 MB JSON took 25 of a 45 second scan) and cannot be interrupted while it is being processed.
_MAX_SCANNED_FILE_BYTES = 10 * 1024 * 1024


class FileTooLarge(Exception):
    """A file is over the size limit scanners work with. An ordinary exception: scanners skip files they cannot read."""


class ScanInterrupted(BaseException):
    """Raised inside scanner threads once the scan was interrupted.

    A BaseException on purpose: scanners skip unreadable files with ``except Exception: continue``, which must not
    swallow the signal to stop.
    """


class _ReadTrackingAccessor:
    """Track scanner file reads and cache their contents, without changing scanner behavior.

    Several scanners (and the skills discovery helpers) read the same files; the cache makes
    the backing accessor -- a GitHub API call for hosted scans -- serve each path once.
    Failed reads are never cached: they hit the backing accessor and raise every time.
    Concurrent first reads of one path wait for the reader already in flight (on a per-path
    event, never while holding the lock) instead of fetching the file again.
    """

    def __init__(
        self,
        accessor: RepoAccessor,
        max_file_bytes: int = _READ_CACHE_MAX_FILE_BYTES,
        max_total_bytes: int = _READ_CACHE_MAX_TOTAL_BYTES,
        max_scanned_file_bytes: int | None = None,
    ) -> None:
        self._accessor = accessor
        self._max_scanned_file_bytes = _MAX_SCANNED_FILE_BYTES if max_scanned_file_bytes is None else max_scanned_file_bytes
        self._skipped_too_large: set[str] = set()
        self._lock = threading.Lock()
        self._read_calls = 0
        self._read_ok: set[str] = set()
        self._read_failed: set[str] = set()
        self._max_file_bytes = max_file_bytes
        self._max_total_bytes = max_total_bytes
        self._cache: dict[str, str] = {}
        self._cached_bytes = 0
        self._cache_hits = 0
        self._inflight: dict[str, threading.Event] = {}
        self.cancelled = threading.Event()  # set when the scan is interrupted: further reads raise ScanInterrupted

    def read_file(self, path: str) -> str:
        with self._lock:
            self._read_calls += 1
        try:
            content = self._read_through(path)
        except FileTooLarge:
            raise  # a deliberate skip, counted apart from read failures
        except Exception:
            with self._lock:
                self._read_failed.add(path)
            raise
        with self._lock:
            self._read_ok.add(path)
        return content

    def _too_large(self, path: str) -> FileTooLarge:
        with self._lock:
            self._skipped_too_large.add(path)
        return FileTooLarge(f"{path}: over the {self._max_scanned_file_bytes // 1024} KB scan limit")

    def _read_through(self, path: str) -> str:
        if self.cancelled.is_set():
            raise ScanInterrupted()
        with self._lock:
            known_large = path in self._skipped_too_large
        if known_large:
            raise self._too_large(path)
        size_of = getattr(self._accessor, "file_size", None)
        if size_of is not None:  # local files: decide from the size, without reading what will be skipped
            try:
                size = size_of(path)
            except OSError:
                size = None
            if size is not None and size > self._max_scanned_file_bytes:
                raise self._too_large(path)
        while True:
            with self._lock:
                cached = self._cache.get(path)
                if cached is not None:
                    self._cache_hits += 1
                    return cached
                pending = self._inflight.get(path)
                if pending is None:
                    pending = self._inflight[path] = threading.Event()
                    break
            # Another thread is reading this path: wait, then re-check the cache. If its read
            # failed or was not cacheable, this thread becomes the reader on the next pass.
            pending.wait()
        try:
            content = self._accessor.read_file(path)
            if len(content) > self._max_scanned_file_bytes:  # accessors that cannot tell the size beforehand
                raise self._too_large(path)
            self._store(path, content)
            return content
        finally:
            with self._lock:
                del self._inflight[path]
            pending.set()

    def _store(self, path: str, content: str) -> None:
        if not isinstance(content, str) or len(content) > self._max_file_bytes:
            return
        size = len(content.encode("utf-8", "surrogatepass"))
        with self._lock:
            if (
                size <= self._max_file_bytes
                and path not in self._cache
                and self._cached_bytes + size <= self._max_total_bytes
            ):
                self._cache[path] = content
                self._cached_bytes += size

    def coverage(self) -> dict[str, int]:
        with self._lock:
            counts = {
                "file_read_attempts": self._read_calls,
                "files_read": len(self._read_ok),
                "files_failed_to_read": len(self._read_failed - self._read_ok),
            }
            if self._skipped_too_large:  # informational, and only present when it applies
                counts["files_skipped_too_large"] = len(self._skipped_too_large)
            return counts

    def cache_stats(self) -> dict[str, int]:
        with self._lock:
            return {"hits": self._cache_hits, "bytes_cached": self._cached_bytes}

    def untracked(self) -> _CachedReadView:
        """A view sharing this cache whose reads do not count toward scanner read coverage."""
        return _CachedReadView(self)

    def __getattr__(self, name: str):
        return getattr(self._accessor, name)


class _CachedReadView:
    """Reads through a _ReadTrackingAccessor's cache without touching its coverage counters."""

    def __init__(self, tracked: _ReadTrackingAccessor) -> None:
        self._tracked = tracked

    def read_file(self, path: str) -> str:
        return self._tracked._read_through(path)

    def __getattr__(self, name: str):
        return getattr(self._tracked._accessor, name)


def _log(msg: str) -> None:
    with _print_lock:
        print(msg, file=sys.stderr, flush=True)


def _progress_bar(label: str, current: int, total: int) -> None:
    """Render an in-place progress bar on stderr."""
    width = 25
    filled = int(current / total * width) if total else width
    bar = "█" * filled + "░" * (width - filled)
    pct = int(current / total * 100) if total else 100
    line = f"\r  {label}  [{bar}] {pct:3d}%  ({current}/{total})"
    with _print_lock:
        sys.stderr.write(line)
        sys.stderr.flush()
        if current == total:
            sys.stderr.write("\n")
            sys.stderr.flush()


def _progress_bar_pct(label: str, pct: int, *, done: bool = False) -> None:
    """Render an in-place percentage progress bar on stderr (no fraction suffix)."""
    width = 25
    pct = max(0, min(100, pct))
    filled = int(pct / 100 * width)
    bar = "█" * filled + "░" * (width - filled)
    line = f"\r  {label}  [{bar}] {pct:3d}%"
    with _print_lock:
        sys.stderr.write(line)
        sys.stderr.flush()
        if done:
            sys.stderr.write("\n")
            sys.stderr.flush()


def _run_with_animated_progress(
    label: str,
    func,
    *,
    expected_seconds: float,
    verbose: bool,
    tick_seconds: float = 0.15,
):
    """Run *func* in a background thread while animating a time-based
    percentage bar on the main thread.

    The bar fills based on elapsed / expected_seconds, capped at 95% until
    the underlying call actually completes — then snaps to 100%. If the call
    finishes quickly, the bar jumps to 100% right away. If it takes longer
    than expected, the bar holds at 95% so it never looks stuck past done.
    """
    holder: dict = {}

    def _target() -> None:
        try:
            holder["value"] = func()
        except Exception as exc:  # noqa: BLE001
            holder["error"] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()

    if not verbose:
        thread.join()
        if "error" in holder:
            raise holder["error"]
        return holder.get("value")

    start = time.monotonic()
    expected = max(0.1, float(expected_seconds))
    _progress_bar_pct(label, 0)
    while thread.is_alive():
        elapsed = time.monotonic() - start
        pct = min(int(elapsed / expected * 100), 95)
        _progress_bar_pct(label, pct)
        thread.join(timeout=tick_seconds)
    _progress_bar_pct(label, 100, done=True)

    if "error" in holder:
        raise holder["error"]
    return holder.get("value")

_SCANNER_REGISTRY: dict[str, type[BaseScanner]] = {
    "dependency": DependencyScanner,
    "config": ConfigScanner,
    "code_pattern": CodePatternScanner,
    "file_structure": FileStructureScanner,
    "framework": FrameworkMarkerScanner,
    "prompt_discovery": PromptDiscoveryScanner,
    "dockerfile": DockerfileScanner,
    "jupyter": JupyterScanner,
    "iac": IaCScanner,
    "ci": CIScanner,
    "mcp": MCPScanner,
    "agent_instance": AgentInstanceScanner,
    "tool_definition": ToolDefinitionScanner,
    "skills": SkillScanner,
}

_CONFIDENCE_THRESHOLD = 0.5

# Test file path patterns — model usages from these are filtered out of the main list
_TEST_PATH_PATTERNS = re.compile(
    r"(^|[\\/])(test_|tests[\\/]|test[\\/]|__tests__[\\/]|fixtures[\\/]"
    r"|conftest\.py$|\.spec\.|_test\.|\.test\.)",
    re.IGNORECASE,
)

# Placeholder model name patterns to reject entirely
_PLACEHOLDER_PREFIXES = ("your_", "test-", "mock-", "fake-", "dummy-", "example-", "my-", "my_")
# A name containing one of these words is a test double, not a model: stub-model, conformance-stub, mock_llm.
_PLACEHOLDER_WORDS = frozenset({"stub", "mock", "fake", "dummy", "placeholder"})
# A capitalised word without digits or separators is a class name (Embeddings, ChatOpenAI), not a model ID.
_CLASS_NAME = re.compile(r"^[A-Z][A-Za-z]*$")
_PLACEHOLDER_EXACT = frozenset({
    "model_id", "model_name", "model", "<model>", "your-model-here",
    "your-model", "placeholder", "model_id_here", "model-id",
})


def _is_test_path(file_path: str) -> bool:
    return bool(_TEST_PATH_PATTERNS.search(file_path))


def _is_placeholder_model(model_name: str) -> bool:
    lower = model_name.lower()
    if lower in _PLACEHOLDER_EXACT:
        return True
    if any(lower.startswith(p) for p in _PLACEHOLDER_PREFIXES):
        return True
    if _PLACEHOLDER_WORDS & set(re.split(r"[-_.:/]+", lower)):
        return True
    if _CLASS_NAME.match(model_name):
        return True
    # Template values like YOUR_VALUE_HERE
    if lower.startswith("your_") or lower.startswith("your-"):
        return True
    # Contains spaces (not a valid model ID)
    if " " in model_name:
        return True
    # Very short names (already caught by ModelIdentifier but belt-and-suspenders)
    if len(model_name) < 3:
        return True
    return False


def _pre_summarise(findings: list[ScanFinding]) -> list[dict]:
    """Group findings by scanner, select top-N by confidence, truncate snippets."""
    by_scanner: dict[str, list[ScanFinding]] = {}
    for f in findings:
        by_scanner.setdefault(f.scanner_name, []).append(f)

    summaries: list[dict] = []
    for scanner_name, scanner_findings in by_scanner.items():
        cap = _TOP_N_PROMPT if scanner_name == "PromptDiscoveryScanner" else _TOP_N_DEFAULT
        sorted_findings = sorted(scanner_findings, key=lambda f: f.confidence, reverse=True)
        top = sorted_findings[:cap]
        summaries.append({
            "scanner": scanner_name,
            "artifact_count": len(scanner_findings),
            "top_artifacts": [
                {
                    "file": f.file_path,
                    "line": f.line_number,
                    "text": f.match_text[:_SNIPPET_CAP],
                    "tag": f.capability_tag,
                    "confidence": f.confidence,
                }
                for f in top
            ],
        })
    return summaries


def _extract_mcp_servers(findings: list[ScanFinding]) -> list[MCPServer]:
    """Extract MCPServer entries from MCPScanner findings (no LLM)."""
    servers: list[MCPServer] = []
    for f in findings:
        if f.scanner_name != "MCPScanner" or f.category == "mcp_risk":
            continue   # a risk finding describes a server already listed, it is not one
        text = f.match_text.lower()
        if text.startswith("stdio") or "stdio" in text:
            transport = "stdio"
        elif text.startswith("http"):
            transport = "http"
        elif "sse" in text:
            transport = "sse"
        else:
            transport = "unknown"
        # Use raw match_text as server name (strip transport prefix if present)
        name = f.match_text.split(":")[-1].strip() if ":" in f.match_text else f.match_text
        servers.append(MCPServer(name=name, transport=transport, source_file=f.file_path))
    return servers


def _extract_infra(findings: list[ScanFinding]) -> InfraProfile | None:
    """Extract InfraProfile from IaCScanner findings (no LLM)."""
    iac_findings = [f for f in findings if f.scanner_name == "IaCScanner"]
    if not iac_findings:
        return None

    source_files = [f.file_path for f in iac_findings]
    details = [f.match_text[:200] for f in iac_findings]

    # Determine platform from file paths
    all_paths = " ".join(source_files).lower()
    if ".tf" in all_paths or "terraform" in all_paths:
        platform = "terraform"
    elif "k8s" in all_paths or "kubernetes" in all_paths or "deployment.yaml" in all_paths or "deployment.yml" in all_paths:
        platform = "kubernetes"
    elif "docker-compose" in all_paths:
        platform = "docker-compose"
    else:
        platform = "iac"

    return InfraProfile(platform=platform, details=details, source_files=source_files)


def _load_signal_groups() -> list[dict]:
    """Load signal_groups.yaml once."""
    import yaml
    rules_dir = Path(__file__).parent / "rules"
    path = rules_dir / "signal_groups.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data.get("signal_groups", [])


_SIGNAL_GROUPS: list[dict] | None = None


def _get_signal_groups() -> list[dict]:
    """Return cached signal groups."""
    global _SIGNAL_GROUPS
    if _SIGNAL_GROUPS is None:
        _SIGNAL_GROUPS = _load_signal_groups()
    return _SIGNAL_GROUPS


def _apply_signal_group_boost(findings: list[ScanFinding]) -> list[ScanFinding]:
    """Match findings against signal groups and emit synthetic boosted findings.

    For each signal group, count how many of its defined signals have matching
    findings. If the count meets the group's min_signals threshold, append a
    synthetic finding with boosted confidence and the union of matched capability
    tags. Original findings are not removed.
    """
    groups = _get_signal_groups()
    if not groups:
        return findings

    # Build lookup structures from existing findings
    filenames_found: dict[str, ScanFinding] = {}
    dep_packages_found: dict[str, ScanFinding] = {}
    for f in findings:
        fname = Path(f.file_path).name
        filenames_found.setdefault(fname, f)
        if f.scanner_name == "DependencyScanner":
            pkg = re.split(r"[=><~!\[;,\s]", f.match_text.strip().lower(), maxsplit=1)[0]
            if pkg:
                dep_packages_found.setdefault(pkg, f)

    synthetic: list[ScanFinding] = []

    for group in groups:
        framework = group.get("framework", "unknown")
        signals = group.get("signals", [])
        boost = group.get("boost", {})
        min_signals = boost.get("min_signals", 2)
        boosted_confidence = boost.get("boosted_confidence", 0.9)
        max_confidence = boost.get("max_confidence", 0.95)

        matched_signals: list[dict] = []
        matched_findings: list[ScanFinding] = []

        for signal in signals:
            sig_type = signal.get("type")
            pattern = signal.get("pattern", "")

            if sig_type == "file" and pattern in filenames_found:
                matched_signals.append(signal)
                matched_findings.append(filenames_found[pattern])
            elif sig_type == "dependency" and pattern.lower() in dep_packages_found:
                matched_signals.append(signal)
                matched_findings.append(dep_packages_found[pattern.lower()])

        if len(matched_signals) >= min_signals:
            # Compute confidence: boosted_confidence for min_signals, max_confidence for more
            if len(matched_signals) > min_signals:
                confidence = max_confidence
            else:
                confidence = boosted_confidence

            # Union of all matched signals' capability tags
            all_tags: set[str] = set()
            for sig in matched_signals:
                for tag in sig.get("capability_tags", []):
                    all_tags.add(tag)

            # Use the first matched finding's file_path as representative
            rep_path = matched_findings[0].file_path if matched_findings else ""
            signal_names = [s.get("pattern", "") for s in matched_signals]

            synthetic.append(ScanFinding(
                scanner_name="SignalGroupDetector",
                category="framework_detection",
                file_path=rep_path,
                line_number=None,
                match_text=f"{framework} framework detected ({len(matched_signals)} corroborating signals: {', '.join(signal_names)})",
                capability_tag=sorted(all_tags)[0] if all_tags else "llm-api",
                confidence=confidence,
            ))

    findings.extend(synthetic)
    return findings


def _load_tool_services() -> dict[str, list[str]]:
    """Load tool_services.yaml once — maps service categories to package names."""
    import yaml
    rules_dir = Path(__file__).parent / "rules"
    path = rules_dir / "tool_services.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


_TOOL_SERVICES: dict[str, list[str]] | None = None
_TOOL_SERVICE_LOOKUP: dict[str, str] | None = None


def _build_service_lookup() -> dict[str, str]:
    """Build a reverse lookup: package_name -> service_category (cached)."""
    global _TOOL_SERVICES, _TOOL_SERVICE_LOOKUP
    if _TOOL_SERVICE_LOOKUP is not None:
        return _TOOL_SERVICE_LOOKUP
    if _TOOL_SERVICES is None:
        _TOOL_SERVICES = _load_tool_services()
    lookup: dict[str, str] = {}
    for category, packages in _TOOL_SERVICES.items():
        for pkg in packages:
            lookup[pkg.lower()] = category
    _TOOL_SERVICE_LOOKUP = lookup
    return lookup


def _extract_tool_services(findings: list[ScanFinding]) -> list:
    """Match DependencyScanner findings against tool_services.yaml to identify external services."""
    from quin_scanner.models import ToolUsage

    lookup = _build_service_lookup()
    services: list[ToolUsage] = []
    seen: set[str] = set()

    for f in findings:
        if f.scanner_name != "DependencyScanner":
            continue
        # Normalise: "faiss-cpu==1.7.4" → "faiss-cpu"
        raw = f.match_text.strip().lower()
        pkg_name = re.split(r"[=><~!\[;,\s]", raw, maxsplit=1)[0]
        if not pkg_name:
            continue
        category = lookup.get(pkg_name)
        if category and pkg_name not in seen:
            seen.add(pkg_name)
            services.append(ToolUsage(
                tool_name=pkg_name,
                tool_type="external_service",
                service_category=category,
                source_file=f.file_path,
                line_number=f.line_number,
            ))
    return services


def _skill_tool_usages(skill_scanner: SkillScanner | None) -> list[ToolUsage]:
    """Discovered Agent Skills as tool usages (tool_type="skill"), one per name (case-insensitive)."""
    if skill_scanner is None:
        return []
    from quin_scanner.scanners.skills.discovery import is_pseudo_record
    usages: list[ToolUsage] = []
    seen: set[str] = set()
    for assessment in skill_scanner.assessments:
        record = assessment.record
        if is_pseudo_record(record) or record.name.lower() in seen:
            continue
        seen.add(record.name.lower())
        usages.append(ToolUsage(tool_name=record.name, tool_type="skill", source_file=record.skill_md_path,
                                line_number=None))
    return usages


def _build_inventory(
    scanners: list[BaseScanner], skill_scanner: SkillScanner | None, tool_services: list[ToolUsage],
    mcp_tool_sites: list[ToolSite] | None = None,
) -> tuple[Inventory, str | None]:
    """Resolve the scanners' typed evidence into the inventory; on an internal error, weak agents and no tool definitions.

    Any failure (collecting evidence, listing skills, resolving) costs detail, never the report: the fallback keeps
    every agent site collected so far, plus the skills and external services. Paths need no normalising here: the
    scanners take them from the FileIndex, which already uses ``/``.
    """
    agent_sites: list[AgentSite] = []
    tool_sites: list[ToolSite] = list(mcp_tool_sites or [])
    extras: list[ToolUsage] = list(tool_services)
    try:
        for scanner in scanners:
            if isinstance(scanner, EvidenceProducer):
                for item in scanner.evidence():
                    if isinstance(item, AgentSite):
                        agent_sites.append(item)
                    elif isinstance(item, ToolSite):
                        tool_sites.append(item)
        extras = _skill_tool_usages(skill_scanner) + extras
        return resolve_inventory(agent_sites, tool_sites, extras), None
    except Exception as exc:  # noqa: BLE001 - a resolver bug costs detail, never the report
        _log(f"inventory resolution failed: {exc}")
        return fallback_inventory(agent_sites, extras), f"{type(exc).__name__}: {exc}"


def _split_agent_skills(agents: list[AgentProfile], tools: list[ToolUsage]) -> None:
    """An agent's skills are its instance tools whose linked tool is a skill (plan clarification 15).

    Keyed on the linked tool ID, not the name, so an unresolved reference never becomes a skill. Instance tools
    and relationships are left as they are.
    """
    skill_ids = {t.id for t in tools if t.tool_type == "skill"}
    for agent in agents:
        names = {it.name for inst in agent.instances for it in inst.tools if it.tool_id in skill_ids}
        if names:
            agent.skills = sorted(names)
            agent.tools = [n for n in agent.tools if n not in names]
            agent.provenance["skills"] = "static"


# Agents and tools listed to the synthesis LLM; agents beyond the bound get no enrichment (spec §7).
_LLM_INVENTORY_CAP = 30


class _Digest(NamedTuple):
    """The inventory as listed to the synthesis LLM, and what did not fit."""
    agents: list[dict]
    tools: list[dict]
    agent_ids: frozenset[str]
    tool_ids: frozenset[str]
    unlisted_agents: int
    unlisted_tools: int


def _inventory_digest(agent_inventory: Inventory) -> _Digest:
    """The inventory as the LLM sees it, up to the cap each.

    Agents: production first, then by ID. Tools: those without a category first (only they can gain one), then
    production first, then by ID. Only the listed IDs may be enriched.
    """
    agents = sorted(agent_inventory.agents, key=lambda a: (a.scope != "production", a.id))
    tools = sorted(agent_inventory.tools, key=lambda t: (bool(t.service_category), t.scope != "production", t.id))
    listed_agents = agents[:_LLM_INVENTORY_CAP]
    listed_tools = tools[:_LLM_INVENTORY_CAP]
    agent_digest = [
        {"id": a.id, "name": a.name, "scope": a.scope, "instances": len(a.instances),
         "instructions": agent_inventory.instructions.get(a.id, "none"), "tools": a.tools, "skills": a.skills,
         "file": a.source_file}
        for a in listed_agents
    ]
    tool_digest = [
        {"id": t.id, "name": t.tool_name, "type": t.tool_type, "category": t.service_category,
         "file": t.source_file, "line": t.line_number}
        for t in listed_tools
    ]
    return _Digest(
        agents=agent_digest,
        tools=tool_digest,
        agent_ids=frozenset(a.id for a in listed_agents),
        tool_ids=frozenset(t.id for t in listed_tools),
        unlisted_agents=len(agents) - len(listed_agents),
        unlisted_tools=len(tools) - len(listed_tools),
    )


def _apply_enrichment(
    agents: list[AgentProfile],
    tools: list[ToolUsage],
    synthesis: SynthesisResult,
    scanned_paths: set[str],
    listed_agent_ids: frozenset[str] | set[str],
    listed_tool_ids: frozenset[str] | set[str],
) -> tuple[int, int]:
    """Merge LLM enrichment into the items listed to it, by ID.

    Returns (unknown, unlisted): IDs not in the inventory, and IDs in the inventory that were not listed to the
    LLM (it cannot know them from the prompt, so they are not applied).

    Only agent_type, goal and capabilities (each when the LLM supplied a value and the field is not static) and
    appended per-agent risk signals reach an agent (provenance ``risk_signals``: ``llm``, or ``mixed`` when the agent
    already had static ones); only an empty service_category reaches a tool. Names, tools,
    instances, scope, flags and the static signals are never touched. The LLM's evidence refs are validated
    before its signals are appended, so the static T006 refs are left alone.
    """
    by_id = {a.id: a for a in agents}
    unknown = unlisted = 0
    for agent_id, fields in synthesis.enrichment.items():
        agent = by_id.get(agent_id)
        if agent is None:
            unknown += 1
            continue
        if agent_id not in listed_agent_ids:
            unlisted += 1
            continue
        supplied = {
            "agent_type": fields.agent_type if fields.agent_type != "unknown" else None,
            "goal": fields.goal or None,
            "capabilities": list(fields.capabilities) or None,
        }
        for name, value in supplied.items():
            if value is not None and agent.provenance.get(name) != "static":
                setattr(agent, name, value)
                agent.provenance[name] = "llm"
        _validate_evidence_refs(fields.risk_signals, scanned_paths)
        if fields.risk_signals:
            # Every signal already on the agent is static (the resolver's T006).
            agent.provenance["risk_signals"] = "mixed" if agent.risk_signals else "llm"
        agent.risk_signals.extend(fields.risk_signals)
    tools_by_id = {t.id: t for t in tools}
    for tool_id, category in synthesis.tool_enrichment.items():
        tool = tools_by_id.get(tool_id)
        if tool is None:
            unknown += 1
        elif tool_id not in listed_tool_ids:
            unlisted += 1
        elif not tool.service_category:
            tool.service_category = category
    return unknown, unlisted


def _unverified_suggestions(
    items: list[LLMInferredItem], verified_names: Iterable[str], scanned_paths: set[str],
) -> list[LLMInferredItem]:
    """LLM suggestions that are not already verified items of the same kind (names compared normalised and
    case-insensitively); a ``file`` that is not a scanned path is blanked rather than shown."""
    verified = {name.casefold() for name in (clean_name(n) for n in verified_names) if name}
    kept: list[LLMInferredItem] = []
    for item in items:
        name = clean_name(item.name)
        if not name or name.casefold() in verified:
            continue
        kept.append(item if not item.file or item.file in scanned_paths else dataclasses.replace(item, file=""))
    return kept


# Directories that indicate a file is a skill / playbook / instruction set
_SKILL_DIR_NAMES = frozenset({"skills", "playbooks", "recipes", "instructions", "agents"})


def _classify_tool_usages(
    tool_usages: list,
    mcp_servers: list,
) -> None:
    """Classify tool_usages in-place as skill / mcp_tool based on heuristics.

    - Skill: source_file is a .md file inside a skill-like directory
    - MCP tool: tool_name matches a configured MCP server name (tools of implemented servers are typed by the resolver)
    - Everything else keeps its existing tool_type
    """
    # Configured servers only: an implemented server's tools are already typed by the resolver, and its name is often
    # generic ("calculator", "test"), so matching it would retype unrelated tools.
    mcp_names = {s.name.lower() for s in mcp_servers if getattr(s, "source", "config") != "code"}

    for t in tool_usages:
        # Don't reclassify external_service or already-identified skill entries
        if t.tool_type in ("external_service", "skill"):
            continue

        # Skill heuristic: markdown file in a skill-like directory
        if t.source_file and t.source_file.lower().endswith(".md"):
            path_parts = {p.lower() for p in Path(t.source_file).parts[:-1]}
            if path_parts & _SKILL_DIR_NAMES:
                t.tool_type = "skill"
                continue

        # MCP heuristic: tool_name matches an MCP server name
        if t.tool_name.lower() in mcp_names:
            t.tool_type = "mcp_tool"
            continue


def _load_frameworks_lookup() -> dict:
    """Load frameworks_lookup.yaml once."""
    import yaml
    rules_dir = Path(__file__).parent / "rules"
    path = rules_dir / "frameworks_lookup.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


_FRAMEWORKS_LOOKUP: dict | None = None
_FRAMEWORK_TO_PACKAGES: dict[str, list[str]] | None = None


# Folders whose manifests and markers describe an example or a test, not the repository itself.
_SECONDARY_DIR_SEGMENTS = frozenset({
    "examples", "example", "demos", "demo", "docs", "doc",
    "test", "tests", "sample", "samples", "notebooks",
})


def _normalise_package_name(name: str) -> str:
    """PEP 503-style: case and `_`/`.`/`-` runs do not distinguish package names (npm scopes keep their `@` and `/`)."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _declared_package_names(accessor: RepoAccessor, file_index: FileIndex) -> set[str]:
    """Names of the packages this repository publishes: `pyproject.toml` ([project] or [tool.poetry]) and
    `package.json`, outside example, test and docs folders. Unreadable or malformed manifests are skipped."""
    import json
    import tomllib

    names: set[str] = set()
    for path in file_index.all_files():
        filename = Path(path).name
        if filename not in ("pyproject.toml", "package.json"):
            continue
        if {part.lower() for part in Path(path).parts[:-1]} & _SECONDARY_DIR_SEGMENTS:
            continue
        try:
            text = accessor.read_file(path)
            if filename == "package.json":
                data = json.loads(text)
                name = data.get("name") if isinstance(data, dict) else None
            else:
                data = tomllib.loads(text)
                name = data.get("project", {}).get("name") or data.get("tool", {}).get("poetry", {}).get("name")
        except Exception:
            continue
        if isinstance(name, str) and name.strip():
            names.add(_normalise_package_name(name))
    return names


def _detect_framework(findings: list, declared_packages: set[str] | frozenset[str] = frozenset()) -> str:
    """Rule-based framework detection from scanner findings.

    Priority: published package > file markers > code pattern imports > package names.
    A package the repository publishes (``declared_packages``, its own manifest names) says what it IS, even when
    it imports a sibling product somewhere (#84). Code pattern imports rank above dependencies because internal
    imports (e.g. ``from metagpt.xxx``) reveal what the repo is, while dependency listings may include other
    frameworks used as optional integrations.
    """
    global _FRAMEWORKS_LOOKUP
    if _FRAMEWORKS_LOOKUP is None:
        _FRAMEWORKS_LOOKUP = _load_frameworks_lookup()

    file_markers = _FRAMEWORKS_LOOKUP.get("file_markers", {})
    packages = _FRAMEWORKS_LOOKUP.get("packages", {})

    # Pass 0: the repository publishes a framework package (most specific first, as in the lookup)
    if declared_packages:
        for pkg, framework in packages.items():
            if _normalise_package_name(pkg) in declared_packages:
                return framework

    # Pass 1: file markers — skip markers found in example/demo/test dirs
    for f in findings:
        if f.scanner_name == "FrameworkMarkerScanner":
            path_parts = set(Path(f.file_path).parts[:-1])
            if path_parts & _SECONDARY_DIR_SEGMENTS:
                continue  # skip — marker is from a secondary directory, not the primary framework
            fname = Path(f.file_path).name.lower()
            for marker, framework in file_markers.items():
                if fname == marker.lower():
                    return framework

    # Pass 2: code pattern imports — internal imports reveal what the repo IS
    # (e.g. a MetaGPT repo has hundreds of `from metagpt.xxx` imports)
    _CODE_PATTERN_FRAMEWORK_MAP = [
        # MetaGPT — self-imports (from metagpt.xxx)
        (re.compile(r"from\s+metagpt\b", re.IGNORECASE), "MetaGPT"),
        (re.compile(r"import\s+metagpt\b", re.IGNORECASE), "MetaGPT"),
        # Vercel AI SDK — high-signal imports that uniquely identify the framework
        (re.compile(r"from\s+['\"]@ai-sdk/", re.IGNORECASE), "Vercel AI SDK"),
        (re.compile(r"from\s+['\"]ai['\"]", re.IGNORECASE), "Vercel AI SDK"),
        # AutoGen — fallback if dependency names weren't in requirements.txt
        (re.compile(r"from\s+autogen_agentchat", re.IGNORECASE), "AutoGen"),
        (re.compile(r"from\s+autogen_ext", re.IGNORECASE), "AutoGen"),
        (re.compile(r"from\s+autogen_core", re.IGNORECASE), "AutoGen"),
        # Google ADK — self-imports (google.adk.* is a distinctive package path)
        (re.compile(r"from\s+google\.adk\b", re.IGNORECASE), "Google ADK"),
        (re.compile(r"import\s+google\.adk\b", re.IGNORECASE), "Google ADK"),
        # AWS Strands Agents SDK — self-imports
        (re.compile(r"from\s+strands\b", re.IGNORECASE), "Strands Agents"),
        (re.compile(r"import\s+strands\b", re.IGNORECASE), "Strands Agents"),
        (re.compile(r"from\s+strands_tools\b", re.IGNORECASE), "Strands Agents"),
        # Microsoft Agent Framework — self-imports
        (re.compile(r"from\s+agent_framework\b", re.IGNORECASE), "Microsoft Agent Framework"),
        (re.compile(r"import\s+agent_framework\b", re.IGNORECASE), "Microsoft Agent Framework"),
        # LangChain Deep Agents — self-imports
        (re.compile(r"from\s+deepagents\b", re.IGNORECASE), "LangChain Deep Agents"),
        (re.compile(r"import\s+deepagents\b", re.IGNORECASE), "LangChain Deep Agents"),
        # Agno (formerly Phidata) — self-imports
        (re.compile(r"from\s+agno\b", re.IGNORECASE), "Agno"),
        (re.compile(r"import\s+agno\b", re.IGNORECASE), "Agno"),
        # Hugging Face smolagents — self-imports
        (re.compile(r"from\s+smolagents\b", re.IGNORECASE), "smolagents"),
        (re.compile(r"import\s+smolagents\b", re.IGNORECASE), "smolagents"),
        # Mastra — self-imports
        (re.compile(r"from\s+['\"]@mastra/core", re.IGNORECASE), "Mastra"),
        # Browser Use — self-imports
        (re.compile(r"from\s+browser_use\b", re.IGNORECASE), "Browser Use"),
        (re.compile(r"import\s+browser_use\b", re.IGNORECASE), "Browser Use"),
    ]
    code_texts = [
        f.match_text
        for f in findings
        if f.scanner_name == "CodePatternScanner"
    ]
    for pattern, framework in _CODE_PATTERN_FRAMEWORK_MAP:
        for text in code_texts:
            if pattern.search(text):
                return framework

    # Pass 3: package names from DependencyScanner — iterate packages in YAML priority
    # order (most specific first), then search all dep findings for each package.
    # This ensures higher-priority entries win regardless of findings order.
    dep_texts = [
        f.match_text.lower().strip()
        for f in findings
        if f.scanner_name == "DependencyScanner"
    ]
    for pkg, framework in packages.items():
        pkg_lower = pkg.lower()
        for text in dep_texts:
            if (
                text == pkg_lower
                or text.startswith(pkg_lower + "=")
                or text.startswith(pkg_lower + ">")
                or text.startswith(pkg_lower + "<")
                or text.startswith(pkg_lower + "~")
                or text.startswith(pkg_lower + "[")
                or text.startswith(pkg_lower + "^")
                or text.startswith(pkg_lower + "@")
            ):
                return framework

    return "unknown"


def _get_framework_to_packages() -> dict[str, list[str]]:
    """Build and cache reverse map: framework name -> list of package names."""
    global _FRAMEWORK_TO_PACKAGES, _FRAMEWORKS_LOOKUP
    if _FRAMEWORK_TO_PACKAGES is not None:
        return _FRAMEWORK_TO_PACKAGES
    if _FRAMEWORKS_LOOKUP is None:
        _FRAMEWORKS_LOOKUP = _load_frameworks_lookup()
    reverse: dict[str, list[str]] = {}
    for pkg, fw in _FRAMEWORKS_LOOKUP.get("packages", {}).items():
        reverse.setdefault(fw, []).append(pkg.lower())
    _FRAMEWORK_TO_PACKAGES = reverse
    return _FRAMEWORK_TO_PACKAGES


# Matches version specifiers where the operator indicates a lower bound or exact pin.
# Skips versions after < / <= / != (upper bounds / exclusions).
_VERSION_RE = re.compile(
    r"(?:>=|==|~=|~|\^|=)\s*(\d+(?:\.\d+)*)"
    r"|(?<![<!=])(?:^|[\s,\"])\s*(\d+\.\d+(?:\.\d+)*)"
)


def _parse_version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _extract_framework_version(
    framework: str, findings: list,
) -> str | None:
    """Extract the highest base version of the framework from dependency findings.

    Returns the version string (e.g. "0.80.0") or None if not found.
    """
    if framework == "unknown":
        return None

    pkg_names = _get_framework_to_packages().get(framework, [])
    if not pkg_names:
        return None

    versions: list[str] = []
    for f in findings:
        if f.scanner_name != "DependencyScanner":
            continue
        text = f.match_text.lower().strip()
        for pkg in pkg_names:
            if not (
                text == pkg
                or text.startswith(pkg + "=")
                or text.startswith(pkg + ">")
                or text.startswith(pkg + "<")
                or text.startswith(pkg + "~")
                or text.startswith(pkg + "[")
                or text.startswith(pkg + "^")
                or text.startswith(pkg + "@")
                or text.startswith('"' + pkg + '"')
                or text.startswith(pkg + " ")
            ):
                continue
            for m in _VERSION_RE.finditer(f.match_text):
                ver = m.group(1) or m.group(2)
                if ver:
                    versions.append(ver)

    if not versions:
        return None
    return max(versions, key=_parse_version_tuple)


_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _sort_by_severity(signals: list) -> list:
    """Return signals sorted by severity (critical first), preserving original order within a tier."""
    return sorted(
        enumerate(signals),
        key=lambda pair: (_SEVERITY_RANK.get(getattr(pair[1], "severity", "medium"), 2), pair[0]),
    )

def _sorted_repo_signals(signals: list) -> list:
    """Stable sort by severity rank ascending (critical → info)."""
    return [s for _, s in _sort_by_severity(signals)]


def _dedup_repo_signals(repo_signals: list, agents: list) -> list:
    """Drop repo-level risk signals that are already attributed to a specific agent.

    Dedup key: (lowercased+stripped signal text, threat_id). The synthesis prompt
    instructs the LLM not to duplicate per-agent KRIs at repo level; this is the
    deterministic backstop in case it does.
    """
    agent_keys: set[tuple[str, str]] = set()
    for a in agents:
        for s in getattr(a, "risk_signals", []) or []:
            sig = (getattr(s, "signal", "") or "").strip().lower()
            tid = (getattr(s, "threat_id", "") or "").strip().upper()
            if sig:
                agent_keys.add((sig, tid))

    deduped: list = []
    for s in repo_signals:
        sig = (getattr(s, "signal", "") or "").strip().lower()
        tid = (getattr(s, "threat_id", "") or "").strip().upper()
        if (sig, tid) in agent_keys:
            continue
        deduped.append(s)
    return deduped


def _validate_evidence_refs(signals: list, scanned_paths: set[str]) -> None:
    """Drop hallucinated evidence_refs in-place.

    A ref's file_path must appear in `scanned_paths` (the union of all
    file paths that produced a scanner finding) OR carry a non-empty
    source_url (CVE-style refs from VulnChecker). Refs failing both
    checks are removed. The signal itself is kept — empty evidence_refs
    just means the LLM didn't ground the signal in a specific finding.

    This is a precision floor on refs, not a recall gate on signals:
    we never silently drop a signal here.
    """
    for s in signals:
        refs = getattr(s, "evidence_refs", None)
        if not refs:
            continue
        kept = []
        for r in refs:
            path = (getattr(r, "file_path", "") or "").strip()
            url = (getattr(r, "source_url", "") or "").strip()
            if url:
                kept.append(r)
                continue
            if path and path in scanned_paths:
                kept.append(r)
        s.evidence_refs = kept


def _sanitise_model_usages(
    usages: list,
) -> tuple[list, int]:
    """Clean model usages: reject placeholders, filter test files, deduplicate.

    Returns (cleaned_usages, test_model_count).
    """
    from quin_scanner.models import ModelUsage

    from quin_scanner.model_identifier import _split_colon_prefix

    production: list[ModelUsage] = []
    test_count = 0

    for u in usages:
        # "openai:gpt-5.4" is gpt-5.4 from openai: only the code scanner split the prefix (#86)
        provider_hint, name = _split_colon_prefix(u.model_name)
        if provider_hint:
            u.model_name, u.provider = name, provider_hint
        if _is_placeholder_model(u.model_name):
            continue
        if _is_test_path(u.file_path):
            test_count += 1
            continue
        production.append(u)

    # Deduplicate: keep best entry per model_name (prefer known provider over unknown)
    best: dict[str, ModelUsage] = {}
    for u in production:
        key = u.model_name.lower()
        existing = best.get(key)
        if existing is None:
            best[key] = u
        elif existing.provider == "unknown" and u.provider != "unknown":
            # Prefer the entry with a known provider
            best[key] = u

    return list(best.values()), test_count


def _open_llm_provider(config: ScannerConfig):
    """The configured LLM provider, or an error that says how to run without one."""
    try:
        return config.provider_factory()
    except ValueError:
        raise  # unknown provider: the message already names it
    except Exception as e:
        raise RuntimeError(
            f"Cannot start LLM analysis with provider '{config.llm_provider}': {str(e).rstrip('.')}. "
            "Pass --llm-api-key or set the provider's API key variable, "
            "or use --no-llm for static-only scanning."
        ) from e


class ScanOrchestrator:
    """Ties together repo access, file indexing, scanners, LLM synthesis, and reporting."""

    def run(self, accessor: RepoAccessor, config: ScannerConfig, verbose: bool = True) -> ScanReport:
        scan_start = time.monotonic()

        # 0. Load the skills baseline first: a missing/malformed file fails the scan (BaselineError).
        skills_baseline = load_baseline(config.skills_baseline_path) if config.skills_baseline_path else None
        skills_baseline_result: BaselineResult | None = None

        # 0b. Open the LLM provider before any scanning, so a missing key or an unknown provider fails
        # at once instead of after a long scan whose results would be thrown away.
        llm_provider = None if config.no_llm else _open_llm_provider(config)

        # 1. Build file index
        if verbose:
            _log("Indexing files...")
        file_index = FileIndex(accessor)
        file_index.build()
        tracked_accessor = _ReadTrackingAccessor(accessor)
        # Non-scanner readers share the cache but stay out of the scanner read-coverage counters.
        cached_accessor = tracked_accessor.untracked()
        if verbose:
            file_count = len(file_index.all_files())
            _log(f"  {file_count} file{'s' if file_count != 1 else ''} indexed\n")

        # 1b. Opt-in Zino detection. Kept separate from the main scanner set so
        # its evidence never influences AI-application detection or confidence.
        zino_findings: list[ScanFinding] = []
        if config.detect_zino:
            zino_findings = ZinoScanner().scan(cached_accessor, file_index)
            if verbose:
                _log(f"Zino detection: {len(zino_findings)} evidence item(s)\n")

        # 2. Run enabled scanner plugins in parallel
        scanners: list[BaseScanner] = []
        for name in config.enabled_scanners:
            scanner_cls = _SCANNER_REGISTRY.get(name)
            if scanner_cls is not None:
                scanners.append(scanner_cls())

        skill_scanner = next((s for s in scanners if isinstance(s, SkillScanner)), None)
        if skill_scanner is not None:
            skill_scanner.vuln_check_enabled = config.vuln_check_enabled

        if verbose:
            _log(f"Running {len(scanners)} scanners in parallel...")

        all_findings: list[ScanFinding] = []
        findings_by_scanner: dict[str, int] = {}
        completed_results: list[tuple[str, list[ScanFinding]]] = []

        def _run_scanner(scanner: BaseScanner) -> tuple[str, list[ScanFinding]]:
            nonlocal skills_baseline_result
            findings = scanner.scan(tracked_accessor, file_index)
            if scanner is skill_scanner and skills_baseline is not None:
                # Suppress baselined findings before anything sees them (inventory,
                # artifacts, LLM review, promotion), then rebuild the summaries.
                skills_baseline_result = apply_baseline(skill_scanner.assessments, skills_baseline)
                findings = skill_scanner.summary_findings()
            return scanner.name(), findings

        executor = ThreadPoolExecutor()
        try:
            futures = [executor.submit(_run_scanner, s) for s in scanners]
            for done, _ in enumerate(as_completed(futures), start=1):
                if verbose:
                    _progress_bar("Scanners   ", done, len(scanners))
        except BaseException:
            # Ctrl-C (or any failure): stop the scanners at their next file read instead of waiting for them to finish.
            tracked_accessor.cancelled.set()
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True)
        # Merge in scanner order, not completion order: capped lists keep a prefix, so
        # thread timing must not decide which findings survive.
        for future in futures:
            scanner_name, findings = future.result()
            all_findings.extend(findings)
            if findings:
                findings_by_scanner[scanner_name] = len(findings)
            completed_results.append((scanner_name, findings))

        # Print per-scanner summary after progress bar completes
        if verbose:
            for name, findings in completed_results:
                n = len(findings)
                label = "artifact" if n == 1 else "artifacts"
                _log(f"  [ ✓ ] {name:<30} {n} {label}")
            _log("")

        # Preserve every raw scanner observation for complete inventory, even
        # when report artifacts are later deduplicated or LLM context is capped.
        inventory = [finding.to_dict() for finding in all_findings]
        coverage = {
            **file_index.coverage(),
            **tracked_accessor.coverage(),
            "scanners_enabled": len(scanners),
            "scanners_completed": len(completed_results),
            "scanners_with_findings": sum(bool(findings) for _, findings in completed_results),
        }
        if skill_scanner is not None:
            coverage.update(skill_scanner.coverage())

        # 2b. Deduplicate findings by (file_path, line_number, capability_tag)
        all_findings = self._deduplicate(all_findings)

        # 2c. Apply signal group corroboration boost
        all_findings = _apply_signal_group_boost(all_findings)

        # 3. Compute aggregate metrics
        is_ai = any(f.confidence >= _CONFIDENCE_THRESHOLD for f in all_findings)
        confidence = self._aggregate_confidence(all_findings)
        capability_tags = sorted(
            {f.capability_tag for f in all_findings if f.capability_tag}
        )

        # 4. Direct extraction — no LLM needed
        # Read from the config files themselves (name and transport); the finding-text route is only a fallback.
        mcp_servers = (
            discover_mcp_servers(tracked_accessor, file_index) if "mcp" in config.enabled_scanners else []
        ) or _extract_mcp_servers(all_findings)
        # Servers the repository implements (source: code), and their tools as inventory evidence.
        mcp_tool_sites: list[ToolSite] = []
        if "mcp" in config.enabled_scanners:
            implemented, mcp_tool_sites = discover_implemented_mcp_servers(cached_accessor, file_index)
            mcp_servers = mcp_servers + implemented
            # Capability findings for implemented servers (#120). Added after discovery, which needs the scan's
            # file index; each is distinct (one server and signal), so they skip deduplication.
            risk_findings = implemented_mcp_risk_findings(implemented)
            if risk_findings:
                all_findings.extend(risk_findings)
                inventory.extend(f.to_dict() for f in risk_findings)
                findings_by_scanner["MCPScanner"] = findings_by_scanner.get("MCPScanner", 0) + len(risk_findings)
        # Stable IDs (#122) before the inventory is resolved: implemented MCP tools link to their server's ID.
        assign_mcp_server_ids(mcp_servers)
        infra = _extract_infra(all_findings)
        tool_services = _extract_tool_services(all_findings)

        # 4b. The inventory of record: agents with instances, tools and agent-tool links from static evidence only.
        agent_inventory, inventory_error = _build_inventory(scanners, skill_scanner, tool_services, mcp_tool_sites)
        # Classify tool types and split agent skills now, so the synthesis LLM sees the inventory as reported.
        _classify_tool_usages(agent_inventory.tools, mcp_servers)
        _split_agent_skills(agent_inventory.agents, agent_inventory.tools)

        # 5. Identify model usage
        if verbose:
            _log("\nIdentifying model usage...")
        from quin_scanner.model_identifier import ModelIdentifier
        identifier = ModelIdentifier()
        model_usages = identifier.identify(cached_accessor, file_index)
        if verbose:
            n = len(model_usages)
            _log(f"  {n} model{'s' if n != 1 else ''} found")

        # 5b. Sanitise model usages: reject placeholders, filter test files, deduplicate
        model_usages, test_model_count = _sanitise_model_usages(model_usages)

        # LLM inference endpoint addresses (credentials redacted at extraction time)
        from quin_scanner.endpoint_identifier import EndpointIdentifier
        llm_endpoints = [
            e for e in EndpointIdentifier().identify(cached_accessor, file_index)
            if not _is_test_path(e.file_path)
        ]

        # 5c. Rule-based framework candidate (passed to synthesis as anchor)
        framework_candidate = _detect_framework(all_findings, _declared_package_names(cached_accessor, file_index))
        if verbose and test_model_count:
            _log(f"  {test_model_count} test-file model reference{'s' if test_model_count != 1 else ''} excluded")

        # 6. LLM synthesis (two-pass: classification → synthesis)
        synthesis: SynthesisResult | None = None
        classification: ClassificationResult | None = None
        llm_errors: list[str] = []
        skills_provider = None
        digest: _Digest | None = None
        if not config.no_llm:
            summaries = _pre_summarise(all_findings)
            provider = llm_provider
            skills_provider = provider
            if verbose:
                _log("\nRunning risk classification (pass 1)...")

            # Pass 1: Classification — system type + relevant threats
            classification_agent = ClassificationAgent(provider)
            try:
                classification = classification_agent.classify(
                    scanner_summaries=summaries,
                    capability_tags=capability_tags,
                    on_progress=lambda msg: _log(f"  {msg}") if verbose else None,
                )
                if verbose:
                    types_str = ", ".join(classification.system_types)
                    n_threats = len(classification.relevant_threats)
                    _log(f"  system types: {types_str}  |  {n_threats} threat{'s' if n_threats != 1 else ''} relevant")
            except Exception as e:
                err = f"ClassificationAgent: {type(e).__name__}: {e}"
                llm_errors.append(err)
                if verbose:
                    _log(f"  [!] Classification failed: {e} — continuing without threat filtering")

            # Pass 2: Synthesis — full report with filtered KRIs
            agent = SynthesisAgent(provider)
            if verbose:
                _log("\nRunning synthesis analysis (pass 2)...")

            _synthesis_step = [0]
            _SYNTHESIS_STEPS = 3  # building evidence, calling LLM, parsing result

            def _synthesis_progress(_msg: str) -> None:
                _synthesis_step[0] += 1
                _progress_bar("Synthesis  ", _synthesis_step[0], _SYNTHESIS_STEPS)

            digest = _inventory_digest(agent_inventory)
            evidence_facts = EvidenceFacts(
                system_types=frozenset(classification.system_types if classification else []),
                capability_tags=frozenset(capability_tags),
                # Servers implemented only in test or example code do not make the repository MCP-enabled.
                mcp_servers_count=sum(1 for s in mcp_servers if s.source != "code" or s.scope == "production"),
                agent_instances_count=len(agent_inventory.agents),
                tool_definitions_count=sum(1 for t in agent_inventory.tools if t.tool_type == "tool_definition"),
                external_service_categories=frozenset(
                    t.service_category for t in agent_inventory.tools
                    if t.tool_type == "external_service" and t.service_category
                ),
                cloud_llm_count=sum(
                    1 for m in model_usages
                    if (m.provider or "").lower() in CLOUD_LLM_PROVIDERS
                ),
            )

            try:
                synthesis = agent.synthesize(
                    scanner_summaries=summaries,
                    model_usages=model_usages,
                    capability_tags=capability_tags,
                    on_progress=_synthesis_progress if verbose else None,
                    framework_candidate=framework_candidate,
                    agent_inventory=digest.agents or None,
                    tool_inventory=digest.tools or None,
                    classification=classification,
                    evidence_facts=evidence_facts,
                )
                # Apply LLM confidence adjustment
                if synthesis.confidence_adjustment:
                    confidence = round(
                        min(0.99, max(0.0, confidence + synthesis.confidence_adjustment)), 4
                    )
                # LLM may override is_ai if it has strong signal
                if synthesis.is_ai_application:
                    is_ai = True
                if verbose:
                    n_enriched = len(synthesis.enrichment)
                    n_risks = len(synthesis.risk_signals)
                    agent_risks = sum(len(e.risk_signals) for e in synthesis.enrichment.values())
                    _log(f"  LLM framework: {synthesis.framework}  |  {n_enriched} agent{'s' if n_enriched != 1 else ''} enriched")
                    _log(f"  risks: {n_risks} system-wide, {agent_risks} agent-specific")
            except Exception as e:
                err = f"SynthesisAgent: {type(e).__name__}: {e}"
                llm_errors.append(err)
                if verbose:
                    _log(f"\n  [!] LLM synthesis failed: {e}")
                    _log("      Run with --no-llm to skip synthesis, or check your --llm-provider / API key.")

        # 6b. Optional LLM review of skill findings (fails soft; static results stand).
        if skill_scanner is not None and skills_provider is not None and skill_scanner.assessments:
            llm_errors.extend(review_skills(skill_scanner.assessments, skills_provider))

        scan_duration = round(time.monotonic() - scan_start, 3)

        if verbose:
            status = "AI application detected" if is_ai else "No AI application detected"
            _log(f"\n{status}  |  confidence: {confidence}  |  {len(all_findings)} artifacts  |  {scan_duration}s\n")

        metadata: dict = {
            "scan_duration_seconds": scan_duration,
            "file_count": len(file_index.all_files()),
            "artifact_count": len(all_findings),
            "artifacts_by_scanner": findings_by_scanner,
            "test_model_usages_count": test_model_count,
        }
        if llm_errors:
            metadata["llm_errors"] = llm_errors
        if config.no_llm:
            metadata["analysis"] = "static-only"
        if inventory_error:
            metadata["inventory_error"] = inventory_error
        if digest is not None and digest.unlisted_agents:
            metadata["llm_unenriched_agents"] = digest.unlisted_agents
        if digest is not None and digest.unlisted_tools:
            metadata["llm_unlisted_tools"] = digest.unlisted_tools

        # ── Deterministic post-processing ──────────────────────────────────────
        # Apply after synthesis. Static evidence is the record (framework, inventory); the remaining
        # rules fill gaps when the LLM left fields empty or returned 'unknown'.

        # Rule 1: framework — the rule-based candidate is the framework of record. The LLM only fills it
        # in when static detection found nothing; a different LLM answer is kept as a suggestion.
        llm_framework = ((synthesis.framework if synthesis else "") or "unknown").strip() or "unknown"
        if framework_candidate != "unknown":
            pp_framework = framework_candidate
            metadata["framework_source"] = "static"
        else:
            pp_framework = llm_framework
            if pp_framework != "unknown":
                metadata["framework_source"] = "llm"

        # Rule 1b: append framework version from dependency manifests, but only
        # if the string doesn't already include one (e.g. an LLM answer "CrewAI 0.130.0").
        # parse_framework_ref returns a FrameworkRef when the string already has
        # a parseable version + a known ecosystem mapping; in that case skip
        # the dep-based lookup which would otherwise miss the package-name key.
        if parse_framework_ref(pp_framework) is None:
            fw_version = _extract_framework_version(pp_framework, all_findings)
            if fw_version:
                pp_framework = f"{pp_framework} {fw_version}"
        if (
            metadata.get("framework_source") == "static"
            and llm_framework != "unknown"
            and llm_framework.casefold() not in {framework_candidate.casefold(), pp_framework.casefold()}
        ):
            metadata["llm_framework"] = llm_framework

        # Rule 1c: check detected framework+version against OSV.dev and
        # (optionally) an LLM web search for CVEs / advisories. Failures
        # degrade gracefully (warning only). Gate on the same parser that
        # VulnChecker uses internally — if it can't produce a FrameworkRef,
        # the check would no-op anyway.
        pp_vulnerabilities: list[Vulnerability] = []
        if config.vuln_check_enabled and parse_framework_ref(pp_framework) is not None:
            if verbose:
                has_web = bool(config.vuln_search_provider)
                sources = "OSV.dev + web search" if has_web else "OSV.dev"
                _log(f"\nChecking vulnerabilities ({sources}) for {pp_framework}...")
            # Rough expected wall-clock: OSV is typically fast (<1s); web
            # search usually 2–4s. Use half the configured timeouts so the
            # bar fills at a realistic pace for typical responses.
            expected_seconds = config.vuln_osv_timeout / 2
            if config.vuln_search_provider:
                expected_seconds += config.vuln_web_timeout / 2
            try:
                pp_vulnerabilities = _run_with_animated_progress(
                    "Vuln check ",
                    lambda: VulnChecker(config).check(pp_framework),
                    expected_seconds=expected_seconds,
                    verbose=verbose,
                ) or []
                if verbose:
                    n = len(pp_vulnerabilities)
                    _log(f"  {n} vulnerabilit{'y' if n == 1 else 'ies'} found")
            except Exception as _exc:  # noqa: BLE001
                _log(f"vuln check failed for {pp_framework}: {_exc}")

        # Signals cite these paths; LLM evidence refs must point at a file that produced a finding.
        _scanned_paths: set[str] = {f.file_path for f in all_findings if f.file_path}

        # Rule 2: the inventory of record. Agents (with instances), tools and agent-tool links come from static
        # evidence only (inventory/resolver.py); no caps. The LLM may enrich them by ID; it never adds, renames
        # or removes items.
        pp_agents = agent_inventory.agents
        pp_tool_usages = agent_inventory.tools
        llm_inferred_agents: list[LLMInferredItem] = []
        llm_inferred_tools: list[LLMInferredItem] = []
        if synthesis and digest is not None:
            unknown_ids, unlisted_ids = _apply_enrichment(
                pp_agents, pp_tool_usages, synthesis, _scanned_paths, digest.agent_ids, digest.tool_ids,
            )
            if unknown_ids:
                metadata["llm_unknown_ids"] = unknown_ids
            if unlisted_ids:
                metadata["llm_unlisted_ids"] = unlisted_ids
            llm_inferred_agents = _unverified_suggestions(
                synthesis.suggested_agents, (a.name for a in pp_agents), _scanned_paths,
            )
            llm_inferred_tools = _unverified_suggestions(
                synthesis.suggested_tools, (t.tool_name for t in pp_tool_usages), _scanned_paths,
            )

        # Rule 5: summary — generate a deterministic fallback when synthesis returned empty
        pp_summary = (synthesis.summary if synthesis else "") or ""
        if not pp_summary:
            tags_str = ", ".join(capability_tags) if capability_tags else "AI"
            if pp_framework != "unknown":
                pp_summary = (
                    f"{pp_framework} repository detected as an AI application "
                    f"with capabilities: {tags_str}."
                )
            elif is_ai:
                pp_summary = f"AI application with detected capabilities: {tags_str}."
        # ── End post-processing ────────────────────────────────────────────────

        # Validate the LLM's repo-level evidence_refs against actual scanner findings before any
        # signal-level processing — drops file paths the LLM hallucinated so
        # downstream consumers (HTML report deep-links) only see real paths.
        # Static agent signals (T006) are not validated: they cite instance sites, which may have no finding.
        if synthesis:
            _validate_evidence_refs(synthesis.risk_signals, _scanned_paths)

        # Repo-level risk signals from synthesis, with dedup against per-agent signals.
        pp_risk_signals = _dedup_repo_signals(
            list(synthesis.risk_signals) if synthesis else [],
            pp_agents,
        )

        # Promote critical / high vulnerabilities into the repo-level risk signals
        # so they surface in the main risk narrative alongside other findings.
        # CVE severity is preserved on the RiskIndicator so the report can sort
        # by it and the developer sees criticals before governance truisms.
        # Pull the supply-chain control label from the taxonomy (single source
        # of truth) instead of hardcoding — the prior "C002: Patch & Dependency
        # Hygiene" string was wrong on two counts: C002 is "Output Validation
        # & Handling", and "Patch & Dependency Hygiene" is not a control name
        # that exists in the taxonomy. The canonical control for CVEs is C004.
        _cve_control_label = get_control_label("C004")
        for _v in pp_vulnerabilities:
            if _v.severity in ("critical", "high"):
                _cve = _v.cve_id or "CVE-unknown"
                _sum = (_v.summary or "")[:160]
                # Backfill evidence_refs from the CVE advisory URL — gives
                # the developer a click-through to the canonical source.
                _refs = (
                    [EvidenceRef(scanner="VulnChecker", source_url=_v.source_url)]
                    if _v.source_url else []
                )
                pp_risk_signals.append(RiskIndicator(
                    signal=f"{_v.severity.upper()} vulnerability {_cve}: {_sum}",
                    recommended_controls=[_cve_control_label],
                    threat_id="T003",
                    severity=_v.severity,
                    evidence_refs=_refs,
                ))

        # Promote high/critical (non-disputed) skill findings into repo-level risk signals.
        if skill_scanner is not None:
            pp_risk_signals.extend(promote_skill_findings(skill_scanner.assessments))

        # Final pass: stable sort by severity so critical/high CVEs surface first.
        pp_risk_signals = _sorted_repo_signals(pp_risk_signals)

        # Cap to a precision-floor — the cut keeps the highest-severity entries
        # because the sort already moved them to the front. Configurable via
        # ScannerConfig.max_repo_risk_signals; None / <=0 disables the cap.
        cap = config.max_repo_risk_signals
        if cap is not None and cap > 0 and len(pp_risk_signals) > cap:
            pp_risk_signals = pp_risk_signals[:cap]

        if skill_scanner is not None and skill_scanner.notes:
            metadata["skills_notes"] = skill_scanner.notes[:50]
        if skills_baseline is not None:
            # Skills scanner disabled: nothing matched, every entry is stale.
            metadata["skills_baseline"] = baseline_metadata(
                config.skills_baseline_path,
                skills_baseline_result or apply_baseline([], skills_baseline),
            )
        # Content hashes to match a running agent to this repository. The stats go in the metadata so a cut-off list is visible.
        file_hashes, file_hash_stats = compute_file_fingerprint(tracked_accessor, file_index)
        metadata["file_hash_stats"] = file_hash_stats
        metadata["read_cache"] = tracked_accessor.cache_stats()

        governance = None
        if config.detect_zino:
            # A detected framework (langchain, crewai, ...) makes it an AI application for this purpose
            # even when the overall AI confidence fell short: with no Zino evidence it is ungoverned.
            governance = classify_governance(is_ai or pp_framework != "unknown", zino_findings)
            metadata["zino_detection"] = "enabled"

        return ScanReport(
            repo_path=accessor.repo_identifier(),
            scan_timestamp=datetime.now(timezone.utc).isoformat(),
            is_ai_application=is_ai,
            confidence=confidence,
            capability_tags=capability_tags,
            framework=pp_framework,
            summary=pp_summary,
            agents=pp_agents,
            tool_usages=pp_tool_usages,
            risk_signals=pp_risk_signals,
            mcp_servers=mcp_servers,
            infra=infra,
            vulnerabilities=pp_vulnerabilities,
            artifacts=all_findings,
            model_usages=model_usages,
            agent_tool_relationships=agent_inventory.relationships,
            llm_inferred_agents=llm_inferred_agents,
            llm_inferred_tools=llm_inferred_tools,
            inventory=inventory,
            coverage=coverage,
            llm_endpoints=llm_endpoints,
            metadata=metadata,
            file_hashes=file_hashes,
            governance=governance,
            skills=list(skill_scanner.assessments) if skill_scanner is not None else [],
        )

    @staticmethod
    def _deduplicate(findings: list[ScanFinding]) -> list[ScanFinding]:
        """Deduplicate findings by (file_path, line_number, capability_tag).

        When multiple scanners report the same signal at the same location,
        keep only the finding with the highest confidence. On a tie the specific
        scanner wins over the generic CodePatternScanner, whatever the input order.
        """
        def rank(f: ScanFinding) -> tuple[float, bool]:
            return (f.confidence, f.scanner_name != "CodePatternScanner")

        best: dict[tuple, ScanFinding] = {}
        mcp: dict[tuple, dict[tuple, ScanFinding]] = {}
        for f in findings:
            key = (f.file_path, f.line_number, f.capability_tag)
            if key not in best or rank(f) > rank(best[key]):
                best[key] = f
            if f.scanner_name == "MCPScanner":
                mcp.setdefault(key, {}).setdefault((f.category, f.match_text), f)
        kept: list[ScanFinding] = []
        for key, winner in best.items():
            if winner.scanner_name == "MCPScanner":
                # Each MCP finding is one server or one of its risk signals. Config entries have no line, so keyed on
                # location alone only the first server of each config file survived, and none of its risk findings.
                kept.extend(mcp[key].values())
            else:
                kept.append(winner)
        return kept

    @staticmethod
    def _aggregate_confidence(findings: list[ScanFinding]) -> float:
        """Compute aggregate confidence from a list of findings.

        Uses the highest single-finding confidence as the base, then applies a
        small corroboration boost for each additional independent scanner that
        confirms AI presence. Capped at 0.99 to avoid expressing false certainty.

        Examples:
            1 finding  @ 0.95              → 0.95
            2 scanners @ 0.95, 0.90        → min(0.99, 0.95 + 0.03) = 0.98
            5+ scanners                    → capped at 0.99
        """
        if not findings:
            return 0.0
        max_conf = max(f.confidence for f in findings)
        distinct_scanners = len({f.scanner_name for f in findings})
        # 0.03 boost per additional corroborating scanner, max 3 boosts
        corroboration = 0.03 * min(distinct_scanners - 1, 3)
        return round(min(0.99, max_conf + corroboration), 4)
