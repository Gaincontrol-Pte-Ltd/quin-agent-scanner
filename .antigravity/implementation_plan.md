# 30-Day Technical Implementation Plan (Q1 Foundation)

This document maps out the specific engineering tasks for the next 30 days to build the foundations defined in the [Strategic Technical Roadmap](file:///Users/vinod/website/quin-agent-scanner/.antigravity/roadmap_2026.md).

---

## Days 1–10: Modernize Visualization & Build Pipelines
**Goal:** Extract UI components and decouple reporting templates from Python code.

### Task 1: Decouple Report Generation
*   **Target Files:**
    *   [html_template.py](file:///Users/vinod/website/quin-agent-scanner/src/quin_scanner/html_template.py) — deprecate hardcoded string.
    *   [report.py](file:///Users/vinod/website/quin-agent-scanner/src/quin_scanner/report.py) — adapt to load index.html template from package data.
*   **Execution Steps:**
    1.  Create `src/quin_scanner/templates/` folder.
    2.  Migrate the HTML, CSS, and JS from `html_template.py` into a single standalone `report_template.html` (or build static assets from React if applicable).
    3.  Use Jinja2 or simple Python format placeholders to inject the JSON results into the template structure.

### Task 2: Standardize React Build Pipeline
*   **Target Files:**
    *   [ui/frontend/package.json](file:///Users/vinod/website/quin-agent-scanner/ui/frontend/package.json)
    *   [ui/frontend/vite.config.ts](file:///Users/vinod/website/quin-agent-scanner/ui/frontend/vite.config.ts)
*   **Execution Steps:**
    1.  Clean up build configurations to produce standard, optimized production bundles in `ui/frontend/dist/`.
    2.  Add linting (`eslint`) and formatting (`prettier`) targets to the pipeline.

---

## Days 11–20: Security Hardening & SSRF Protections
**Goal:** Address critical vulnerabilities in the backend.

### Task 1: SSRF Sandbox & Target Validation
*   **Target Files:**
    *   [ui/backend/main.py](file:///Users/vinod/website/quin-agent-scanner/ui/backend/main.py)
    *   [repo_accessor.py](file:///Users/vinod/website/quin-agent-scanner/src/quin_scanner/repo_accessor.py)
*   **Execution Steps:**
    1.  Implement a strict URL and file schema verification helper in `main.py` and `repo_accessor.py`.
    2.  Restrict git operations to `https://github.com/` and other enterprise-approved VCS hosts only.
    3.  Sanitize terminal target inputs to prevent shell injection or unintended directory traversal.

### Task 2: API Authentication and Token Management
*   **Target Files:**
    *   [ui/backend/main.py](file:///Users/vinod/website/quin-agent-scanner/ui/backend/main.py)
*   **Execution Steps:**
    1.  Introduce standard Bearer Token auth middleware in FastAPI.
    2.  Disallow users from supplying API keys or GitHub tokens in the request payload; instead, configure keys exclusively via server-side environment variables or secret vaults.

---

## Days 21–30: Dynamic Rule Engines & CLI Configuration
**Goal:** Enable configurability and custom policy definition.

### Task 1: External Rule Loading
*   **Target Files:**
    *   [config.py](file:///Users/vinod/website/quin-agent-scanner/src/quin_scanner/config.py)
    *   [orchestrator.py](file:///Users/vinod/website/quin-agent-scanner/src/quin_scanner/orchestrator.py)
*   **Execution Steps:**
    1.  Add `--rules-path` flag to CLI arguments and configure parser in `config.py`.
    2.  Allow rules to override default risk weights and categories defined in `src/quin_scanner/rules/risk_taxonomy.yaml`.
