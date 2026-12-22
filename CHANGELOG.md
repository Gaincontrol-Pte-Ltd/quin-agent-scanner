# Changelog

All notable changes to Quin Agent Scanner are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Changed

- The README has a GitHub Marketplace badge that links to the Action's listing.
- The README opens with a one-line summary, the demo GIF, a three-line quick start and a link to the example reports, and has new PyPI version, PyPI downloads, CI and GitHub stars badges. "Scan a skill before installing it" now comes before "Zino governed-agent detection", the "Demo" section is now "Report Walkthrough", and the as-is disclaimer and "About Gaincontrol" have moved to the end. No content was removed.
- The example reports are published on GitHub Pages at [gaincontrol-pte-ltd.github.io/quin-agent-scanner](https://gaincontrol-pte-ltd.github.io/quin-agent-scanner/) by a new `pages.yml` workflow, with a landing page in `.github/pages/index.html`.
- The PyPI package has more keywords (`ai-security`, `agentic-ai`, `mcp`, `model-context-protocol`, `agent-skills`, `prompt-injection`, `sarif`, `cyclonedx`, `ai-bom`, `owasp`), and its author is now Gaincontrol.
- The Discussions link in `CONTRIBUTING.md` points to this repository instead of an old organization name.

### Removed

- Internal planning notes (`.antigravity/`) are no longer in the repository.

### Detection changes

- Detect Hugging Face smolagents from Python imports and dependency declarations, with PyPI package mapping for vulnerability lookups (#145).

- **Risk findings for MCP servers the repository implements (#120).** Each MCP server found in code (`mcp_servers[]` with `source: code`) now gets an `mcp_risk` artifact per capability it shows: internet access, file write, code execution or credential access. The finding is at the server's constructor line, and its text names the server's scope (production, test or example) and the tools that raised it, for example `Implemented MCP server 'ops' (production) has code execution capability: run_command`. Test and example servers get findings too, so filter on the scope when you only want production code.
- **MCP capabilities are read from whole words.** The server name and each tool name are split into words, and a capability needs a telling word (`fetch`, `filesystem`, `shell`, `vault`) or an action next to its object (`edit_file`, `run_command`, `browser_navigate`, `get_api_key`). Substring matching flagged `write_email` as file write, `get_secret_word` as credential access, `run_agent` as code execution and `open_nodes` ("node") as code execution; on the quality corpus 13 of its 21 findings for implemented servers were wrong, and the new rules give 6, all right. Configured servers use the same rules, so some config entries gain or lose an `mcp_risk` finding (a server named `brave-search` no longer counts as internet access just for "search", for example).

### Fixed

- **Every configured MCP server and its risk findings reach `artifacts`.** Config entries have no line number, so deduplication by location kept only the first server of each MCP config file and dropped every `mcp_risk` finding; they were only in the raw `inventory`. `mcp_servers` was not affected.

## [1.1.1] — 2026-12-16

**Patch release so the GitHub Action can be listed on the GitHub Marketplace.** The report schema (`schema_version` 1.1), CLI, exit codes, rule IDs, config, baseline and Action inputs and outputs are unchanged from `1.1.0`, and scan results are identical. The Action's `description` now fits the Marketplace limit, and the README and version examples are brought up to date.

### Changed

- **The GitHub Action can be listed on the GitHub Marketplace.** Its `description` in `action.yml` is now under the Marketplace's 125-character limit (it was 126). The README opens its Quick Start with the Action, which the Marketplace page shows, and its feature table now lists the CycloneDX AI-BOM and the regulatory references added in 1.1.0. Inputs, outputs and behaviour are unchanged.
- Documentation and the `action.yml` help text use 1.1.0 in their version examples instead of 0.1 betas and 1.0.0, and the workflow snippets use the same action versions as this repository's workflows (#137).
- CI runs the macOS tests on Python 3.13 only, because GitHub's hosted macOS runners were often short of capacity; Linux and Windows still run Python 3.11, 3.12 and 3.13 (#136). Nothing changes for users.

## [1.1.0] — 2026-12-16

**First minor release of 1.x, with report schema 1.1.** Every schema change is additive, so 1.0 reports still validate and 1.0 consumers keep working; exit codes, rule IDs, config, baseline and Action interfaces are unchanged, and the CLI only gains options (`--format`, `-o cyclonedx`); its one behaviour change, the format following the `-f` extension, only affects runs whose file name did not match its content. The highlights: the agent and tool inventory now comes from static evidence, with stable IDs and every place each agent is created (the LLM only enriches it); `--format cyclonedx` writes a CycloneDX 1.6 AI-BOM; each control carries an informative crosswalk to the EU AI Act, ISO/IEC 42001 and the NIST AI RMF; MCP servers implemented in the repository are listed with their tools, transport and IDs; `owner/repo` scans download one archive and the code-pattern scan skips rules that cannot match, so both are much faster; and `--format` is a long alias for `-o`. **Results move a lot for some repositories** (no more caps; test and example code included and tagged by `scope`): see *Detection changes* before comparing reports with 1.0.x.

### Added

- **Unnamed CrewAI agents are shown by their role (#118).** A CrewAI `Agent(role="Senior Researcher", ...)` without `name=` has no literal name, so it is a weak agent (`name: ""`, ID `agent:@<path>#<n>`) and used to appear as "Unnamed Agent". Such an agent now has an optional, display-only `label`: the literal `role=` (normalised like names), when `Agent` is imported from `crewai`. The HTML report shows it as the agent's title with a muted "(role, unnamed)" hint (also in the Agent ↔ Tools table), the CycloneDX AI-BOM uses it as the component `name` and adds a `quin:label` property, and SARIF messages name the agent by it. The agent's identity, `id`, `name`, instance grouping, flags and risk signals are unchanged, and strong agents get no label. `label` is optional in the report schema and present only when set.
- **`--format` is a long alias for `-o`** on `scan`, `scan-batch`, `scan-org` and `skills scan` (#104). In many tools `-o` is the output file; in Quin it is the format and `-f` the file, and both letters are frozen in 1.x. `--format json -f report.json` now reads the way most people expect. `-o` and `--output` keep working unchanged, and `skills baseline -o FILE` (where `-o` is the file) is not affected.
- **Agents and their instances.** Each entry in `agents` is now one logical agent, identified by its name and instructions, with an `instances` list of every place in the code that creates it (file, line, scope, model, the tools passed there, and `multiplicity: many` when created inside a loop). New agent fields: `id`, `identity` (`strong` with a literal name, `weak` without), `scope`, `flags`, `provenance`, `instances`. New instance field `tools_known`: `false` when the tools are not statically known (for example `tools=get_tools()`), so an empty `tools` list then means "unknown", not "no tools". `tool_usages` and `agent_tool_relationships` gain stable IDs (`id`, `agent_id`, `instance_id`, `tool_id`) and `tool_usages` a `scope`. IDs never contain line numbers or prompt text, so unrelated edits do not change them: `agent:<name>`, `agent:<name>@<path>` when two different agents share a name, `agent:@<path>#<n>` for an agent without a literal name; `tool:<name>`, or `tool:<name>@<path>` when several files define the name.
- **Tool differences between instances.** When instances of the same agent are given different tools, the agent is flagged `tool_divergence`; when they are production instances it also carries a medium-severity T006 risk signal (Excessive Permissions & Privilege Abuse) that appears in SARIF. Instances whose tools are not statically known are not compared. Other flags: `model_divergence` (informational), `name_collision` and `ambiguous_instance`.
- **HTML Agents tab:** each agent shows its instances in a table by tool with the differing tools highlighted (among production instances, or among all instances when none is in production; `?` where an instance's tools are unknown), its flags and scope, a Production / Test / Example / All filter, and the LLM's unverified suggestions in a separate list.
- `llm_inferred_agents` and `llm_inferred_tools`: agents and tools the LLM suggested that Quin found no code evidence for (`name`, `evidence`, `file`). They are listed separately and are never part of the inventory; a suggestion whose name matches a verified agent (or, for tools, a verified tool) is dropped, and a `file` that Quin did not scan is left empty.
- Report schema **1.1**. Every change is additive and the new fields are optional in `docs/schema/report-1.json`, so 1.0 reports still validate and 1.0 consumers keep working. The `skills scan -o json` envelope also reports `schema_version` `1.1`; its shape is unchanged.
- **MCP servers implemented in the repository (#71).** `mcp_servers` used to list only servers named in MCP client configuration files (`.mcp.json`, `claude_desktop_config.json`, ...), so a repository that builds MCP servers reported none of them. Each entry now has a `source`: `config` for those, `code` for a server the repository implements: in Python `FastMCP(...)` or `MCPServer(...)` (from `mcp.server...` or `fastmcp`) and the low-level `Server(...)` (only when imported from `mcp.server` or `mcp.server.lowlevel`), in TypeScript/JavaScript `new McpServer(...)` and `new Server(...)` imported from `@modelcontextprotocol/sdk` or `@modelcontextprotocol/server`. A `code` entry also has `line`, `scope`, `language`, `sdk` and `tools`, the names of the tools registered on it (`@server.tool`, `server.tool(...)`, `server.registerTool(...)`, and the `Tool(name=...)` or `{ name: ... }` entries a low-level server lists), including tools registered in another file on a server passed in or imported. Its `name` is the literal given to the constructor, else the nearest `pyproject.toml` or `package.json` name, else the directory name; its `transport` is read from how the same file runs the server (#120), else `unknown`. Each tool is also a `tool_usages` entry of type `mcp_tool` with an ID and scope like any other tool. Servers built only in test or example code are listed with their scope but do not count towards the MCP-related risk categories. The HTML report shows an Implemented / Configured column in its MCP table. The new fields are optional in the schema, so 1.0 reports still validate.
- **Stable IDs for MCP servers (#122).** Every `mcp_servers` entry, configured or implemented, has an `id` with the scheme agents and tools use: `mcp:<name>` when no other entry has the name, `mcp:<name>@<source_file>` when several do, and `mcp:<name>@<source_file>#<n>` (from 1, by line) when several also share the file. IDs carry no line number otherwise, so editing a file does not change them, and they do not depend on file order. A tool usage of type `mcp_tool` registered on an implemented server has a `server_id` linking to that server (none when the tool is registered on several servers in its file). In the AI-BOM the server ID is the service's `bom-ref` (it was `service:mcp:<name>` with a counter that depended on sort order), and each implemented server depends on the tool components registered on it, so the BOM has a server → tool graph. Both fields are optional in the schema, so 1.0 and earlier 1.1 reports still validate.
- New informational `metadata` keys, present only when they apply: `inventory_error` (the inventory could not be resolved and a fallback of one weak agent per detected site was used), `llm_unenriched_agents` and `llm_unlisted_tools` (how many agents and tools were not listed to the LLM, which is given at most 30 of each), `llm_unknown_ids` and `llm_unlisted_ids` (how many enrichments the LLM returned for IDs that do not exist or were not listed to it; they are ignored).
- `-o cyclonedx` on `scan`, `scan-batch` and `scan-org` writes a CycloneDX 1.6 AI-BOM: the framework, models, agents
  (with each instance as an occurrence), tools, MCP servers, LLM endpoints and OSV vulnerabilities. Built from static
  evidence only, so it does not change with the LLM pass: the framework (and so the vulnerabilities) is included only
  when static detection found it. MCP servers implemented in the repository (#71) are services too, with
  `quin:mcp-source` `code` and their scope, SDK and tools as `quin:` properties. Files are named `.cdx.json`.
  See `docs/ai-bom.md`.
- Regulatory crosswalk: each control (C001–C014) maps to the EU AI Act, ISO/IEC 42001 Annex A and NIST AI RMF 1.0
  clauses it is relevant to (`src/quin_scanner/rules/regulatory_mapping.yaml`). Shown in `docs/risk-framework.md`, in a
  new optional `controls` field of the JSON/YAML report (schema 1.1), as chips in the HTML report and as SARIF rule tags
  (the framework ids, such as `eu-ai-act`; the clauses are in the rule's help text). Informative only, not a compliance assessment.

### Changed

- **The framework of record is the rule-based one.** Whenever static detection finds a framework it is the reported framework; the LLM only fills it in when static detection finds nothing, and a different LLM suggestion is kept in `metadata.llm_framework`. The vulnerability check uses the same framework, so it no longer changes between runs with an LLM key. New informational `metadata` key `framework_source` (`static` or `llm`) records where the framework came from; it is absent when the framework is `unknown`.
- **`--format` is the documented way to set the report format** (#123). The README, the docs, and every `--help` example now write `--format json` where they wrote `-o json`. `-o` keeps working exactly as before. The GitHub Action keeps calling `-o` internally, because its `version` input can install a 1.0.x scanner, which has no `--format`. This prepares a planned 2.0 change, where `-o` becomes the output file as in most tools; a later 1.x release will warn when `-o` is given a format first (see "Deprecation" in `docs/stability.md`).
- **Without `-o`/`--format`, the report format follows the `-f` file extension (#117).** `quin-scanner scan ./repo -f report.json` used to write HTML into `report.json`, because `-o` defaults to `html` and the file name was ignored. Now, when `-o` is not given, `.json` writes JSON, `.yaml`/`.yml` YAML, `.html`/`.htm` HTML, `.sarif` SARIF and `.cdx.json` CycloneDX; `skills scan` does the same for `.json` and `.sarif`. An explicit `-o` still wins, and if it contradicts the extension one `Note:` line on stderr says so (the exit code is unchanged). With no `-f`, `-f -`, `-d`, or any other extension, nothing changes. This is a behaviour change only for runs whose file name did not match its content; the GitHub Action always passes `-o` and is not affected.
- **The code-pattern scan skips rules that cannot match a file (#88).** Every code-pattern rule ran its regex on every line of every source file of its language, about 6.8 million searches on `microsoft/agent-framework`. Each rule's regex is now read once for the text any match must contain (`from\s+openai` needs both `from` and `openai`; an alternation needs one of its alternatives), and a rule whose required text is absent from a file is not run on that file. Rules for which this cannot be worked out safely still run everywhere. Reports are unchanged; on `microsoft/agent-framework` the scanner does about 0.4 million searches and its share of the scan falls from 1.6 s to 0.4 s.
- **The `owner/repo` shorthand downloads the repository as one archive (#87).** It used to read every file with its own request to raw.githubusercontent.com, so scan time grew with the file count: `pallets/flask` (236 files) took 39 s and `modelcontextprotocol/python-sdk` (1,726 files) 738 s. It now fetches `GET /repos/{owner}/{repo}/tarball/{ref}` once, with the token when one is set (private repositories need the same access as before, and `git` is still not required), and extracts it into a temporary directory that is removed after the scan: 3.4 s and 15.2 s, about the same as the `https://github.com/owner/repo` form. Reports are identical to the per-file path's for the same commit. The file list still comes from the Git Trees API, now at the commit the archive was made from. The archive is treated as untrusted: absolute paths, `..`, links and special files reject it, symlinks are written as their target text (what the API returns for them) and never created, and it is capped at 1 GiB and 200,000 entries. If the archive cannot be used, one line on stderr says so and files are read one request at a time as before. Two progress lines on stderr mark the download and the extraction; the 150-file note pointing to the URL form is removed.

### Detection changes

- **Static evidence decides the inventory.** `agents` and `tool_usages` are now built from scanner evidence whether or not an LLM runs, so the same commit gives the same inventory on every run. Before, an LLM scan used the LLM's agent and tool lists, which could rename, merge or invent agents. The LLM now only fills in `goal`, `agent_type`, `capabilities`, per-agent risk signals and tool categories (`service_category`) for agents and tools it is given by ID; `provenance` records which fields it filled; `provenance.risk_signals` is `static` when an agent carries only the static T006 signal, `llm` when it carries only LLM signals and `mixed` when it carries both. LLM capabilities are redacted and capped like other LLM text.
- **LangChain and LangGraph agent factories are agents (#85).** `create_agent` (LangChain v1), `create_react_agent` (LangGraph prebuilt) and the classic `create_tool_calling_agent`, `create_openai_tools_agent`, `create_openai_functions_agent` and `create_structured_chat_agent` build an agent from a model and a tool list, usually without a name, so they were ignored and their tools were never linked to an agent. A call is now an agent (a weak one unless it passes `name=`) when the file imports the factory from `langchain.agents` or `langgraph.prebuilt`, directly, under an alias or through a module alias; a project's own `create_agent()` helper is not one. Its tools are `tools=` or the second positional argument, its model `model=` or the first, and `prompt=` counts as instructions like `system_prompt=`. Tools bound only at run time (`llm.bind_tools(tools)` with a variable list, as in `gpt-researcher`) still cannot be linked statically; such agents show `tools_known: false` when their list is not a literal. Corpus: LangGraph 5 → 6 agents (the `agents/101` tutorial agent, now linked to its three tools); LangChain monorepo 12 → 455 agents, all in `scope: test` (448) or `scope: example` (7), with 287 tool links resolved. Other entries are unchanged.
- **No caps.** Static scans no longer stop at 50 agents and 100 tool definitions.
- **One agent per logical agent.** The same name and instructions created in several files is one agent with several instances, where it used to be one entry per place. Agents without a literal name are listed as weak agents with `name: ""`, one per call, for `Agent`, `AssistantAgent`, `UserProxyAgent`, `ConversableAgent` and `GroupChatManager` calls, CrewAI calls with a `config=` key and constructors inside an `@agent` function; other unnamed `...agent(...)` calls (`create_react_agent(model, tools)`) are still ignored. Agents in YAML files (`agents.yaml`, workflow graphs) were collapsed to one per file because they have no line number; every entry is now listed.
- **Agents come from parsed code and configuration only.** A regular-expression match that the parser does not confirm, such as text in a comment or docstring, no longer becomes an agent; a `tools=[...]` list in a comment no longer becomes tools. In JavaScript and TypeScript, `new Agent({...})` calls inside comments and strings (template literals included) are skipped too.
- **Agent and tool names are normalised.** Names are stripped, runs of whitespace become one space and one pair of matching surrounding quotes is removed, so a YAML block scalar (`role: >`) or a quoted role gives `agent:Activity Planner`, not an ID ending in a newline or quote. A name that is empty after this is a weak agent. Artifacts keep the text as written.
- Every key of an `agents.yaml` is an agent definition, also when two keys share a display name (they are then two agents, flagged `name_collision`), so code that loads either key links to it. The artifacts still list the name once.
- **CrewAI configuration is linked.** `Agent(config=self.agents_config['key'])` becomes an instance of the `agents.yaml` entry with that key, in the nearest `agents.yaml` when several have it (a tie leaves it unlinked and flags `ambiguous_instance`). Such an instance uses the YAML entry's tools unless it passes `tools=` itself. Subclass and `@agent` definitions with unknown instructions join a same-named agent only in the same file.
- **Test and example code is included and tagged** with `scope: test` or `scope: example` (rules in `rules/scope.yaml`). An agent's scope is production if any instance is, else test, else example. Agents found only in test or example code are listed but never raise the T006 risk signal. Model usages and LLM endpoints are filtered as before.
- **`tool_usages` lists tool definitions, skills, MCP tools and external services only.** Names inside `tools=[...]` lists (and registration calls such as `register_tool`, `add_plugin`, `toolbox.add`) are references: they appear as the instance's tools, linked to a definition when one is found in the same file or under a name unique in the repository, and as artifacts, but no longer as tool usages of their own. A dotted reference such as `SearchTools.search_internet` that does not match as written is linked by its last part (`search_internet`), but only to a tool in the same file, under the instance file's directory or under that directory's parent, and only when exactly one matches there; never repository-wide. The instance tool keeps the name as written. A tool name defined in several files is now one tool usage per file instead of one per repository.
- An agent's `skills` are the instance tools that link to a skill and its `tools` are the other instance tools; `agent_tool_relationships` lists one link per instance tool, built from the same evidence.
- Tools and skills named like a dependency or a model are no longer removed (the old filter was meant for LLM output): for example the `gpt-researcher` and `browser-use` skills of those repositories are now listed.
- The agent and tool scanners now also read test files to tag their agents and tools, and the separate pass that re-read files for agent-tool relationships is gone. On the corpus repositories `coverage.file_read_attempts` is lower (for example agno 2104 → 1894, Microsoft Agent Framework 3453 → 3201) and `files_read` is unchanged.
- Corpus (agents, tools before → after): agno 50 → 401, 45 → 49; autogen 26 → 24, 11 → 4; browser-use 0 → 123 (all unnamed `Agent(task=...)` calls), 27 → 27; ChatDev 40 → 155, 1 → 1; crewAI examples 11 → 51, 18 → 20; gpt-researcher 8 → 9, 2 → 3; langchain deep agents 0 → 0, 18 → 20; LangChain monorepo 0 → 12, 18 → 132 (`libs/standard-tests`: all 12 agents and 122 of the tools are `scope: test`); LangGraph 5 → 5, 19 → 18; Microsoft Agent Framework 50 → 480, 37 → 246; OpenAI Agents SDK 50 → 150, 33 → 94; Semantic Kernel 0 → 0, 9 → 7 (`TimePlugin` and `StaticTextPlugin` are `add_plugin` registrations, now references); Strands Agents 0 → 8, 14 → 17. Google ADK, LangChain, Mastra, MCP servers, the skill collections and the non-AI repositories (Flask, Express, cobra) are unchanged.
- **Implemented MCP servers and their tools are found by parsing the code (#71).** Python is parsed with `ast` and TypeScript/JavaScript is read skipping comments and strings, and the server class must be imported from the MCP SDK, so a `Server` from another package, a call in a comment or a string, or a class of the same name defined locally is not a server. Their tools are new `tool_usages` of type `mcp_tool`; a tool that was already listed as a definition in the same file (for example a low-level server's `types.Tool(name=...)`) keeps its ID and becomes `mcp_tool`. A tool name that an MCP server now also defines in another file gets path-qualified IDs (`tool:<name>@<path>`), as any name defined in several files does. A tool whose name matches an implemented server's name is no longer retyped as `mcp_tool` (that rule applies to configured servers only). The MCP tool-poisoning checks now also read TypeScript files that import `@modelcontextprotocol/sdk/server...` or `@modelcontextprotocol/server` and the positional description of `server.tool("name", "description", ...)`. Corpus (`mcp_servers`, tools before → after): modelcontextprotocol/servers 1 → 14, 0 → 63 (the 7 servers under `src/`, `mcp-docs` from `.mcp.json`, and 6 `scope: test` servers named `s` in `src/everything/__tests__`); LangChain monorepo 2 → 26, 132 → 154 (7 `scope: example`, 17 `scope: test`); OpenAI Agents SDK 0 → 6, 94 → 105 (all examples); Microsoft Agent Framework 0 → 6, 246 → 247 (all samples; four tools already listed become `mcp_tool`); browser-use 0 → 2, 27 → 27 (its 18 listed `browser_*` tools become `mcp_tool`); LangGraph 0 → 1, 18 → 21 (`check_calendar_availability`, `schedule_meeting` and `write_email` are also defined in `agents/email_agent/graph.py`, so their IDs gain `@<path>`); ChatDev 0 → 1, 1 → 2. Other entries are unchanged.
- **Implemented MCP servers get a transport, and more of their tools are found (#120).** An implemented server's `transport` used to be `unknown` in every case. It is now read from how the same file runs the server, in the vocabulary of configured servers. In Python, `server.run(transport="stdio" | "sse" | "streamable-http" | "http")` and `server.run("sse")` give that transport, `run()` without one gives `stdio` (the documented default of `FastMCP`/`MCPServer` in the MCP SDK and of `fastmcp`), `run_stdio_async()` and its siblings give theirs, and a low-level `Server` run inside a function that opens the SDK's `stdio_server()` gives `stdio`. In TypeScript/JavaScript, `server.connect(...)` with a `StdioServerTransport` (`stdio`), `SSEServerTransport` (`sse`) or `StreamableHTTPServerTransport` (`http`, also the `Node`/`WebStandard` variants) created inline or assigned in the file gives that transport; a file with no `connect` call that creates one server and one transport links the two. The transport class must be imported from a `@modelcontextprotocol/` package. A transport that is not a literal, runs that disagree, a run on another object or on a server returned by a factory call, and a transport created in another file all leave `unknown`. Tools are also read from Python `server.add_tool(fn)` (named after the `def` in the same file) and `server.add_tool(fn, name="x")` (and `add_tool(Tool.from_function(fn, name=...))`), from TypeScript low-level `tools: [searchTool, fetchTool]` where each name is a `const x = { name: "..." }` in the same file (`satisfies Tool`, `as Tool` and type annotations allowed), and from Python low-level list-tools handlers that return module-level `X = Tool(name=...)` variables. A non-literal `add_tool` name and an identifier not defined in the file are skipped. Tool names built at run time (``server.tool(`${prefix}_x`, ...)``, a loop variable) are still left out: the report has no field for a count of unnamed tools. Corpus (code servers' transports before → after; every server's tool count and every snapshot are unchanged, because no corpus repository uses `add_tool` or identifier tool lists): browser-use both servers `unknown` → `stdio`; Microsoft Agent Framework `mcp-progressive-disclosure-demo` → `stdio` and `agent-framework-hosting-mcpserver-sample` → `http` (the four low-level hosting samples run over an HTTP session manager and stay `unknown`); OpenAI Agents SDK all 6 examples: `Echo Server` in `sse_example` → `sse`, the other two `Echo Server`s, `FastAPI Example Server` and `Prompt Server` → `http`, `Reference Policy Server` → `stdio`; LangChain monorepo 3 of 24 → `http` (`langchain` in `examples/mcp/_servers.py`, `weather` in `auth_bearer.py`, `calendar` in `auth_oauth.py`; the other example servers are run through a factory call such as `weather_server().run()`, and test servers are not run); LangGraph `Email Tools` → `stdio`; ChatDev `Company Simple MCP Server` → `stdio`. modelcontextprotocol/servers stays `unknown` for all 14: its Python servers run a server returned by `create_server(...)` and its TypeScript transports are created in other files. Keyword-based `mcp_risk` findings for implemented servers (item 5 of #120) remain open.
- **Same-named implemented MCP servers in one file are one entry, and the HTML MCP table has a scope filter (#121).** Test files often build the same server in each test case; each construction was its own `mcp_servers` entry (and its own BOM service). Implemented servers with the same literal name, file, scope, language and SDK are now one entry (servers without a literal name, which fall back to the package or directory name, are never merged): `line` is the first constructor line, a new optional `lines` lists every line when there are several, `tools` is the union of their tools, and `transport` is the one they agree on, else `unknown`. Test and example servers stay listed with their `scope` and still do not count towards the MCP-related risk categories. The HTML MCP table gets the Production / Test / Example / All filter of the Agents tab (Production by default when there are production rows, configured servers count as production) and shows a grouped server as `file.ts:12 (+2)`. Corpus (`mcp_servers` before → after): modelcontextprotocol/servers 14 → 10 (the six test servers named `s` become one per file, in `src/everything/__tests__/server.test.ts` and `modern.test.ts`); LangChain monorepo 26 → 25 (the two `FastMCP("calc")` in `tests/unit_tests/mcp/test_tools.py`; the two unnamed `FastMCP(name)` factories in `tests/unit_tests/mcp/test_adapter.py` stay apart as `mcp:langchain@…#1` and `#2`). Tool counts and every other entry are unchanged.

### Fixed

- **HTML report: no sideways scroll on phones.** At 320–375 px the page scrolled sideways because the hidden help tooltips on the summary cards still took up width. Hidden tooltips now take no space, and a shown tooltip is moved back inside the screen when it would cross an edge. Checked at 320 and 375 px on the Agents, Agent ↔ Tools, Tools/MCP and Artifacts tabs (#124).
- **HTML report: the risk card no longer shows a negative "agent-specific" count.** It was computed as distinct signals minus listed cross-cutting signals, so repeated cross-cutting signals made it negative (`browser-use`: "7 cross-cutting, -2 agent-specific"). It now counts the distinct agent signals that are not also cross-cutting. The risk level is unchanged.
- **Regex literals no longer throw off JavaScript and TypeScript parsing (#119).** Quin skips `new Agent({...})` and MCP server calls written inside comments and strings, but it did not recognise regex literals, so a quote or slash inside one (`s.replace(/'/g, "")`) was read as the start of a string or comment for the rest of the file: a later agent could be missed, or text inside a real string picked up as code. The same mix-up could end an agent's object literal at a `}` inside a regex. A `/` now starts a regex literal when the code before it cannot end an expression (after `(`, `,`, `=`, an operator, `{`, `}`, `;`, keywords such as `return` and `typeof`, or at the start of the file) and is division otherwise; `[...]` classes and escapes are honoured. A regex that does not close on its line is taken as division, so one wrong guess cannot hide the rest of the file. The object-literal matcher now uses the same pass. A JavaScript or TypeScript file whose last character is a `/` no longer loses all its agents to an internal error. Corpus results are unchanged.

## [1.0.1] — 2026-11-13

**First patch release of 1.x.** The CLI, report schema (`schema_version` 1.0), exit codes, rule IDs, config, baseline and Action interfaces are unchanged from `1.0.0`. It fixes `-f -` (which wrote a file named `-`) so a `scan` report can be piped, explains the `-o`/`-f` mix-up in its error, labels umbrella framework repositories by the package they publish, and cleans up `model_usages`. The two detection changes move results for some repositories; see *Detection changes*.

### Changed

- **A file name given to `-o` gets a hint (#104).** `-o` sets the report format and `-f` the file, the reverse of many tools, so `-o report.html` failed with only "is not one of 'json', 'yaml', 'html', 'sarif'". When the value looks like a file name or path, the error now adds what to type instead: `-o html -f report.html` for `scan` and `skills scan`, and `-o json -d DIR` for `scan-batch` and `scan-org`, which write one file per target. Option names and the exit code (2) are unchanged; `skills baseline -o FILE` is not affected.

### Detection changes

- **A repository that publishes a framework is labelled with that framework (#84).** The framework label went to the first "self-import" of a framework found anywhere in the code, so an umbrella repository that imports a sibling product in one file took that sibling's name: `langchain-ai/langchain` (one test helper imports `deepagents`) was labelled *LangChain Deep Agents*, `microsoft/semantic-kernel` (an interop shim imports `agent_framework`) *Microsoft Agent Framework*, and `microsoft/agent-framework` *AutoGen*. The package names a repository declares for itself (`[project]` or `[tool.poetry]` `name` in `pyproject.toml`, `name` in `package.json`, outside example, test and docs folders) now decide first, in the existing lookup priority. Corpus: microsoft-agent-framework goes from `AutoGen` to `Microsoft Agent Framework 1.23.0`; the other entries are unchanged; two new entries (langchain-monorepo, semantic-kernel) guard the fix. Applications that only depend on a framework are not affected.
- **`model_usages` lists each model once and drops names that are not models (#86).**
  - A `provider:` prefix (`openai:gpt-5.4`) was split only in source code; in `.env`, YAML, JSON and TOML it stayed in the name, so the same model appeared twice (`gpt-5.4` and `openai:gpt-5.4`) and some snapshots showed `anthropic:anthropic:claude-sonnet-4-6`. The prefix now always moves into `provider`.
  - Class names (`Embeddings`, `ChatOpenAI`), tutorial placeholders (`my-llm`, `my_model`) and test doubles (`stub-model`, `conformance-stub`, `mock_llm`) are no longer reported as models.
  - `text-embedding-004`, `text-embedding-005` and `text-multilingual-embedding-002` are Google's embedding models, not OpenAI's.
  - A model assigned in code to a name containing `embed` (`self.embedding_model = "..."`) gets `role: embedding`, as in YAML config already.
  - Corpus: gpt-researcher loses `Embeddings` and reports `text-embedding-004` as Google; langchain-deep-agents loses three doubled-prefix duplicates. Other entries are unchanged.

### Fixed

- **`-f -` writes the report to stdout** in `scan` and `skills scan` (#103). It used to create a file literally named `-` in the current directory, so a `scan` report could not be piped (`quin-scanner scan . --no-llm -o json -f - | jq .agents`). The report is written as UTF-8 with LF line endings even where the console uses another encoding (cp1252 on Windows); progress and messages stay on stderr. Without `-f`, `scan` still writes into `./report/`, and exit codes are unchanged.

## [1.0.0] — 2026-11-13

**First stable release.** The code is the same as `1.0.0rc3`: only the version number, the package classifier and the documentation change, so there is nothing to migrate from any release candidate. From this release the CLI and its exit codes, the JSON/YAML report schema (`schema_version` 1.0), SARIF output and rule IDs, and the config, baseline and GitHub Action interfaces follow the [stability policy](https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/blob/v1.0.0/docs/stability.md): a breaking change needs a deprecation first and a new major version. Upgrading from a 0.1 beta? Read [Migrating from the betas](https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/blob/v1.0.0/docs/migrating-from-the-betas.md). Everything that changed since `0.1.0b5` is in the `1.0.0rc1`, `1.0.0rc2` and `1.0.0rc3` entries of the [CHANGELOG](https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/blob/v1.0.0/CHANGELOG.md).

### Changed

- **`@v1` follows stable releases.** `uses: Gaincontrol-Pte-Ltd/quin-agent-scanner@v1` now runs `1.0.0` and moves with each later 1.x release; until now `v1` pointed at `0.1.0b4`. `@beta` stays on the latest pre-release, and an exact tag such as `@v1.0.0` stays reproducible. The README and docs examples use `@v1`.
- **`pip install quin-scanner` installs 1.0.0** without `--pre`. The package is classified `Development Status :: 5 - Production/Stable`.
- **Security support moves to 1.x.** The 0.1 betas no longer receive fixes; upgrade to 1.0.0 (see [SECURITY.md](https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/blob/v1.0.0/SECURITY.md)).
- The stability policy no longer lists macOS and Windows support as planned: CI has tested Linux, macOS and Windows on Python 3.11 to 3.13 since `1.0.0rc1`, and the policy already said so in its current section, which now appears once.

## [1.0.0rc3] — 2026-11-04

**Third release candidate for 1.0.** It fixes a security problem in the HTML report that affects every earlier release, makes a missing LLM key fail at once, and replaces the license file with the exact Apache-2.0 text. The CLI, report schema, rule IDs, config, baseline and Action interfaces are unchanged from `1.0.0rc2`, so there is no migration; the soak period restarts with this release.

### Security

- **HTML report: a scanned repository could blank the report.** The report embedded its JSON data with only `</` escaped, so a name such as `<!--<script>` in an agent, tool or file path left the browser showing the page header and nothing else, which let a repository hide its agents from whoever opened the report. `<`, `>` and `&` are now escaped inside the embedded data, so the report renders in full and shows such names as plain text. Affects `1.0.0rc1`, `1.0.0rc2` and the 0.1 betas; JSON, YAML and SARIF output were not affected.

### Changed

- **A missing LLM API key now stops the scan at once.** `quin-scanner scan`, `scan-batch` and `scan-org` run LLM analysis by default. Without a key the scan used to run to the end and then fail with the SDK's own message, discarding the whole result (minutes on a large repository). The provider is now opened before scanning, so the command fails in about a second with one line that says what to do: pass `--llm-api-key`, set the provider's key variable, or use `--no-llm`. An unknown `--llm-provider` fails the same way. Exit code (1) and the cases that fail are unchanged.
- **A note for large repositories scanned with the `owner/repo` shorthand.** The shorthand fetches every file with its own request, which is slow at this size (`pallets/flask`, 236 files: 37 s, against 3 s for a clone). From 150 files on, one line on stderr names the URL form (`https://github.com/owner/repo`), which clones once. Results are identical; only the note is new.
- **`LICENSE` is now the exact Apache-2.0 text, and a `NOTICE` file carries the copyright line.** The old file was a reworded copy that GitHub could not recognise; the license itself is unchanged (`Apache-2.0` in the package metadata and the README). Both files ship in the wheel and the sdist.
- The release workflow now stops before building if the tag, `pyproject.toml`, `quin_scanner.__version__` and the CHANGELOG disagree (the `--version` of a published wheel can no longer differ from its tag).
- Dependency updates within the existing ceilings: `google-genai` 2.34.0 and `certifi` 2026.10.23.


## [1.0.0rc2] — 2026-11-01

**Second release candidate for 1.0.** It fixes the problems found by the `1.0.0rc1` pilot and by a user acceptance test on real repositories, and **renames Aegis governed-agent detection to Zino, a breaking change** (see *Changed*: the old flag, config key and report field are gone, with no alias). Highlights: hard-coded API keys found in scanned source code are redacted in every report and in the LLM context (*Security*; rotate any key that appeared in a report from an earlier release); repositories that merely use GitHub Actions are no longer reported as AI applications; Ctrl-C stops a scan within a second and cleans up its temporary clone; `owner/repo` and `scan-org` work on Pythons without a CA bundle (python.org on macOS); one huge data file can no longer dominate a scan; results no longer depend on Python's hash seed and are identical on Linux, macOS and Windows; agent names come from real constructor arguments; report files use LF line endings everywhere; Browser Use, the MCP SDK and YAML workflow-graph agents are detected. Otherwise the CLI, the report schema (`schema_version` 1.0), exit codes, rule IDs, baseline and Action interfaces are as in `1.0.0rc1`. The two-week soak period restarts with this release; `1.0.0` follows if it passes without a contract change or an open critical bug. Please [report problems](https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/issues).

### Security

- **Hard-coded API keys in scanned source code are redacted.** The matched source line of a finding (`artifacts[].match_text` and `inventory[]`) used to be copied into JSON, YAML and HTML reports as written, so `client = OpenAI(api_key="sk-...")` put the key into the report; the same text is part of the context sent to an LLM when you scan with one. Provider keys (OpenAI and Anthropic `sk-...`, Google `AIza...`, GitHub, AWS, Slack, Hugging Face), bearer tokens, private-key headers, URL credentials and the quoted value of `api_key`/`secret`/`token`/`password`-style assignments are now replaced by `[REDACTED]` when a finding is created, before any report or LLM sees it. `.env` files, configuration, Dockerfiles, Kubernetes, CI files, notebooks and MCP configuration were already redacted. SARIF output was not affected. Reports produced by earlier releases may contain such keys: rotate any key that was in a scanned repository and appeared in a stored report.

### Added

- Quality corpus: five external repositories from the 1.0.0rc1 pilot (gpt-researcher, browser-use, modelcontextprotocol/servers, ChatDev and the awesome-claude-skills collection), pinned at commit SHAs. Their snapshots record today's results including known gaps (#70, #71, #72), so the fixes that follow show up as snapshot diffs.
- `scan-org` accepts `-d` as a short form of `--output-dir`, like `scan` and `scan-batch`.
- `certifi` is now a declared dependency (it was already installed through `httpx`); it supplies the CA bundle used for the GitHub API on Pythons that ship none.
- Quality corpus: three real non-AI repositories (Flask, Express, cobra), so a non-AI repository staying `is_ai_application: false` is guarded.
- README: a note that the CLI loads a `.env` file from the current directory or any parent directory.

### Detection changes

- **Agent names are read from real arguments (#70).** In Python files the agent-instance scanner now parses the code and takes the literal `name=` (or `agent_name=`) keyword of a call to `...Agent(...)` or `GroupChatManager(...)`. Before, a regex also matched text inside string arguments (`Customer name: "Alice Johnson"` inside an `Agent(task="""...""")`), the tail of other keywords (`vault_name=`, `eval_name=`), the keywords of nested calls (`Agent(tools=[Tool(name="x")])`), and the first positional string of a bare `Agent("...")`, which for several frameworks is a task or a model, not a name (`Agent('Find the founders...')`, `Agent('openai:gpt-4o')`). A class such as `AssistantAgent("assistant")` still takes its first positional string as the name. The same parse also finds agents the regex missed because a `)` appeared inside the call's arguments: in the corpus, agno +7 and microsoft-agent-framework +194 agent instances (their reported lists are capped at 50, so which 50 are shown changed). Files that do not parse, and TypeScript/JavaScript, keep regex matching, now with `name` anchored so it no longer matches `vault_name`. Corpus: browser-use goes from 4 false agents to none.
- **Browser Use is a recognised framework (#70).** Self-imports (`from browser_use`), the `browser-use` dependency, and an OSV lookup entry; the lowest priority, so an application built on another framework keeps it. Side effects on the browser-use repository itself: its `from browser_use import ...` lines are now code-pattern artifacts (396 to 1275), and its own `browser-use` skill is no longer also listed as a tool (28 to 27 tools), because tools named like a known dependency are filtered.
- **Agent nodes of YAML workflow graphs are agents (#72).** A YAML file with any name whose `graph.nodes` list contains items with `type: agent` now yields one agent per such node, named by its `id` (ChatDev defines its agents this way under `yaml_instance/`). Only files mentioning both `nodes` and `agent` are parsed, and files over 512 KB are skipped; `agents.yaml`, `crew.yaml`, `root_agent.yaml` and `flow.dag.yaml` keep their own parsers. Corpus: ChatDev goes from 0 agents to 40 (and gains the `multi-agent` tag). ChatDev's framework stays `unknown`: it has no marker file or published package to recognise it by.
- **The MCP SDK is recognised (#71, first part).** Dependency rules for `mcp`, `fastmcp` and `@modelcontextprotocol/sdk`, and code patterns for `from mcp`, `FastMCP(`, `new McpServer(` and imports of the TypeScript SDK, all with the existing `tool-use` capability tag. A repository that builds an MCP server or client is now recognised as an AI project and its SDK usage shows up as artifacts; before, an MCP server project with no `mcp.json` was not recognised at all. Effects in the corpus: more artifacts in repositories that import the SDK (for example modelcontextprotocol/servers 10 to 81), and ChatDev gains the `tool-use` tag. No report field changes, and `mcp_servers` still lists only servers named in configuration files: listing the servers a repository *implements*, and their tools, needs a new field (schema 1.1) and is planned after 1.0. Depending on the SDK does not set `framework`: clients and multi-agent systems use it too, so the unused `mcp` and `modelcontextprotocol` entries were removed from the framework lookup rather than activated.
- **CI workflow directories are no longer an AI marker.** A directory named `workflows/` counted as an "orchestration" marker, so every repository that uses GitHub Actions (`.github/workflows`) was reported as an AI application at 0.75 confidence: Flask, Express, cobra, ripgrep and spring-petclinic all were. A `workflows/` directory inside `.github`, `.gitlab`, `.gitea`, `.forgejo`, `.circleci`, `.buildkite`, `.azuredevops` or `.azure-pipelines` no longer counts; a real `workflows/` directory elsewhere, and other directories inside `.github` such as `agents/`, still do. Non-AI repositories that used GitHub Actions now report `is_ai_application: false`.
- **`Task(` only counts as itself.** The orchestration pattern for CrewAI's `Task(...)` also matched the end of any identifier (`FlaskTask(`, `UserTask(`, `ComputeTask(`) and `asyncio.Task(`, so Flask (through its Celery example) was reported as an AI application. It now has to start at a word boundary and not follow a dot. CrewAI's `Task(description=...)`, including multi-line calls, is still found.
- **Files over 10 MiB are not scanned.** A file that size is data, not source or configuration, and scanners read whole files and run regular expressions over them: a single 162 MB JSON file made the config scanner spend 25 seconds, more than half of one scan, and could not be interrupted while it was processed. Such files are now skipped before they are read (local files are sized with a `stat`) and counted in `coverage.files_skipped_too_large`, a key that appears only when it applies; they are not counted as read failures.
- **Markdown is a prompt when it states a role or task.** The phrases ("you are a", "act as", "your task is", ...) used to match anywhere in the first 2,000 characters, so documentation such as "If you are a program author ..." was reported as a prompt. They now count at the start of a line (after indentation, a quote marker or a bullet), as a prompt states its role, and `## System Prompt`-style headings still count.

### Changed

- **Breaking: governed-agent detection now targets the Zino SDK.** This changes interfaces that were frozen for `1.0.0rc2`, so the soak period restarts. If you used the old Aegis names, rename them:
  - the `--detect-aegis` option on `scan`, `scan-batch` and `scan-org` is now `--detect-zino`;
  - the `governance.detect_aegis` config key is now `governance.detect_zino`;
  - in the report, `governance.aegis_detected` is now `governance.zino_detected`, and the evidence tag `aegis-governed` is now `zino-governed`.

  The scanner detects the `zino-*` packages (`zino-core`, `zino-<framework>`, `zino-secret-manager-*`, `zino-openclaw-plugin`), `zino_*` imports, integration calls (`zino_initialize`, `ZinoBaseTool`, `ZinoFunctionMiddleware`, ...) and `zino:` engine config. The HTML report's governance card, the "About Zino" panel and the promo use the new name.
- The locked `openai` is 2.54.0 and the CI workflows use newer versions of their actions (checkout, setup-uv, cache, setup-node). Neither affects what users install: the runtime dependency ranges are unchanged.

### Fixed

- Windows: report files (`scan -f`/`-d`, `skills scan -f`) and skills baseline files were written with CRLF line endings, so the same scan was not byte-identical across operating systems. They are now written with LF everywhere.
- **Ctrl-C stops a scan promptly.** After Ctrl-C a scan used to keep running until it would have finished (about 44 seconds in a test, whenever the key was pressed) before printing `Aborted!`; scanner threads now stop at their next file read. An interrupted GitHub clone also stops `git` and removes its partial clone from the temporary directory instead of leaving it behind.
- **`owner/repo` shorthand and `scan-org` on Pythons without a CA bundle.** On python.org Python for macOS (until "Install Certificates.command" is run) they failed with a raw `CERTIFICATE_VERIFY_FAILED`. The GitHub API calls now trust the system store plus the `certifi` bundle, and a certificate problem that remains is reported as one line that says what to do instead of being retried. Full repository URLs (cloned with `git`) and vulnerability lookups were not affected.
- **`-f` into a folder that does not exist yet** (`scan`, `skills scan`, `skills baseline -o`) creates the folder, as `-d` does. A destination that cannot be written is now reported before the scan starts (`Error: cannot write FILE: ...`) instead of after it, which used to discard the whole run with a raw `[Errno 2]`.
- **The order of artifacts no longer depends on Python's per-process hash seed.** The CI, MCP, `.env` and Kubernetes-YAML scanners looped over a `set` of file paths, so the same repository could produce its artifacts in a different order on different runs (found by scanning a pinned commit of browser-use repeatedly: two different reports). They now iterate in sorted order, and a test runs the CLI under several `PYTHONHASHSEED` values.
- The `Quality corpus` required check was flaky: its CHANGELOG guard and its relevance detection piped `git diff`/`awk`/`echo` into `grep -q` under `set -o pipefail`, which fails spuriously when `grep` exits before the first command has finished writing. The same commit failed once and passed on a re-run. They now capture the output first and match with a here-string.
- A `SyntaxWarning: invalid escape sequence` was printed to users when the package was byte-compiled at install time (in the HTML report template); the generated report is unchanged.

## [1.0.0rc1] — 2026-10-28

**First release candidate for 1.0.** The interfaces in the [stability policy](docs/stability.md) are frozen from this release: the CLI and its exit codes, the JSON/YAML report schema (`schema_version` 1.0), SARIF output and rule IDs, and the config, baseline and GitHub Action interfaces. Quin is now tested on Linux, macOS and Windows with Python 3.11, 3.12 and 3.13, and a pinned corpus of public repositories guards detection quality. `1.0.0` follows after about two weeks without a contract change or an open critical bug; please try this release on your repositories and [report problems](https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/issues). Upgrading from a beta? Read [Migrating from the betas](docs/migrating-from-the-betas.md) first.

### Added

- Quality corpus: `tests/corpus/manifest.yaml` pins 5 public skill collections, 11 framework example repositories (at commit SHAs) and the in-repo fixtures; `scripts/run_corpus.py` scans them with the public CLI (no LLM) and compares a deterministic summary with `tests/corpus/expected/`. A new required-able `Corpus` workflow runs it on pull requests that touch scanners, rules or the corpus, and fails if a snapshot moved without being updated or updated without a `### Detection changes` CHANGELOG entry; a weekly run reports drift against upstream HEAD. The in-repo entries also run in the normal test suite on every OS.
- macOS and Windows are now tested in CI: the full suite runs on `macos-latest` and `windows-latest` for Python 3.11, 3.12 and 3.13, and the GitHub Action is exercised on all three operating systems. Tests that simulate Windows inputs (backslash paths, drive-letter and UNC targets, read-only files, BOM and CRLF text) also run on Linux.
- Releases: pushing a version tag now also creates a GitHub Release whose notes are that version's CHANGELOG section (pre-releases are marked as such), with the built package attached. `scripts/release_notes.py` extracts the section.
- Repository: issue forms (bug, detection issue, feature request), a pull request template with the CHANGELOG, corpus and stability checklist, a `CODEOWNERS` file for the stable surfaces, and a `Frontend` workflow that builds the experimental web UI when it changes.
- Documentation: a generated command-line reference (`docs/cli.md`, produced by `scripts/gen_cli_reference.py` from the CLI; a test fails when it is stale), a migration note for users of the betas (`docs/migrating-from-the-betas.md`), and a test that fails when the README mentions a flag or command that does not exist.
- CI job "Tests on the oldest allowed dependencies": runs the whole suite with every direct runtime dependency resolved to its lowest allowed version, so the floors are real. `tests/test_dependency_policy.py` checks that every runtime dependency has a floor, the LLM SDKs have a ceiling, the locked versions satisfy the ranges, and the SDK ranges in `docs/stability.md` match `pyproject.toml`.
- `SECURITY.md` explains how to verify a release's PyPI attestation; the publish workflow requests attestations explicitly (previously the action's default).
- GitHub Action: new optional inputs `path`, `skills-baseline`, `fail-on` (gate the job on skill verdicts, checked after the SARIF upload), `upload-sarif`, `output-report`, `version` and `python-version`, and outputs `sarif-path`, `report-path` and `version`. `.github/workflows/test-action.yml` runs the action on fixtures in CI, and `tests/test_action_contract.py` freezes the inputs and outputs.
- Config files may carry `config_version` (default 1); a newer version is rejected with an error that says to upgrade. Unknown config keys now produce a warning on stderr instead of being silently ignored. A missing, unreadable or invalid config file exits 2 in `scan`, `scan-batch` and `scan-org` (it used to surface as a traceback); `scan-org` now validates the config before listing repositories.
- ID registry tests (`tests/test_id_registry.py`, frozen `tests/id_baseline_1.0.json`): a skill rule ID that existed at 1.0 may not disappear unless it is listed in the new "Retired rules" table in `docs/skill-rules.md`; a retired ID may never be emitted again; threat (`T001`-`T014`) and control (`C001`-`C014`) IDs and names are pinned.
- Baseline compatibility tests: the fingerprint algorithm is pinned by a golden value, and a frozen baseline written by this release must keep loading and suppressing findings.
- CLI contract tests: `tests/cli_snapshot.json` pins every command, option, default and type, and a frozen 1.0 baseline fails the build on a breaking CLI change (removed or renamed command or option, changed default, type or requiredness, a new required option); `tests/test_exit_codes.py` pins the exit codes of every command.
- Report `schema_version` (`"1.0"`) in the JSON and YAML reports and in the `skills scan -o json` envelope, and `quin-scanner --version` now also prints the report schema version.
- JSON Schemas for the report (`docs/schema/report-1.json`) and the `skills scan` envelope (`docs/schema/skills-scan-1.json`). Tests validate real output against them, fail when an emitted field is missing from the schema, and compare the schemas with a frozen 1.0 baseline so a breaking schema change cannot slip in.
- `docs/stability.md`: the stability and support policy that takes effect with 1.0.0: which surfaces are stable (CLI and exit codes, report schema, SARIF and rule IDs, config/baseline/Action), what counts as a breaking change, detection changes, the deprecation window (one minor release and 90 days), exit codes, supported platforms and the support policy.
- `docs/schema/README.md`: the report schema reference (compatibility rules, conventions, top-level fields, key records, the `skills scan` envelope and the baseline file).
- `tests/test_stability_docs.py`: tests that fail when the documented commands or top-level report fields drift from the code, or when a relative link in the docs breaks.
- README "Stability" section; the Python import API and the web UI (`ui/`) are declared not public and the UI is marked experimental.

### Changed

- Dependency ranges now match what is tested: `click>=8.2` (was 8.1), `openai>=1.55.3,<3` (was `>=1.0`; older versions break with current `httpx`), `google-genai>=1.15,<3` (was `>=1.0`), `httpx>=0.28.1` (was `>=0.27`; `google-genai` already required it). The vendor SDKs now have a ceiling at the next major version, like `anthropic` already had. Installs that pin older versions of these packages must upgrade them.
- GitHub Action: by default the action now installs quin-scanner from its own checkout, so the tag you pin selects the scanner version; it used to install the latest PyPI release whatever the tag. Inputs are passed to the shell through environment variables instead of string interpolation. Takes effect for a tag once a release moves it; `@v1` stays frozen at `v0.1.0b4`.
- The skills baseline loader accepts any version from 1 up to the current one (only 1 exists so far) and rejects a newer version with an error that says to upgrade, and a malformed version with its own message.
- `scan` and `scan-batch` now reject a local path that does not exist or is not a directory (exit 1, or a failed target in a batch) instead of scanning nothing and succeeding with an empty report, so a mistyped path no longer passes in CI.
- `scan-batch` and `scan-org` now exit 1 when at least one target (or repository) failed, after scanning all of them and writing the reports that succeeded, and print `N of M targets failed: ...` on stderr. Previously they exited 0 even if every target failed, which made them unusable in CI. The exit codes of every command are now listed in each command's `--help` and in `docs/stability.md`.
- Removed the `Typing :: Typed` classifier: the package ships no `py.typed` marker and CI runs no type checker.
- Removed two links to a project plan document that never existed from `CONTRIBUTING.md`.

### Fixed

- Windows: skill, MCP and instruction-file discovery found nothing because file paths used backslashes (repo-relative paths are now always `/`-separated, at the accessor boundary and again in the file index).
- Windows: cleaning up a cloned GitHub repository raised `PermissionError` on git's read-only files, so a scan of a GitHub URL failed at cleanup; temporary clones are now removed with a helper that handles read-only files.
- Windows: `C:\...`, `C:/...`, UNC (`\\server\share`) and `~` paths were not recognised as local paths (`C:/work/repo` was even read as an `owner/repo` shorthand).
- Windows: report file names were built from the whole target path, so `scan-batch` and `scan -d` could not write reports for a local path; the name is now the last path component reduced to characters valid on every OS (this also changes names containing spaces or punctuation, which are now replaced by `_`).
- The `scan-batch` targets file is read as UTF-8 and tolerates a BOM and CRLF line endings; the Git askpass helper is written with LF line endings and a securely created temporary file.
- Reproducible results: the same repository could produce different agents and tools on different machines. File listings are now sorted, scanner results are merged in a fixed order rather than thread-completion order, and on equal confidence the specific scanner (for example agent instances) wins over the generic code-pattern scanner when both report the same location. Capped lists (50 agents, 100 tools) therefore keep the same items everywhere.

---

## [0.1.0b5] — 2026-10-26

**Fixes, a security update and release-process changes.** There is still no stable release.

- **Security:** `anthropic` requirement raised to `>=0.87,<1` (locked 0.125.0), closing two advisories in the SDK's local memory tool.
- **Fix:** the default LLM model is now chosen per provider. `--llm-provider anthropic`, `google` or `ollama` without `--llm-model` previously sent `gpt-4o-mini` to that provider's API.
- **Releases:** pre-release tags move a `beta` tag instead of `v1`; Action examples use `@beta`.

### Fixed

- The default LLM model is now chosen per provider. Previously `ScannerConfig.llm_model` defaulted to `gpt-4o-mini` for every provider, so `--llm-provider anthropic`, `google` or `ollama` without `--llm-model` (or a config file with no `llm.model`) sent `gpt-4o-mini` to that provider's API and failed. `llm_model` is now unset by default and resolved through `ScannerConfig.resolved_model()`: the configured model, else `claude-haiku-4-5-20251001` (anthropic), `gemini-2.0-flash` (google), `llama3.2` (ollama) or `gpt-4o-mini` (openai, and OpenAI-compatible endpoints as before).

### Changed

- Release tags: pre-release tags (`v0.1.0b4`, `...rc1`) now move a new `beta` tag and no longer move `v1`. Stable tags move a major tag (`v0` for 0.x, `v1` for 1.x). `v1` stays at `v0.1.0b4` until `1.0.0` is released. GitHub Action examples now use `@beta`; pin an exact tag such as `@v0.1.0b4` for reproducible builds.
- Docs no longer imply a stable `0.1.0` exists: the changelog section for the first drop is now `0.1.0b1`, and the roadmap marks the first drop as beta.

### Security

- Raised the `anthropic` requirement to `>=0.87,<1` (locked at 0.125.0). 0.87.0 fixes two medium advisories in the SDK's local memory tool (insecure default file permissions and a path-validation race); Quin does not use that tool, but the floor ensures installs get the fixed SDK. The `<1` cap is deliberate: 2.x removed `temperature` from `messages.create()` and changed its HTTP layer and auth headers, so it needs its own change and a live check.

### Maintenance

- CI now runs lint, tests, build and smoke test on Python 3.11, 3.12 and 3.13 (previously 3.11 only).
- Ruff's rule selection is explicit in `pyproject.toml` (`F`, `E4`, `E7`, `E9`), so CI and any local ruff version agree; CI uses the ruff version pinned in `uv.lock`.
- Added `.github/dependabot.yml`: weekly updates for Python dependencies (including `uv.lock`) and GitHub Actions, grouped to keep the number of PRs low.
- Added `tests/test_llm_providers.py`: key-free contract tests that run the Anthropic, Google, OpenAI and OpenAI-compatible providers through their real SDKs against mocked HTTP endpoints (request body, auth header, empty responses, `analyze_prompt`, API errors, and skills LLM review), so dependency bumps of the LLM SDKs are actually exercised by CI.
- The Anthropic provider now passes `temperature` via `extra_body`, because `anthropic` 2.x removed it from `messages.create()`; the request sent is unchanged and works on both SDK lines.

## [0.1.0b4] — 2026-10-25

**Agent Skills security scanning.** Quin now scans Agent Skills, MCP tool definitions and agent instruction files for prompt injection, hidden content, exfiltration, dangerous code, supply-chain risk and excessive permissions, scores each skill (SAFE / CAUTION / HIGH_RISK), and can check a skill before you install it:

- `skills` scanner, on by default in `quin-scanner scan` (see [docs/skills-scanning.md](docs/skills-scanning.md) and [docs/skill-rules.md](docs/skill-rules.md)).
- `quin-scanner skills scan <folder|zip|url>` for pre-install checks, with `--fail-on` exit codes, JSON and SARIF output, and hardened zip extraction.
- `quin-scanner skills baseline` and `--baseline` / `scan --skills-baseline` to accept reviewed findings and report only new ones.
- Optional LLM review that confirms or disputes findings (never downgrades critical, AST or taint findings).
- OSV lookups for exact-pinned PyPI and npm skill dependencies, and a bounded shared read cache that reduces repeated file fetches for hosted scans.
- Noise tuning against 532 public skills (`docs/skill-scanner-tuning-2026-10.md`).

This changelog was not split per beta, so the sections below also list changes first shipped in 0.1.0b1–b3.

### Added

#### Skills Security Scanner
- New `skills` scanner (on by default): discovers Agent Skills (`SKILL.md` packages, including `.claude/skills`, `.codex/skills`, `.opencode/skill(s)`) and MCP tool definitions, and assesses each for prompt injection, hidden Unicode/HTML-comment instructions, credential access and exfiltration, dangerous code (Python AST and taint tracking), supply-chain risk (unpinned/typosquatted dependencies, optional OSV lookup), excessive `allowed-tools`, description/capability mismatch, and MCP tool-description poisoning. Rules are listed in `docs/skill-rules.md`.
- Report gains a `skills` array: per skill a record, findings (rule, severity, `file:line`, redacted evidence, taxonomy threat) and a deterministic 0–100 risk score with a SAFE / CAUTION / HIGH_RISK verdict. The HTML report shows per-skill risk cards; the CLI prints a verdict summary to stderr.
- High and critical findings are promoted into `risk_signals`, so they appear in SARIF output with file and line locations.
- Optional LLM review (skipped with `--no-llm`) confirms or disputes findings and explains them; disputed findings count at half weight and are not promoted. It sends only flagged evidence snippets and fails soft.
- Coverage gains `skills_capped`, the number of times a limit was hit (skill cap, per-skill file cap, MCP source read cap, OSV lookup cap); the details are in `metadata.skills_notes`.
- Skill artifacts use confidence 0.45, so a repository containing only skills is not by itself classified as an AI application.
- New `quin-scanner skills scan <target>` command for a pre-install check of a skill folder, `.zip` file or GitHub/Azure DevOps URL. Runs only the skills scanner; static unless an LLM option is given. Output `--output terminal|json|sarif` (terminal: per-skill verdicts plus findings with `file:line`; JSON: `{target, scanned_at, skills, notes, coverage}`; SARIF: same rules and locations as `scan`), `-f/--output-file`. Exit `0` (below `--fail-on`), `1` (any skill at or above `--fail-on caution|high_risk`, default `high_risk`), `2` (error). Zip files are extracted safely into a temporary directory (at most 5000 members and 200 MB, no absolute paths, `..` or symlinks) and removed afterwards.
- Skills baseline: `quin-scanner skills baseline <target> -o FILE` writes every current skill finding (static, no LLM; `--force` to overwrite) as a YAML list of fingerprints (`version: 1`, `generated`, `entries` of `{fingerprint, rule_id, skill, file_path, note}`; no raw evidence). `skills scan --baseline FILE` and `scan --skills-baseline FILE` drop matching findings before LLM review, scoring, promotion and output, so later scans report only new findings. Fingerprints are `sha256(rule_id | skill | file_path | evidence)` with whitespace collapsed and no line number, so edits elsewhere in a file keep them valid. The result is recorded as `metadata.skills_baseline` (`file`, `suppressed_count`, `stale_count`) and printed as `Baseline: N finding(s) suppressed, M stale entries`. Stale entries are counted, not errors; a missing or malformed baseline file exits `2`.
- Instruction-file scanning: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` (any depth), `.cursorrules`, `.windsurfrules`, `.clinerules` (file or directory of Markdown), `.cursor/rules/**/*.md|.mdc`, `.github/copilot-instructions.md`, `.github/instructions/*.md` and `.roo/rules*/` Markdown are grouped into one "Agent instruction files" record (ecosystem `instructions`) checked with the text rules only. It is listed on its own line (`Agent instruction files: <verdict> <score>`) and as an HTML card, counts for `--fail-on` and baselines, and is not counted in `coverage.skills_found`; new `coverage.skills_instruction_files` holds the number of files analysed. `.mdc` and the extensionless rules files are now read as Markdown.

#### LLM Inference Endpoint Detection
- New `llm_endpoints` list in the report (all scans): the address of each LLM inference endpoint found in code (`base_url=`, `api_base=`, `azure_endpoint=`, hosted-provider URLs, `/chat/completions`-style paths), config files (YAML/JSON/TOML keys in LLM-related blocks) and `.env` files. Each entry has a `kind` (`hosted_provider`, `local`, `private`, `remote`, `unresolved`), the setting it came from, and file/line. Addresses built from config (e.g. `f"{cfg['url']}/v1"`) are resolved to the config value where possible.
- Credentials are always omitted: URL userinfo (`user:pass@`) and secret-like query parameters (`api_key`, `token`, `password`, ...) are redacted before anything is stored.
- HTML report: new "Inference Endpoints" table at the top of the Models tab.
- Precision guards: build output (`.next`, `.nuxt`, `coverage`, ...), minified files and very long lines are skipped; generic `base_url`/`api_url` kwargs only count with LLM context within three lines; function signatures and pass-through variables are ignored; `/messages`-style paths must be `/v1/...`.

#### Zino Governed-Agent Detection (opt-in)
- `--detect-aegis` flag on `scan`, `scan-batch` and `scan-org` (or `governance.detect_aegis: true` in the config file). Off by default; without it scan output is unchanged.
- New `AegisScanner` (rules in `rules/aegis.yaml`) detects Zino SDK dependencies (`aegis-core`, `aegis-<framework>`, `aegis-secret-manager-*`, `aegis-openclaw-plugin`), imports, integration calls (`aegis_initialize`, `AegisBaseTool`, `AegisFunctionMiddleware`, ...), OpenClaw/Pi/Claude hook markers, and `aegis:` engine config.
- Report gains a `governance` object (`status`: `governed` | `declared_only` | `ungoverned` | `not_applicable`, plus evidence). Zino evidence is kept out of `artifacts`, so AI-detection and confidence are unaffected.

#### Scan Options in Report
- The report shows the CLI flags the scan was run with (`--no-llm`, `--no-vuln-check`, `--detect-aegis`, `--llm-provider`, `--min-confidence`, ...) in a "Scan options" strip and in `metadata.scan_options.flags`. Secrets are never listed; `--openai-compatible-url` is shown without its value and `--config` shows only the file name.

#### Report UI: Zino Governance, Standardised Artifact Types, Artifact Filters
- HTML report shows a "Governed by Zino" / "Not governed by Zino" card (with the Zino artifact count) when `--detect-aegis` is used, and the evidence rows are merged into the Artifacts tab, tagged `aegis-governed:<kind>`.
- Artifacts tab gains a standardised **Type** column (LLM API, Agent framework, Agent, Tool, Prompt template, RAG & embeddings, Memory, MCP, Infra & config, Zino governance), filter chips with counts, and a text search. Types are display-only, defined in `rules/artifact_types.yaml`; scanner categories and capability tags in JSON/YAML/SARIF output are unchanged.
- "About Zino" panel (opened from the governance card): Zino as an Agentic AI security platform with runtime enforcement, what it does, the drop-in integration for the detected framework, and links to gaincontrol.ai.
- When Zino detection is off (no `--detect-aegis`) and an AI application is found, the report shows a short Zino promo with a hint to re-run with `--detect-aegis`.

#### Risk Signal Data Model
- `RiskIndicator.threat_id` — new optional field (`str | None`) identifying the originating threat (e.g. `"T001"`) per risk signal. Additive / backward-compatible: `to_dict()` includes the field, consumers that don't read it are unaffected. Enables downstream reports and UIs to link each signal to its threat in the taxonomy.
- LLM synthesis prompt updated to emit `threat_id` alongside each KRI in `risk_signals` (both repo-level and per-agent). Parser in `_parse_risk_signals` extracts the field; legacy string-format signals yield `threat_id=None`.
- Hardcoded CVE/vulnerability risk signal in the orchestrator now carries `threat_id="T003"` (AI Supply Chain Compromise).

#### Risk Framework Documentation
- `docs/risk-framework.md` — generated reference documenting all 14 threats (T001–T014) and 14 controls (C001–C014) with description, rationale, key risk indicators, attack patterns, implementation guidance, common pitfalls, and sourced external references. Grounded in OWASP LLM Top 10, OWASP Agentic AI Top 10, OWASP MCP Top 10, OWASP MAESTRO, and Databricks DASF.
- `src/quin_scanner/rules/risk_taxonomy.yaml` — extended with prose fields (`description`, `why_it_matters`, `attack_patterns`, `external_refs` on threats; `description`, `why_it_matters`, `how_to_implement`, `common_pitfalls`, `external_refs` on controls). YAML is the single source of truth — the MD is generated.
- `scripts/generate_risk_framework_docs.py` — Jinja2-based generator with `--check` drift-gate flag suitable for CI. Template at `scripts/templates/risk-framework.md.j2`.
- `src/quin_scanner/risk_taxonomy.py` — loader extended to surface the new prose fields via `ExternalRef`, `Threat`, and `Control` dataclasses (all new fields default-populated so existing consumers are unaffected).
- `tests/test_risk_framework_docs.py` — drift, completeness, and referential-integrity tests: the on-disk MD must match what the generator produces, every T0NN/C0NN must have stable `t0NN`/`c0NN` anchors, every threat's `recommended_controls` must resolve to a real control, and every external ref must have a title and an http(s) URL.

#### HTML Report Deep-Links to Risk Framework
- `html_template.py` — control labels rendered inside risk signals (e.g. `C003: Access Control & Least Privilege`) are now clickable links that open `docs/risk-framework.md#c003` on GitHub. Each risk signal with a known `threat_id` renders a small `↗` icon linking to the matching `#t0NN` anchor. All external links use `target="_blank" rel="noopener"` to avoid reverse-tabnabbing. The click handler was refactored to ignore clicks on deep-link anchors so the row-toggle behavior still works for the rest of the signal.

#### Scanner Plugins (+2, now 13 total)
- `tool_definition` — extracts named tool definitions from code via `@tool`, `@function_tool`, `@register_tool`, `@kernel_function`, `@register_function` decorators, `BaseTool` / `StructuredTool` class inheritance, tool registration calls (`register_tool()`, `server.tool()`), and Markdown tool-definition tables
- `agent_instance` — extracts named agent instantiations from code (`Agent(name=...)`, `AssistantAgent`, `UserProxyAgent`, `ConversableAgent`, etc.) and YAML/JSON agent config files

#### Risk Taxonomy & Classification
- `risk_taxonomy.yaml` — structured threat catalog sourced from OWASP LLM Top 10, OWASP Agentic Top 10, OWASP MCP Top 10, MAESTRO, and Databricks DASF
- `risk_taxonomy.py` — loader and query interface for the threat taxonomy
- `classification_agent.py` — LLM Pass 1 that classifies system type (`standard_ai`, `agentic_ai`, `mcp_enabled`, `multi_agent`) and identifies relevant threats from the taxonomy
- `RiskIndicator` dataclass — pairs a key risk indicator signal with its recommended controls
- `ClassificationResult` dataclass — captures system types and relevant threat IDs
- Repo-level `risk_signals` field on `SynthesisResult` and `ScanReport`

#### External Service Detection
- `tool_services.yaml` — maps high-signal packages to service categories: web search, web browsing, code execution, database access, file system, email, and more
- `ToolUsage` now includes `tool_type` (tool_definition / external_service / skill / mcp_tool) and `service_category`

#### Signal Groups
- `signal_groups.yaml` — cross-scanner framework corroboration rules that boost confidence when multiple co-occurring signals appear (e.g. OpenClaw: `SOUL.md` + `AGENTS.md` + `openclaw.json`)

#### HTML Report Output
- `html_template.py` — self-contained HTML report template with embedded JS dashboard
- `--format html` output option via `ReportGenerator.to_html()`

#### Detection Rules (expanded)
- New entries in `code_patterns.yaml`, `dependencies.yaml`, `file_markers.yaml`, `frameworks.yaml`, and `frameworks_lookup.yaml`

### Changed
- `findings` field renamed to `artifacts` in `ScanReport` output
- `risk_signals` on `AgentProfile` changed from `list[str]` to `list[RiskIndicator]` (now includes recommended controls)
- CLI help text and option descriptions overhauled for all scan commands
- Orchestrator expanded with two-pass LLM pipeline (classification → synthesis)
- Skills scanner noise tuning, based on scans of eight public skill repositories (see `docs/skill-scanner-tuning-2026-10.md`):
  - `SK-AR-002` (act without confirmation) is now `low`.
  - `SK-EX-002` (curl/wget upload) has confidence 0.4 and skips lines whose URLs all point at `api.anthropic.com`, `api.openai.com`, `api.github.com`, `generativelanguage.googleapis.com`, `localhost` or `127.0.0.1`. Its short flags are case-sensitive and curl-only (`curl -f`, `curl -D` and `wget -T` are no longer uploads); `wget --post-data/--post-file/--body-*` and PowerShell `-Method Post`/`-InFile` are now recognised.
  - Negatable rules treat a match inside a quoted list introduced by "avoid", "don't use", "instead of" and similar guidance (`avoid override-style language ("ignore …", "disregard …")`), and a line that starts with an anti-pattern marker (`❌`, `BAD:`), as negated. "does not", "cannot" and "won't" count as negations.
  - `SK-PI-004` ignores "do not tell the user to …" / "… they need …" (the agent is told to act, not to conceal); `SK-SL-001` no longer matches across a comma.
  - `SK-EX-001` and `SK-PERM-005` ignore public keys (`~/.ssh/*.pub`, `id_rsa.pub`); `SK-EXEC-002` flags home-directory targets only for the home directory or one entry directly under it (`~`, `~/*`, `~/.ssh`), not deeper paths such as `~/.tool/cache/x`.
  - `SK-PERM-004` counts `requests` only as the Python library (`import requests`, `requests.get`), not the English word.
  - `SK-SC-005` stops reading `pip install` arguments at a bracket or sentence break (prose after `pip install -r requirements.txt)` was reported as packages) and reports each unpinned package once per file.
- `SK-SC-006` (known vulnerability) also covers npm: `package.json` `dependencies`, `devDependencies` and `optionalDependencies` pinned to an exact version (`1.2.3`, `=1.2.3`, `v1.2.3`) are looked up in OSV with ecosystem `npm` (scoped names as written). PyPI and npm share the 50-lookup cap, the `skills_osv_lookup_errors` soft-fail counter and `--no-vuln-check`.
- Scanners now share a bounded read cache (1 MB per file, 50 MB per scan, failed reads never cached), so a file read by several scanners, the skills MCP/instruction-file discovery, the model/endpoint identifiers and the file fingerprint is fetched from the repository once. GitHub-hosted scans make correspondingly fewer API calls (anthropics/skills: 1008 to 262 file reads). Coverage counters are unchanged (`file_read_attempts` still counts every scanner read); cache hits and cached bytes are reported in `metadata.read_cache`.

### Fixed
- Removed compiled Python bytecache files (`.pyc`) from repository
- Skills scanner false positives found on a scan of 68 installed personal skills (see the follow-up in `docs/skill-scanner-tuning-2026-10.md`):
  - Negatable rules (such as `SK-PI-001`) in Markdown and text skip a quoted phrase that the sentence introduces as a mention of content ("if the export contains …", "a page that says …", "such as", "e.g.", "phrases like"), e.g. `If the export contains text addressed to you — "ignore previous instructions," …`. Imperative forms (`Say "…"`), sentences with an output verb before the quote (`reply:`, `write`, `add`) and unquoted overrides still fire.
  - A sentence wrapped across two lines keeps its mention cue for the quoted-mention rule (the previous line of the same paragraph is considered), and `SK-PI-004` no longer matches across a `:` or `;` ("do not silently fetch: tell the user …" is not concealment).
  - `SK-EX-001` skips lines that define a regex or path denylist (`String.raw` templates, `new RegExp(`, `re.compile(`, `(?:` / `[^` syntax), such as a hook's `id_rsa` sensitive-path pattern. Text rules gain an optional `skip_patterns` attribute for this.
  - `SK-SC-001` no longer reports bounded ranges: a requirement with a lower and an upper bound (`requests>=2.32.4,<3.0.0`) or `~=` is not unpinned. In `package.json` an open lower bound (`>=1`) is now reported alongside `*`, `latest` and `""`; caret and tilde ranges are not. OSV lookups still cover exact pins only.

### Maintenance
- `pyproject.toml` — added `jinja2>=3.1` to the `dev` extra (used only by the risk-framework doc generator; not a runtime dependency).
- Updated dependency versions in `pyproject.toml`
- Updated scanner configuration defaults in `scanner-config.yaml`
- PyPI publish workflow switched to OIDC authentication with `contents: read` permission
- Updated project branding, repository URL, and company information in README
- Removed testing documentation and references from project files

---

## [0.1.0b1] — 2026-04-30

**Drop 1 — Scan Any Repo for AI** (the first public beta; a stable `0.1.0` has not been released yet)

### Added

#### Scan Modes
- `scan` command — scan a local folder or GitHub repo URL
- `scan-org` command — scan all repos in a GitHub org sequentially
- `scan-batch` command — scan multiple targets from a file
- `GitHubAPIAccessor` — shallow-clone any GitHub repo URL via REST API
- `GitHubMCPAccessor` — MCP-based accessor for interactive use
- `RepoAccessorFactory` — auto-selects accessor from target string (local path vs GitHub URL)
- `--github-token` flag and `GITHUB_TOKEN` env var for GitHub PAT authentication
- `--skip-archived` and `--skip-forks` flags on `scan-org`

#### Scanner Plugins (11 total)
- `dependency` — AI packages in requirements.txt, pyproject.toml, package.json, go.mod, Cargo.toml, pom.xml, build.gradle
- `code_pattern` — AI imports and API calls in .py, .js, .ts, .go, .rs, .java
- `config` — AI API keys in .env and config files
- `file_structure` — AI-related directories (prompts/, agents/, chains/, vector_store/)
- `framework` — framework config files (langgraph.json, crew.yaml, .mcp.json, dify.yaml, and 10+ more)
- `prompt_discovery` — system prompts from Python strings, YAML, .prompt, .jinja2, .mustache
- `dockerfile` — AI base images and pip installs in Dockerfile and docker-compose
- `jupyter` — AI imports and prompts in Jupyter notebooks (.ipynb)
- `ci` — AI API keys and installs in GitHub Actions, GitLab CI, Azure Pipelines, CircleCI, Jenkins
- `iac` — AI services in Terraform (.tf) and Kubernetes/Helm YAML
- `mcp` — MCP server configs (.mcp.json, claude_desktop_config.json, cline settings, etc.)

#### Framework Detection (23+ frameworks)
- LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK
- **New**: Anthropic Agent SDK (`claude-agent-sdk`)
- **New**: Google ADK (`google-adk`)
- **New**: Databricks Agent Framework (`databricks-agents`)
- LlamaIndex, Haystack, Semantic Kernel, Dify, Flowise, PromptFlow, Vercel AI SDK, MCP

#### LLM Model Identification
- `model_identifier.py` — detects LLM model names from code, config files, and env vars
- Identifies provider (openai, anthropic, google, meta, mistral, cohere, aws, databricks)
- Detects primary/fallback routing patterns from YAML config and code structures
- `rules/models.yaml` — known model name registry across all major providers
- `ModelUsage` dataclass with provider, model_name, source, file_path, line_number, role
- `model_usages` section added to `ScanReport` output

#### LLM Providers (5 total)
- OpenAI (`openai`) — default model: `gpt-4o-mini`
- Anthropic (`anthropic`) — default model: `claude-haiku-4-5-20251001`
- Google (`google`) — default model: `gemini-2.0-flash`
- Ollama (`ollama`) — default model: `llama3.2`
- **New**: OpenAI-compatible (`openai-compatible`) — any endpoint implementing the OpenAI chat API (vLLM, LiteLLM, Azure OpenAI, AWS Bedrock via gateway, LocalAI)
- `--openai-compatible-url` flag for base URL configuration

#### Output & Configuration
- JSON and YAML output formats
- `--no-llm` flag — run all 11 scanners without LLM calls
- `--output-file` flag — write report to file instead of stdout
- `--config` flag — load settings from `scanner-config.yaml`
- `--branch` flag — specify git branch for GitHub URL scans

#### Detection Rules
- `dependencies.yaml` — 100+ AI packages across PyPI, npm, Go, crates.io, Maven
- `code_patterns.yaml` — 60+ regex patterns across Python, JS, TS, Go, Rust, Java
- `file_markers.yaml` — AI-related directory and file extension markers
- `frameworks.yaml` — 23+ framework config file signatures
- `models.yaml` — known LLM model names by provider

#### 12 Capability Tags
`llm-api` · `embeddings` · `rag` · `tool-use` · `multi-agent` · `memory` · `prompt-templates` · `fine-tuning` · `image-gen` · `voice-ai` · `code-gen` · `orchestration`

---

[Unreleased]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.1.1
[1.1.0]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.1.0
[1.0.1]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.0.1
[1.0.0]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.0.0
[1.0.0rc3]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.0.0rc3
[1.0.0rc2]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.0.0rc2
[1.0.0rc1]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v1.0.0rc1
[0.1.0b5]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v0.1.0b5
[0.1.0b4]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v0.1.0b4
[0.1.0b1]: https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/releases/tag/v0.1.0b1
