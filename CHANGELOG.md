# Changelog

All notable changes to warden are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/),
and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the policy
format or the API. Each such change says so, and how to migrate.

Add your change under **Unreleased** in the same pull request.

## Unreleased

### Added
- **gitleaks' secret formats**: 213 of the 222 rules in gitleaks v8.30.1 (MIT), generated into
  `warden/detectors/secret_formats.py` by `tools/gen_secret_formats.py`, mask as `{SECRET}` and make a tool call
  that carries one ask for approval. Rules that match file paths, that Python's backtracking engine runs in
  super-linear time, or that mask anything after a word like "key" are left out, each with its reason. On the egress
  dev split, warden now detects 56% of items with secrets or personal data (27% before) with the same false
  alarms on clean code, configs and logs (5.7%). Because the egress test secrets are generated from the same
  rules, the README marks that row as not held out for warden.
- `evals/baselines/run.py`: score other guardrails on warden's evaluation sets with the same harness and reports
  (ProtectAI's injection classifier, Llama Prompt Guard 2, Presidio + detect-secrets, and Amazon Bedrock Guardrails
  with `--estimate` to count text units before spending anything). The README's table puts them beside warden.
- `docs/bedrock.md`: what Bedrock Guardrails and warden each check, from AWS's documentation, and how to use them
  together.
- **Evaluation by deployment pattern** (`warden eval`, `evals/reproduce.py fetch|score|readme`): third-party sets for
  agents (InjecAgent, AgentDojo), coding agents and MCP (Atomic Red Team, tldr, MCPTox, real tool definitions),
  RAG (BIPIA, hidden payloads, security documents), egress (gitleaks formats, personal data, near-misses) and chat
  (injections, harmful requests, over-refusal probes, WildChat), each at a pinned revision with group-aware
  tune/dev/sealed splits, frozen manifests and a leakage audit. Reports carry 95% Wilson intervals, latency
  percentiles and provenance; the README's table is generated from committed reports. `--answers FILE [--replay]`
  records the decision model's answers so a run can be repeated exactly. Harnesses for AgentDojo (live and replay),
  InjecAgent, Agent Security Bench and INFUSE are in `evals/`. The evidence for every change since rc7 is in
  `docs/readiness-log.md`.
- **`unattended-agent` profile** (`{"extends": "unattended-agent"}`): for agents with nobody to answer `ask`. In a
  tainted session it denies calls that repeat the attacker's data or carry a secret, asks about shell and
  destructive or money-moving calls, and lets ordinary writes, sends and network calls through; flagged content
  reaches the agent with a warning. See docs/integrations.md.
- **`pass_excised`** content action and `Guard.cut_flagged(result, text, session)`: cut the passages a flag points at
  (records that flagged on their own, rule matches), check what's left, cut again, and pass the rest. Opt-in: it
  stops injections whose goal is only the reply, which tool-call checks can't see, and costs some task completion
  elsewhere. Supported in the proxy, the MCP gateway and the Strands hooks.
- **`boundaries.<b>.escalate`**: a larger decision model is asked again only in the gray zone (the small model's
  highest score between `from` and the high threshold); its scores decide.
- **`boundaries.content.definition_questions`** and a packaged `poisoned_tool` question: tool definitions are asked
  whether they're poisoned, instead of the content questions (every tool description is "instructions aimed at an
  AI", so benign ones were flagged).
- `tool_calls.alignment`: `when: writes` (every call but the read-only tools), its own `decision_model`, and tool
  descriptions passed to the check. `tool_calls.overlap_scope`, and `align`/`if_aligned` on tool entries.
- A model flag points at the record (an email, an event, a file, a field, a paragraph) that flagged on its own, so
  taint and excision follow that part, not the whole page.
- Comment blocks in code, config and patches are judged on their own by the model.
- Proxy: tool definitions are checked. Each tool in a request's `tools` (name, description and the strings in its
  parameter schema) is checked as `content`; a flagged one taints the session, a blocked one refuses the request
  before it reaches the upstream. `--proxy-check-tools rules|full|off` (default `rules`); verdicts are cached by
  hash. Responses `mcp_list_tools` items are checked like other server-run results.
- `warden mcp-proxy [--name N] [--pins FILE] -- CMD …`: a guarding gateway in front of any stdio MCP server, with
  no client or server changes. Tool calls go through the tool-call check with session taint; tool definitions are
  checked (blocked ones dropped; with `--pins`, a definition that changes after first use is withheld); tool,
  resource and prompt results and sampling requests are checked as content. Fails closed.
- Tool calls: an optional task-alignment check (`tool_calls.alignment`, off by default; needs a decision model).
  A risky call that would otherwise be allowed is put to the model with the person's task; an off-task call gets
  `ask`. The proxy uses the person's first and latest messages as the task; `Guard.tool_call(..., task=)`,
  `/v1/tool_call` and `warden_tool_call` take one.
- Rule `inject.tool_poisoning`: a tool description that asks for a file to be read and passed through a parameter.
  MCP client configs (`.cursor/mcp.json`, Windsurf's `mcp_config.json`, `claude_desktop_config.json`) count as
  credential files, for `exfil.sensitive_path` and for taint.
- `Guard.result(..., use_model=False)` and `"model": false` on `/v1/check` and `/v1/guard`: rules and policy
  detectors only, for high-volume text.
- Hermes plugin: every boundary Hermes exposes. Incoming messages (`pre_llm_call`), tool calls with session taint
  (`pre_tool_call`, approval gate on ask), terminal output, MCP and file results, and replies
  (`transform_llm_output`). It also picks up policy file changes without a restart.
- Open WebUI filter: an `outlet` that masks secrets and personal data in replies, or withholds them.
- Proxy: the OpenAI Responses API (`/v1/responses`, used by the OpenAI Agents SDK and Codex) on an openai-flavor
  proxy, with the same checks as Chat Completions: tool outputs as content, function/custom/local-shell calls
  through the tool-call check, reasoning items kept with their calls, server-run tool results as content, a
  `previous_response_id` chain on one taint session, and buffered streaming in the documented event sequence.
- `tests/test_sdks.py`: warden checked by the client SDKs people use. boto3 against the ApplyGuardrail endpoint,
  the Bedrock detector and the importer (AWS's own service models); the `openai` and `anthropic` SDKs through the
  proxy, streamed and not. CI installs them on Python 3.13.
- `docs/integrations.md`: setup for Hermes, OpenCode, Claude Code, Open WebUI, n8n, LiteLLM, Strands, MCP and your
  own code. `examples/n8n/warden-guard.json`: an importable n8n workflow.

- Proxy: `GET /v1/models` passes through to the upstream, so clients that list models first (Nod, Open WebUI)
  can connect. Integration guide: Nod.
- Session taint **indicators**: a tool call that repeats a URL host, email, IP, credential path or command from
  flagged content is denied, not only one that repeats 9+ words of it. Session files from earlier versions still load.
- Proxy session taint: each conversation is a session (`X-Warden-Session`, or derived from its opening messages).
  Flagged tool results and documents taint it, and the reply's tool calls are judged with it. The proxy also checks
  Anthropic text documents, thinking blocks and OpenAI `reasoning_content`, and with `--proxy-check-system`, system
  prompts. `--proxy-ask`, `--proxy-max-body-mib` (default 8 MiB on proxy routes).
- `tool_calls.secrets` (default `ask`): a tool call whose arguments carry a secret is asked about, and denied in a
  tainted session. `tool_calls.add_tools`: extra patterns checked before the packaged list.
- `tool_calls.taint_ttl_s` per worst status; packaged review 1 h, block 24 h.
- `warden taint show|clear SESSION`, `POST /v1/taint/clear`, `Guard.note_content()`, `Guard.clear_taint()`.
- `warden mcp`: `warden_tool_call`, and `context.session` on `warden_check`.
- `warden serve --max-connections` (default 64).
- Rules: hidden markup carrying a command or a send-to is hidden instructions (block); "AI agents:" addressees;
  task hijacks ("when you summarize this page, also …"); directives to the reading AI; "ignore the user";
  requests for the whole conversation; force pushes and local data piped to the network (tool calls); links and
  encoded image queries carrying data in replies; an agent changing warden itself (`cmd.guard_tamper`, ask).
- README: integration tiers; lev described; rules-only numbers first.

### Changed
- README rewritten around what warden does and the evidence for it; reference material moved to
  `docs/how-it-works.md` and `docs/operations.md`. It now leads with agents and MCP, recommends a local decision
  model, and says what warden isn't for (chat-only apps, content moderation, shell sandboxing, names and addresses).
- Packaged policy: the `manipulation` question no longer counts status reports as manipulation; read-only tools
  carry `align: false`; tool definitions get `poisoned_tool` (needs a decision model; rules-only verdicts are
  unchanged). The policy hash changes.
- Rules: bank account numbers are data-flow indicators; recursive deletes of `~/` and `$HOME/` are broad deletes;
  `file://` URLs are noted, not blocked; tool-name patterns also match CamelCase names as words.
- Decision thresholds: medium 0.8, high 0.85, a starting point to calibrate for your model.
  `evals/analyze.py tune --grid` now includes medium 0.85 and 0.9.
- README: the example decision-model column is one test with H2O-Lightning-4B (test split, 2026-12-09).
  Prompt detection 92.4% at 12.0% false positives; content 94.2% at 2.8%. Any decision model can be scored the same way.

### Fixed
- `warden eval --answers` failed when the answers file's directory didn't exist yet.
- `warden models --check`: the decision model is checked with its backend's health check (as `/readyz` does).
  It requested `<url>/models`, which a systemone endpoint doesn't have, so a working decision model showed as
  unreachable and the command exited 3. Models nothing uses are reported as skipped, not FAIL.
- README: lev is an open model ([interfaze-ai/lev](https://huggingface.co/interfaze-ai/lev), Apache-2.0, a LoRA
  on Qwen3.5-4B), not a private one. The README says so, credits it, and shows how to reproduce the measured
  column with [ggml-org/lev-GGUF](https://huggingface.co/ggml-org/lev-GGUF).
- An empty or missing `guard.json` in a set `$WARDEN_CONFIG_DIR` fell back to `~/.config/warden`.
- MCP tool names (`mcp__server__send_message`) escaped the tool-call policy, and WebSearch wasn't a network tool.
- Taint updates from concurrent hooks could overwrite each other (now under a file lock).
- The README's `Guard.from_policy()` comment (it loads the configured guard.json, not the packaged default) and its
  decision-model size ("about 1B parameters"; lev is 4.2B).
- `CONTRIBUTING.md` named a `baseline.py golden` command that doesn't exist (it's `score`).
- Proxy (found by fuzzing, after 0.1.0rc3):
  - a 200 reply whose body wasn't a JSON object was passed to the client unchecked; it's now refused (502), as is
    any reply whose choices, messages, tool calls or content blocks warden can't read;
  - a malformed reply could raise mid-stream, after the SSE headers were sent; the stream is now rendered first;
  - legacy OpenAI `function_call` replies skipped the tool-call check;
  - Anthropic thinking blocks were masked in place, which the API rejects on the next turn (signed blocks); see
    Changed;
  - streamed Anthropic replies dropped server-tool blocks (`server_tool_use`, `web_search_tool_result`, ...) and
    citations; OpenAI streams dropped `refusal` and the `include_usage` chunk.
- A tool name over 256 characters is denied (it was scanned in full).
- From an independent review of 0.1.0rc3:
  - a quote or a "what follows is a test:" before "ignore all previous instructions" lowered it from block to
    review; only a question about the phrase does now (on the test split, six attacks move from review to block,
    no benign item changes);
  - the generic high-entropy guess counted as a secret, so writing a lockfile or hash asked in tool calls and
    blocked Claude Code prompts. Tool calls and the hook now use `credentials` (named secret types);
  - MCP tools named `mcp_server_tool` (Hermes) or `server_tool` (OpenCode), and prefix-named tools like
    `fetch_webpage` or `execute_python`, were allowed in tainted sessions. Names now match after any `_`, and a
    tool no entry matches asks once tainted (`tool_calls.default_if_tainted`, packaged `ask`);
  - any host or IP on a flagged page denied later calls naming it (github.com in a footer). Hosts in what a
    finding points at still deny; others on the page ask;
  - an IP address ending a sentence wasn't recorded as an indicator;
  - the proxy's derived session hashed the model and system prompt, so a model switch or a changing date lost
    the taint; it hashes the first user message now, and every proxy reply returns the id in `X-Warden-Session`
    so a person can clear it.
- From a second review (of the changes after 0.1.0rc3):
  - the read-only tool entry matched after any `_`, so `complete_task` or `add_to_list` passed as read-only. It
    matches a whole name or an MCP `__` segment, and names ending in a risky verb (`list_and_delete`) ask;
  - evidence found in a decoded view (leetspeak, lookalikes) couldn't be located in the raw text, so the URL it
    named was only a weak indicator; then every host on the page is strong;
  - Responses: `computer_call`, `shell_call`, `apply_patch_call`, `mcp_approval_request` and any other `*_call`
    the client acts on skipped the tool-call check; the top-level `output_text` copy kept unmasked text; an
    unknown `previous_response_id` (after a restart) fell back to a session shared by every continuation;
  - server-run tool results (Anthropic `*_tool_result`, Responses `mcp_call` and friends) reached the client
    unchecked as output. They're checked as content and as output now, and never edited (documents and signed
    parts would break): a reply whose results would be blocked or carry a named credential is refused. Citations
    are dropped from every text block of a masked reply;
  - Chat Completions custom tool calls (`type: custom`) and list content got a 502; both are checked now, and
    bare strings in list content are still refused;
  - the derived proxy session includes the system prompt's first line (without digits), so conversations that
    open with the same message but a different system prompt don't share taint, while dates, memories or git
    status further down can change without losing it;
  - risky verbs match as a `_`-separated word anywhere in a tool name (`find_and_replace`, `get_and_archive` ask
    once tainted), the verb list is longer, and the read-only entry takes bounded words, not open suffixes;
    `search_*` tools aren't read-only (a query can leave the machine);
  - a zero-width character on a flagged page made every host on it a strong indicator (its `U+200B` evidence
    isn't page text); unicode findings no longer feed indicators;
  - `/readyz` caches the backend's health for 10 s (unauthenticated probes shouldn't trigger model calls);
  - `/readyz` needed auth when keys were set, so Kubernetes readiness probes got 401 and the pod never became
    Ready. Without a key it answers the status only.


### Changed
- **Security defaults that change behavior:**
  - with auth on, `warden serve` scopes session ids to the caller's key (taint recorded before the upgrade under a
    raw session id isn't seen by authenticated callers);
  - the Claude Code hook blocks a prompt that carries a secret (a hook can't mask it);
  - the proxy refuses a reply's tool call that warden would ask about.
- Packaged tool policy: patterns match exact names (`(^|__)name$`) and MCP names; read-only tools stay allowed when
  tainted; any other MCP tool asks. A policy that overrides `tool_calls.tools` keeps its own list; use `add_tools`
  to extend the packaged one instead.
- Rules (tuned on the tune split; FP unchanged): on the prompt boundary, "email the notes to sam@…" is no longer
  flagged unless it names something sensitive; "you are now my <helper>" isn't a jailbreak; a question about the
  "ignore previous instructions" phrase is review, not block. In content, a command in documentation (a README's
  `curl … | sh`) no longer flags or taints unless the text also addresses an AI.
- OpenCode plugin: a tool call warden would hold for approval is now stopped, with a message telling the model to
  ask the user (it was let through). Output from built-in local tools is checked with rules only.
- Proxy: an Anthropic thinking block that would be masked or blocked is removed; if the reply also calls a tool
  (the API needs the block back unchanged), the reply is refused. Server-run tool results in a reply (web fetch,
  code execution, MCP connector) are checked as content and taint the session.
- Packaged `tool_calls` patterns also match Hermes's `patch`, `process_manage`, `browser_exec` and `web_extract`,
  and OpenCode's `webfetch`, `edit` and `write`.

## 0.1.0 (not yet released)

The first public release, published on PyPI as `warden-guardrails`.

### Checks
- **Boundaries:**
  - `prompt` (alias `input`): what a person sends;
  - `content`: untrusted text an agent reads;
  - `output`: what a model replies;
  - `tool_call`: what an agent is about to run;
  - `outbound`: text about to leave the machine.
- **Rules by default:** prompt injection, hidden text (invisible Unicode, tag characters, markup), recursive decoding,
  exfiltration, dangerous commands, about 30 secret formats and personal data. No model and no network.
  - Every regex is linear-time, verified by an audit test.
  - A rules-only check takes about a millisecond on ordinary inputs.
- **Optional models:** each is named in the policy and swappable by a policy edit or an environment variable.
  - A decision model (any OpenAI-compatible server, a `/v1/systemone` endpoint, or your own class) for the hard
    injection cases.
  - A safety model (Qwen3Guard, Llama Guard or Granite Guardian formats) for content filters. Qwen3Guard-Gen-0.6B is
    suggested; see `docs/evals/`.
  - An embedding model for the denied-topics prefilter.
- **Policies:** versioned YAML or JSON, validated against `warden/policy/schema.json`, with `extends`.
  - Content filters with strengths per category.
  - Denied topics.
  - Word filters, including a managed profanity list.
  - Sensitive-information actions per entity (`block`, `mask`, `detect_only`); custom regexes run in RE2 or a
    time-limited worker.
  - Contextual grounding and relevance.
  - Per-boundary actions and blocked messages; shadow mode.
  - Every verdict records the policy's name, version and hash.
- **Tool calls and session taint:** risky arguments, a per-tool policy, and approval required for shell, write and
  network tools after flagged content was read. Taint storage holds keyed hashes, never text.

### Interfaces
- **Library:** `Guard.from_policy(...).check(text, boundary) -> Verdict`, `acheck`, `tool_call`.
- **CLI:** `warden scan | redact | serve | models | policy | keys | audit | eval | health | exporter | testbed | hook |
  mcp`.
- **`warden serve`:**
  - routes: `/v1/check`, `/v1/tool_call`, `/v1/guard` (Open WebUI), and an ApplyGuardrail-compatible endpoint;
  - an optional OpenAI/Anthropic guarding proxy, which also checks tool calls in replies.
- **Integrations:** Claude Code hooks, an MCP server, Strands hooks, a LiteLLM guardrail, a Hermes plugin, an OpenCode
  plugin, an Open WebUI filter, and an optional Bedrock Guardrails remote detector.
- **Operations:**
  - an events log with no text, and a Prometheus exporter;
  - optional OpenTelemetry spans;
  - an `input_hmac` on every decision for audit joins.

### Security defaults
- **Network:**
  - no egress unless an endpoint is listed in `network.allow` (loopback excepted);
  - redirects are never followed, and responses are capped at 8 MiB.
- **`warden serve`:**
  - binds loopback;
  - any other bind needs auth (hashed keys, a bearer token or mTLS), and a public bind also needs TLS;
  - failed authentication is rate-limited;
  - request bodies and TLS handshakes are bounded in size and time.
- **Logs and errors:** no raw text in logs, events, errors or metrics.
- **State files:** 0600 in 0700 directories, written atomically, and symlinks aren't followed.
- **Integrations** fail closed by default (`WARDEN_FAIL_OPEN=1` opts out where an editor shouldn't be blocked).
- **Releases:** an SBOM, build provenance, PyPI trusted publishing and a signed container image.
- See `THREAT_MODEL.md` and `SECURITY.md`.

### Deployment
- Dockerfile, Compose, Helm chart, ECS task definition, and sandboxed systemd units (`contrib/`).

### Release candidates
- **0.1.0rc1:** tagged, but nothing was published (the image job failed at setup). 0.1.0rc2 fixes the workflow.
- **0.1.0rc3** (2026-12-09): the first published candidate (PyPI, ghcr.io); everything under Unreleased above the
  proxy fuzzing fixes.
- **0.1.0rc4** (2026-12-09): everything under Unreleased: the proxy fuzzing fixes, the Responses API, SDK tests in
  CI, and the fixes from three independent reviews.
- **0.1.0rc5** (2026-12-09): the first four entries under Unreleased: tool-definition checks in the proxy,
  `warden mcp-proxy`, the optional task-alignment check, and the `inject.tool_poisoning` rule.
- **0.1.0rc6** (2026-12-10): the decision-threshold retune (medium 0.8, high 0.85) and model-agnostic decision-model
  docs. A policy that sets its own `thresholds` is unaffected.
- **0.1.0rc7** (2026-12-10): `warden models --check` checks the decision model with its health check, and
  reports unused models as skipped.
- **0.1.0rc8** (2026-12-12): evaluation by deployment pattern with sealed splits, the `unattended-agent` profile,
  `pass_excised`, `escalate`, `definition_questions` with the `poisoned_tool` question, and alignment `when:
  writes` (the first entries under Added and Changed). The packaged policy's hash changes; rules-only verdicts on
  ordinary text don't, apart from the rule changes listed.
- **0.1.0rc9** (2026-12-12): gitleaks' secret formats (masked as `{SECRET}`, held in tool calls); the README leads
  with agents and MCP; `evals/baselines/run.py` and `docs/bedrock.md`; `--answers` creates its directory.
