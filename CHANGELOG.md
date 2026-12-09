# Changelog

All notable changes to warden are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/),
and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the policy
format or the API. Each such change says so, and how to migrate.

Add your change under **Unreleased** in the same pull request.

## Unreleased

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
