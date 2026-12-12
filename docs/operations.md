# Running warden

Deployment, the CLI, logging and monitoring, configuration and the local test bed.

## Deploy

**HTTP service.** `warden serve` binds `127.0.0.1:8750`.
- **Scope:** one process per host, for loopback, a private network or behind a reverse proxy that terminates TLS.
  It isn't a public multi-tenant service. Session taint lives on the host's disk.
- **Routes:** `/v1/check` (verdict), `/v1/tool_call`, `/v1/taint/clear`, `/v1/guard` (Open WebUI filter),
  `/guardrail/{id}/version/{v}/apply` (Bedrock ApplyGuardrail-compatible), `/healthz`, `/readyz`.
- **`/v1/check` and `/v1/guard` body:** `{"text", "boundary", "context"?, "model"?}`. `"model": false` runs rules
  and policy detectors only (about a millisecond), for high-volume text such as file reads. `context.session`
  on a content check taints that session when the text is flagged. With auth on, session ids are scoped to the
  caller's key, so one caller can't taint, read or clear another's.
- **Limits:** a per-caller rate limit (`--rate`, `--burst`); request bodies up to 512 KiB (8 MiB on proxy routes,
  `--proxy-max-body-mib`); at most `--max-connections` (64) connections at once, more are closed unanswered.
- **With `--proxy URL`:** it's also a guarding proxy for `/v1/chat/completions`, `/v1/responses` and `/v1/messages` (and passes
  `GET /v1/models` through). It checks:
  - the person's message and, as content, the tool results and text documents since the model's last turn;
  - the reply, its reasoning or thinking text, and every tool call in it.

  Each conversation is a taint session: `X-Warden-Session`, or a hash of the opening messages (echoed back). A
  flagged tool result taints it, and later tool calls are judged with that taint. A tool call warden would *ask*
  about is refused, because nobody is there to ask (`--proxy-ask allow` lets it through, marked). System prompts
  are checked only with `--proxy-check-system`. Tool definitions (names, descriptions, parameter schemas) are
  checked as content, one by one: a poisoned one taints the session or refuses the request (`--proxy-check-tools`:
  `rules` by default, `full` to ask the model too, `off`; verdicts are cached, so an unchanged list costs nothing). Streaming is buffered, so no unchecked text reaches the client. A
  reply warden can't parse where it checks is refused (502), never passed on unchecked. Tested with the official
  `openai` (Chat Completions and Responses) and `anthropic` Python SDKs against a llama.cpp server: plain,
  streamed, tool calls and a full tool loop with thinking or reasoning sent back. Anthropic thinking blocks are signed, so one that would be masked or blocked is
  removed, and the whole reply is refused if it also calls a tool. Server-run tool results (web fetch, code
  execution, MCP connector) are checked as content.
- **Binding rules:**
  - A private or tailnet address needs auth: `--keys` (hashed keys from `warden keys --keys FILE new NAME`),
    `--token-file` or `--client-ca` (mTLS).
  - A public address, including `0.0.0.0` in a container, also needs TLS.
  - `--unix PATH` serves on a 0600 socket.

| Target | Files |
|---|---|
| Container | `Dockerfile`: non-root (uid 10001), read-only root filesystem, secrets at `/run/secrets` (mode 0600, owned by uid 10001; rootless podman: `--userns=keep-id:uid=10001,gid=10001`). Docker runs its `HEALTHCHECK`; podman ignores it in OCI images (use `--health-cmd` or probes) |
| Docker Compose | `deploy/compose.yaml` |
| Kubernetes | `deploy/helm/warden` (keys and TLS from Secrets, optional mTLS and policy ConfigMap) |
| Amazon ECS (Fargate) | `deploy/ecs/task-definition.json` (secrets from Secrets Manager) |
| systemd | `contrib/warden-serve.service`, `contrib/warden-exporter.service` (sandboxed system units) |

Release artifacts are built in CI with an SPDX SBOM, Sigstore provenance attestations, PyPI trusted publishing and
a cosign-signed image (`.github/workflows/release.yml`); how to verify them is in SECURITY.md.

## CLI

| Command | What it does | Exit codes |
|---|---|---|
| `warden scan [-b BOUNDARY] [--policy F] [--brief] [--no-model] [--dry-run] [--query Q] [--source F] [--tag-suffix S]` | Check text (stdin, `-f FILE` or arguments) | 0 allow · 3 review · 4 block · 5 redact · 1 error |
| `warden redact` | Print redacted text; counts on stderr | 0 nothing removed · 3 redacted |
| `warden policy validate F` / `test CASES [--policy F]` / `import --from bedrock F\|--guardrail-id ID` | Policies | 0 ok · 1 invalid or a failed case |
| `warden serve …` / `warden keys [--keys F] new\|revoke NAME` | HTTP service, API keys | |
| `warden taint show\|clear SESSION [--principal KEYID]` | A session's taint: show it, or clear it after a person has reviewed it | show: 0 clean · 3 tainted |
| `warden hook claude-code` / `warden mcp` / `warden mcp-proxy [--pins F] -- CMD…` | Agent integrations | `mcp-proxy`: the server's |
| `warden models [--policy F] [--check]` | Which models the policy uses, where, and whether they answer | 0 ok · 3 a model in use is down |
| `warden audit` | Find a text's past decisions by its keyed hash | 0 found · 1 none |
| `warden health [--brief]` | config, rules self-test, decision model, events log | 0 ok · 3 degraded · 1 down |
| `warden exporter` | `/metrics` (Prometheus) and `/healthz` | |
| `warden eval` · `warden testbed` | Measure the guard · local policy playground | |

## Logging and monitoring

**Events log.** Every guard call appends one JSON line to
`~/.local/state/warden/events.jsonl` (0600). That includes clean passes and cache hits, from every process
that uses warden (integrations, the CLI, `warden serve`, the test bed) writes to the same file.
- **What's in an event:** `ts`, `op`, `source` (e.g. `cli`, `serve`, `claude-code`, `testbed`), `level`, the verdict and action,
  categories, finding ids, the model score, model calls / ms / tokens, the policy name / version / hash, `chars`, `degraded`, `error`, `cached`, `ms`,
  `input_hmac` (a keyed hash of the text; `warden audit` finds a text's decisions with it) and `shadow` (the would-be verdict in shadow mode).
- **What's never in it:** the text under inspection.
- **Circuit breaker:** when the model's circuit breaker trips, one `model_down` event is written per trip.
- **Rotation:** the file rotates at 10 MB and keeps 3 old files (`events.jsonl.1`…).
- **Config:** `guard.json` → `"telemetry": {"enabled", "events_path", "max_bytes", "keep"}`.
- **Environment:** `WARDEN_TELEMETRY=0` turns it off (tests and evals set this), `WARDEN_EVENTS_PATH` moves it,
  and `WARDEN_SOURCE` or `telemetry.set_source()` labels a caller.
- **Python logging:** each event also goes to the `warden` logger, at INFO or at WARNING when degraded. The
  library only adds a `NullHandler`, so the host app decides whether these appear.

**OpenTelemetry.** With `opentelemetry-api` installed and `WARDEN_OTEL=1`, each check emits a `warden.check` span
(boundary, verdict, action, categories, model calls, degraded, policy hash). No text.

Point a log shipper (Alloy, Promtail, Vector) at the file to search it in Loki or Grafana.

**Health.** `warden health` and `GET /healthz` report `ok`, `degraded` or `down`:

| Check | Required | Fails when |
|---|---|---|
| `config` | yes | `guard.json` won't load |
| `rules` | yes | a clean and an attack self-test prompt don't come out allow / not-allow (not recorded as traffic) |
| `model` | no | a configured model's `/health` fails: warden runs rules only, and content fails closed to review (no model configured is ok) |
| `events_log` | no | the events file or its directory isn't writable |

`down` means every call would fail, and `degraded` means warden still answers, but with less.

**Metrics.** `warden exporter` (default `127.0.0.1:9740`) tails the events log and serves:
- **`/metrics`:** in Prometheus text format.
- **`/healthz`:** 200 when ok or degraded, 503 when down.

Metric families:
- `warden_calls_total{op,source,boundary,outcome}`, where outcome is the guard action.
- `warden_degraded_total`, `warden_errors_total`, `warden_cached_total`.
- `warden_categories_total{op,boundary,category}`.
- `warden_call_duration_seconds` (histogram).
- `warden_model_calls_total`, `warden_model_seconds_total`, `warden_model_tokens_total`, `warden_model_down_total`.
- `warden_up`, `warden_health_status{status}`, `warden_health_check{check}`.
- `warden_last_event_timestamp_seconds`, `warden_build_info`.

Counters count the current log when the exporter starts, then stay monotonic while it runs. Labels never
carry text or finding ids. A sandboxed system unit is in `contrib/warden-exporter.service`.

The exporter has no authentication, so bind loopback or a private address, never a public one. 
## Config

The packaged policy is `warden/defaults/guard.json`: rules only, no network. To change it, write a policy that
`extends: default` and pass it with `--policy`, or put a `guard.json` in `~/.config/warden/` (or in
`$WARDEN_CONFIG_DIR`, which, when set, replaces `~/.config/warden` entirely). The configured file is re-read when it changes. State (keys, taint, audit key, events)
lives in `~/.local/state/warden/` (or `$WARDEN_STATE_DIR`), all mode 0600.

## Test bed

The test bed is a local policy playground with one page, **Guard**: boundary picker, verdict and action, gate cards, redacted output, findings, feedback buttons, and the
  equivalent CLI command.

Hardening:
- Binds `127.0.0.1:8740` by default. The only other bind is one private address (RFC 1918, IPv6 ULA, or a VPN's 100.64.0.0/10; never `0.0.0.0`), with
  `--token-file` (mode 0600). Every `/api/` call then needs the bearer token. Requests must be addressed to a loopback
  name or that address, against DNS rebinding. Open `http://ADDRESS:8740/#token=…`: the page reads the token from
  the URL fragment, which is never sent to the server.
- *Was this right?* labels are saved only when `feedback_path` is set in `guard.json` (off by default), because
  they store the text.
- Origin check plus a required JSON content type against CSRF.
- Strict CSP; 512 KiB body cap.
- Rendering only through `textContent`.
- Request bodies are never logged.

## Layout

```
warden/core/          policy · pipeline · aggregator · finding · verdict · tagging · toolcall · taint · audit · saferegex
warden/normalize/     unicode · decode · views · markup
warden/detectors/     rules/ · secrets · pii · sensitive · words · content · topics · grounding · bedrock · model
warden/server/        HTTP service · bedrock (ApplyGuardrail) · proxy
warden/integrations/  claude_code · mcp · strands · litellm · hermes/ · opencode/
warden/policy/        schema.json          warden/defaults/  guard.json, profiles/, profanity list
warden/               api (Guard) · guard · cli · policy_cli · backends/ · framing · net · files · health · metrics · exporter · telemetry
deploy/               compose · helm/ · ecs/            contrib/   openwebui filter, systemd units
warden/evalkit/       warden eval: sets, splits, harness, stats, recorded answers
evals/                reproduce.py · manifests/ · results/ · analyze.py · agentdojo/ · injecagent/ · asb/ · infuse/
                      baseline.py + golden/ · content_eval.py · fetch.py                fuzz/   Atheris harness
```

More: [ARCHITECTURE.md](../ARCHITECTURE.md) · [THREAT_MODEL.md](../THREAT_MODEL.md) · [SECURITY.md](../SECURITY.md) ·
[CONTRIBUTING.md](../CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) · [docs/evals/](evals/README.md)
(safety-model evaluation) · [docs/references.md](references.md) (external facts, with sources) ·
[CHANGELOG.md](../CHANGELOG.md).
