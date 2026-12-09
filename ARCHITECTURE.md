# Architecture

## One check

```
text, boundary, context
   │
   ├─ tagging.select        <warden-guard_SUFFIX> regions only, when context.tag_suffix is set
   ├─ normalize             NFKC, invisible characters, tag characters, homoglyphs → views
   │                        (raw, normalized, de-obfuscated, decoded layers, hidden-markup segments)
   ├─ rule detectors        unicode · injection · obfuscation · markup · attacks-on-warden · commands ·
   │                        exfiltration · urls · secrets · pii             (per the boundary's `rules` list)
   ├─ policy detectors      words · sensitive_information (mask → `redacted`, before any model sees the text)
   ├─ short-circuit         a rule block ends here: zero model calls
   ├─ model questions       decision model, keyed framing, windows, stop at the first high score
   ├─ policy classifiers    content_filters · denied_topics · grounding · bedrock (each optional)
   ├─ aggregate             findings → status (allow < redact < review < block) → the boundary's action
   └─ audit                 input_hmac, shadow mode, events log line, optional OpenTelemetry span
```

`core/pipeline.events()` is a generator of step events (the test bed renders them live); `Guard.result()` and
`Guard.check()` drain it into a result dict or a `Verdict`. Everything is synchronous and stdlib-only;
`Guard.aresult()` runs a check in a worker thread for async callers.

## Modules

| Package | Role |
|---|---|
| `warden/core/` | `policy` (load, `extends`, validate, hash, per-boundary sections, detector cache) · `pipeline` · `aggregator` · `finding` / `verdict` · `tagging` · `toolcall` + `taint` (tool_call boundary) · `audit` · `saferegex` (time-limited custom regexes in a worker) |
| `warden/normalize/` | Unicode normalization, decoding (base64/hex/url/rot13, recursive), de-obfuscated views, hidden markup |
| `warden/detectors/` | `base.Detector`; `rules/` (one module per family); `secrets`, `pii`; `sensitive` (entities, regexes, optional Presidio); `words`; `content` (classifiers: question-based or safety model); `topics`; `grounding`; `bedrock`; `model` (decision-model questions) |
| `warden/backends/` | decision-model clients (`rules_only`, `openai_compat`, `systemone`, `module:Class`), circuit breaker, `endpoint_allowed` |
| `warden/server/` | `warden serve`: auth (keys, token, mTLS), bind rules, rate limit, routes; `bedrock` (ApplyGuardrail shapes); `proxy` (OpenAI Chat Completions, Anthropic Messages) and `responses` (OpenAI Responses) |
| `warden/integrations/` | thin adapters: Claude Code, MCP, Strands, LiteLLM, Hermes, OpenCode |
| `warden/` | `api` (Guard), `guard` (inspect), `cli`, `policy_cli`, `framing`, `telemetry`, `health`, `metrics`, `exporter`, `feedback`, `evaluate`, `testbed/` |

## Policies

A policy is one mapping (YAML or JSON) validated against `warden/policy/schema.json`:

- top-level sections: `decision_model`, `questions`, `thresholds`, `aggregation`, `network`,
  `sensitive_information`, `words`, `content_filters`, `denied_topics`, `grounding`, `bedrock`, `tool_calls`,
  `telemetry`, `mode`;
- `boundaries.<name>`: `rules`, `questions`, `actions`, `on_model_down`, `blocked_message`, and switches for the
  sections (`true`, or an object merged over the top-level section).

`extends` deep-merges a policy over a base (`default` or a path). The loaded policy is canonical and read-only;
its sha256 over the canonical JSON (minus `_`-prefixed comment keys) is recorded on every decision. Detectors
are built at load, so a bad regex or an unreachable classifier configuration fails at load, not at the first
request.

## Decisions about models

- No model is assumed. The packaged policy is rules only; every model-backed section is off until a policy turns
  it on, and a section that needs a classifier is a load error when none is configured.
- The model alone never blocks an injection category (`aggregation.model_only_can_block`, default off).
  Content filters and denied topics are explicit policy decisions, so their classifier's answer acts.
- Text goes only to endpoints in `network.allow` (loopback always allowed), after masking.

## State on disk

All under `~/.local/state/warden/` (`$WARDEN_STATE_DIR`), files 0600, directories 0700: `events.jsonl` (rotated),
`audit.key`, `taint/` (per-session keyed hashes of shingles and indicators; 1 h after a review, 24 h after a block), `taint.key`. Policies live where you put them;
the configured fallback is `~/.config/warden/guard.json`, or `$WARDEN_CONFIG_DIR/guard.json` when that is set (no fall-through between them).
