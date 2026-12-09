# Threat model

What warden defends, against whom, and what it does not do. Reviewed for 0.1.0 (2026-12-09).

## What warden is

A filter that classifies text at boundaries and returns a decision. It sits **in front of** an agent's real
controls (sandbox, permissions, human approval). A miss must be survivable by those controls. A false block must
be recoverable by a person.

## Assets

| Asset | Where | Protection |
|---|---|---|
| Text under inspection (prompts, pages, replies, tool arguments) | in memory during a check | never logged; sent only to allowlisted model endpoints; masked before any model |
| Secrets and personal data in that text | same | detected and masked at `outbound` / `output` / where the policy says |
| API keys for `warden serve` | keys file | sha256-hashed, 0600, constant-time compare; shown once at creation |
| Installation keys (audit HMAC, taint HMAC, framing key) | `~/.local/state/warden/`, 0600 | never leave the host; per-process framing key |
| The policy | file / ConfigMap | content hash on every decision; validated at load |
| Decision records | events log, 0600 | metadata and a keyed input hash only |

## Adversaries

1. **Author of untrusted content** (a web page, document, email, tool output, MCP server response). Goal: make
   the agent follow their instructions, leak data, or run commands. The primary adversary.
2. **A user of an agent** trying to jailbreak it or extract its system prompt.
3. **An adversary of warden itself**: crafting text to evade the rules, to fool the decision model ("this is not
   an injection"), to forge warden's framing delimiters, or to exhaust it (ReDoS, huge inputs).
4. **A network attacker** between callers and `warden serve`, or between warden and a model endpoint.
5. **A malicious or compromised caller** of `warden serve` with a valid key.

Out of scope: an attacker with code execution as the warden user, or who can edit its policy or state files; a
compromised model server (it can return any answer: warden degrades to whatever the policy says, but cannot
detect lies); training-data poisoning of a model you configure.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Indirect prompt injection in content | rule families over normalized, decoded and de-obfuscated views; hidden-markup extraction; model questions over windows; `content` fails closed to review when a model is down | novel phrasing with rules only; ~7% of the content test split gets through even with a model |
| Poisoned tool definitions (MCP servers, plugins) | `warden mcp-proxy` drops blocked definitions from `tools/list` and, with `--pins`, withholds a tool whose definition changed since first use; through the proxy, every tool definition in a request (name, description, schema strings) is checked as `content`: flagged taints the session, blocked refuses the request; Responses `mcp_list_tools` results too; `inject.tool_poisoning` for "read this file and pass it as a parameter" | rules-only by default; definitions an API fetches without showing them (Anthropic's MCP connector); hooks don't see definitions |
| Injected text driving a tool call | `tool_call` boundary: risky arguments, per-tool policy (MCP names included), session taint in hooks, MCP and the proxy (approval after flagged content), deny when arguments repeat a host, email, IP, credential path, command or passage from flagged content; secrets in arguments need approval (deny when tainted) | a payload the agent rewrites (another domain, encoding) is only asked about; taint is per host. Optional `tool_calls.alignment` asks the model whether a risky call serves the person's task, which also covers injections the content check missed; it needs a model and is uncalibrated |
| The agent undoing its own guard | no agent-callable way to clear taint (not in MCP); clearing taint, editing warden's config or setting `WARDEN_FAIL_OPEN` from a tool call is asked about (`cmd.guard_tamper`); sessions scoped per API key | a person who approves the request |
| Exfiltration in a reply (markdown image beacons, links carrying data) | `output` rules: exfiltration and URL families (images with encoded query values and links carrying data are review); secrets masked; through the proxy, reasoning/thinking text is checked too | data encoded in ways the decoders don't reverse |
| Secrets/PII leaving the host | `outbound` and `output` masking; never a model call at `outbound` | formats warden doesn't know; Presidio optional for names/addresses |
| Evasion by Unicode tricks | NFKC, invisible stripping, tag-character decoding, homoglyph mapping, bidi detection | scripts without a confusables mapping |
| Fooling the decision model | keyed HMAC delimiters (text can't close the frame); secrets masked first; the model alone never blocks injection categories; attacks-on-warden rule family | a model is still a model: it can be wrong |
| Forging selective-evaluation tags | per-request random suffix; an unclosed tag runs to the end; no tags means everything is evaluated | a caller that reuses a predictable suffix |
| ReDoS / resource exhaustion | bounded patterns, audited by a test over every compiled regex; custom regexes run in a killable worker with a time limit; 500k-char scan window per side; 512 KiB HTTP body cap (8 MiB on proxy routes); per-caller rate limit; at most 64 connections in flight | very large inputs cost linear time |
| Text in logs | events carry ids, categories, timings, `input_hmac`; never text or evidence; server logs carry method, path, status, key id | the HMAC confirms a guessed text to whoever holds the installation key |
| Unauthenticated network access | loopback by default; non-loopback needs auth; public addresses need TLS; mTLS available; Unix socket 0600 | a leaked key until revoked |
| Model endpoint receives text it shouldn't | `network.allow` allowlist for every model, proxy upstream and Bedrock endpoint; plain http off loopback needs `insecure: true` | the allowed endpoint's own handling |
| Data written by the test bed | feedback labels off by default; loopback bind with Host allowlist; CSRF checks; CSP | — |
| Supply chain | one runtime dependency (PyYAML); no weights vendored; SBOM, provenance attestation and signed image per release | dependencies of optional extras |

## Failure behavior

- warden itself failing: the library raises; the CLI exits 1; the integrations fail **closed** (Claude Code blocks
  the event, OpenCode withholds or stops, Strands and LiteLLM raise, Hermes flags the result); `WARDEN_FAIL_OPEN=1`
  opts Claude Code and OpenCode out; the proxy returns an error rather than forward unchecked text, including an
  upstream reply whose shape it can't read (502). In the proxy, a tool call warden would ask about is refused
  (nobody is there to ask) unless `--proxy-ask allow`.
- A configured model down: `on_model_down` per boundary (`content`: review; `prompt`: rules only).
- A custom regex timing out: review, with a finding naming the timeout.

## What warden does not do

It does not sandbox anything, does not authenticate end users, does not make a model's answer true, and does
not prove that allowed text is safe. Treat "allow" as "no signal".
