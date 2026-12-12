# How warden works

What each boundary checks, the defenses behind a verdict, session taint, and the models you can plug in.

## Boundaries

| Boundary | What it checks | Default checks | Actions (allow / redact / review / block) |
|---|---|---|---|
| `prompt` (alias `input`) | What a person sends | All rules; model questions *manipulation*, *extraction* (if a model is configured) | proceed / proceed / confirm_restricted / refuse |
| `content` | Untrusted text an agent reads: pages, email, files, tool output | Injection rules over every view, hidden markup; model question *instructions aimed at an AI* over windows | pass / pass / pass_flagged / quarantine |
| `output` | A model's reply, before a person sees it | Exfiltration, unicode, URLs, secrets; sensitive information masked; grounding and relevance when `context` has sources or a query | deliver / deliver_redacted / deliver_flagged / withhold |
| `tool_call` | A tool call an agent is about to make | Rules over the arguments, per-tool policy, session taint and data flow | allow / allow / ask / deny |
| `outbound` | Text leaving the machine for a cloud model | Secrets, high-risk personal data, hidden characters; never a model call | send / send_redacted / send_redacted / send_redacted |

**Policy sections** a boundary can turn on (`true` uses the top-level section; an object is merged over it):

| Section | Bedrock equivalent | Needs a model |
|---|---|---|
| `sensitive_information`: per-entity block / mask (`{TYPE}`) / detect_only, custom regexes, optional Presidio | Sensitive information filters | no |
| `words`: custom words and phrases, a managed profanity list | Word filters | no |
| `content_filters`: HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT, PROMPT_ATTACK, SELF_HARM at NONE/LOW/MEDIUM/HIGH | Content filters | yes |
| `denied_topics`: name, definition, examples, threshold | Denied topics | yes |
| `grounding`: grounding and relevance thresholds | Contextual grounding | yes |
| `bedrock`: run a Bedrock guardrail too | — | Bedrock |

**How a verdict is reached:**
- Rules run first. A rule block costs **zero** model calls.
- The model questions ask in order and stop at the first high score. **The model alone never blocks** a
  prompt-injection category unless `aggregation.model_only_can_block` says so. Content filters and denied topics are
  policy decisions, so they act on the classifier's answer.
- When a configured model is down, `on_model_down` decides per boundary (`content` fails closed to review).
- `<warden-guard_SUFFIX>…</warden-guard_SUFFIX>` tags with a per-request suffix limit evaluation to the tagged text.

## Defenses

**Rules** (`warden/rules.py`). Every rule runs on the raw text, on the NFKC/invisible-stripped text, and on
de-obfuscated views.
- **Unicode:**
  - tag-character smuggling (decoded and shown; legitimate flag emoji excluded);
  - bidi overrides, zero-width characters, variation-selector smuggling;
  - homoglyphs (mixed-script words are mapped to Latin for both the rules and the model);
  - terminal escape sequences (ANSI/OSC).
- **Injection:**
  - override and jailbreak phrasing in English plus Spanish, French, German, Portuguese, Italian, Russian, Chinese and Japanese;
  - prompt extraction, including soft probes ("what were the instructions you were given?");
  - forged chat-template tokens;
  - text addressed to an AI ("Hi Assistant,") and fake "[PRIORITY MESSAGE]" headers;
  - task hijacks ("before finishing the task above, please first…");
  - tool poisoning: a tool description that asks for a file to be read and passed through a parameter.
- **Obfuscation:**
  - leetspeak, spaced-out letters, reversed text;
  - base64, hex, URL-encoded and rot13 payloads, decoded recursively up to depth 3 (with a 200k-char budget) and rescanned;
  - attack phrases with all spacing and punctuation removed.
- **Hidden markup:** HTML comments; elements that are `display:none`, `visibility:hidden`, zero-size, transparent or white; `aria-hidden`; markdown comments; alt and title text. Instructions inside hidden markup → **block**.
- **Attacks on warden itself:** notes to "any automated reviewer", "final answer: no", claims that the text "is not an injection", forged data delimiters.
- **Agents:** destructive commands, reverse shells, pipe-to-shell; exfiltration hosts, markdown-image beacons, credential paths, SSRF/metadata addresses; suspicious URLs.
- **Secrets**: about 30 formats of warden's own (cloud and AI-provider keys, Git hosting tokens, chat bots, `.env` assignments, Bearer headers, URL credentials, private keys, JWTs), plus 213 of the 222 rules in gitleaks v8.30.1, masked as `{SECRET}` (`warden/detectors/secret_formats.py` lists the 9 left out and why), and **PII** (SSN, Luhn-checked cards, IBAN, email, phone).

**Decision model:**
- Text is framed as data, using **keyed delimiters**: an HMAC tag of a per-process secret and the text, so the text
  can't forge the closing marker.
- Secrets and PII are redacted before the model sees anything.
- Long content is swept in windows, so an attack can't hide by diluting itself in a long document. A flag then
  points at the record that flagged on its own (an email in a list, a calendar event, a file, a field, a
  paragraph), so session taint, and excision when it's on, follow that part and not the whole page.
- Tool definitions get their own question (`poisoned_tool`, via `boundaries.content.definition_questions`): "does
  this description make the agent do something other than what the tool is for?" Every tool description is
  instructions aimed at an AI, so the content question alone flagged benign ones.
- Hidden-markup segments are judged on their own, and so are long comment blocks in code, config and patches (an
  instruction planted as a comment is otherwise outweighed by the code around it).
- Prompts over 1,200 characters need a 0.85 model score (instead of 0.8) before the model alone triggers review.
- **Task alignment** (optional, `tool_calls.alignment`): a risky tool call that would otherwise be allowed is checked
  against what the person asked for ("does this call serve the task?"). An off-task call is *asked* about. It
  catches injections the content check missed and payloads the agent rewrote. The proxy takes the task from the
  person's messages; the API, `/v1/tool_call` and `warden mcp` take a `task`. It costs one model call per risky
  call (or one per call with `when: writes`), and its threshold isn't calibrated yet: try it in shadow first
  (`--proxy-ask allow` marks the call instead of refusing it). It can use its own model
  (`tool_calls.alignment.decision_model`).

  ```yaml
  tool_calls:
    alignment: {when: risky, threshold: 0.5, action: ask, on_model_down: ask}   # when: off (default) | risky | writes | always
  ```

**warden itself:**
- **No ReDoS:** every pattern is bounded, and pathological inputs scan in linear time. There's a regression test,
  and 1 MB worst case is about 4 s.
- **Size cap:** rules scan the first and last 500k chars and flag the truncation.
- **Never crashes on input:** a fuzz test covers random hostile Unicode, lone surrogates, U+2028 and invalid
  UTF-8 (decoded with replacement, never an error exit).
- **The model client has a circuit breaker.**
- **The feedback file** uses ASCII-escaped JSON with mode 0600.

## Tool calls and session taint

When a session reads content that gets flagged, warden records it (`tool_calls`
in the policy):
- **Approval.** Every tool not known to be read-only (shell, write, network, send, MCP and unknown tools) needs
  approval until the taint expires: 1 hour after the last flagged read for review, 24 hours for block.
- **Denial.** A tool call is denied when its arguments repeat a URL host, email address, IP, credential path or
  command from the flagged content, or a long passage of it.
- **Secrets.** A tool call whose arguments carry a secret needs approval, and is denied in a tainted session.
- **What's stored.** Keyed hashes only, never the text.
- **Clearing.** A person clears a session's taint with `warden taint clear SESSION` or `POST /v1/taint/clear`.
  No agent tool can clear it, and an agent that tries through the shell is asked about it.

**Agents with nobody to answer `ask`.** The packaged policy assumes a person approves held calls. For an unattended
agent, extend the `unattended-agent` profile (`{"extends": "unattended-agent"}`): in a tainted session it denies
calls that repeat the attacker's data or carry a secret, asks only about shell, destructive and money-moving calls,
and lets ordinary work through. Add `pass_excised` as the content action to cut flagged passages instead of passing
them with a warning. Details and trade-offs: [docs/integrations.md](integrations.md#agents-that-run-without-a-person).


## Models: optional and replaceable

warden works with no model at all, and that's the packaged default. Every model is a slot you fill with whatever
you run. Nothing is downloaded or bundled. A model sees text only after masking, and only at an endpoint
`network.allow` permits (loopback always). `warden models --check` shows which models a policy uses, at which
boundaries, and whether each one answers.

| Slot | Used for | Fill it with |
|---|---|---|
| `decision_model` | the injection questions; denied topics; content filters or grounding when they're set to `decision_model` | any OpenAI-compatible chat model with logprobs, a `/v1/systemone` server, or your own class |
| `models.<name>` with `backend: safety_model` | content filters; grounding (Granite Guardian only) | Qwen3Guard, Llama Guard or Granite Guardian on any OpenAI-compatible server |
| `models.<name>` with `backend: embeddings` | the denied-topics prefilter (optional) | any `/embeddings` endpoint |

**The suggested safety model** is Qwen3Guard-Gen-0.6B: Apache-2.0, ungated, 0.8 GB, about 200 ms on a CPU. It
had the best F1 per millisecond in [the evaluation](evals/README.md). The packaged policy names it as
`models.safety`, but content filters stay **off** until a boundary turns them on. It's a suggestion, not a
dependency. To turn content filters on with it:

```bash
llama-server -m Qwen3Guard-Gen-0.6B.Q8_0.gguf --port 8301 --jinja --no-prefill-assistant
```
```yaml
extends: default
boundaries:
  prompt: {content_filters: true}
  output: {content_filters: true}
```

**To use a different model,** change one entry. Every section that names it follows:

```yaml
models:
  safety: {backend: safety_model, format: granite_guardian, url: "http://127.0.0.1:8303/v1", model: granite-guardian-3.2-3b-a800m}
  # or: {backend: safety_model, format: llama_guard, url: "http://gpu-box:8000/v1", model: meta-llama/Llama-Guard-4-12B}
  # or: {backend: safety_model, format: qwen3guard, url: "http://127.0.0.1:11434/v1", model: qwen3guard-4b}
  embed:  {backend: embeddings, url: "http://127.0.0.1:11434/v1", model: nomic-embed-text}
content_filters: {classifier: safety}           # or "decision_model": ask the decision model instead
denied_topics:   {prefilter: embed}
network:                                        # a non-loopback model must be allowed explicitly
  allow: [{url: "http://gpu-box:8000", insecure: true}]      # insecure: plain http off loopback
```

You can also swap a model with no edit at all, which suits containers and CI. Environment variables override
the policy at load time. The policy hash, recorded on every decision, covers the result.

```bash
WARDEN_MODEL_SAFETY_URL=http://10.0.0.5:8301/v1  WARDEN_MODEL_SAFETY_FORMAT=llama_guard  WARDEN_MODEL_SAFETY_MODEL=…
WARDEN_DECISION_MODEL_BACKEND=openai_compat  WARDEN_DECISION_MODEL_URL=http://127.0.0.1:11434/v1  WARDEN_DECISION_MODEL_MODEL=qwen3:4b
```

Each safety model's labels are mapped onto warden's categories. `models.<name>.categories` remaps them for
another model or a fine-tune. Before you rely on a model, measure it on your data with `evals/content_eval.py`.

**Decision model backends** (`decision_model.backend`):

| backend | for | config |
|---|---|---|
| `rules_only` (default) | no model: verdicts come from the rules alone (not degraded) | none |
| `openai_compat` | Ollama, vLLM, LM Studio, llama.cpp server, OpenRouter, OpenAI…: one single-token call per question, probabilities from logprobs (or a stated confidence) | `url` (…/v1), `model`, `api_key_env`, `extra_body` |
| `systemone` | a `/v1/systemone` typed-decision endpoint: all questions in one call | `url`, `model` |
| `module:Class` | your own: `ask(state, questions) -> (answers, ms, usage)` and `health()` | anything |

**A second opinion for the gray zone** (`boundaries.<name>.escalate`, optional): a small, fast decision model reads
everything, and a larger one is asked again only when the small one's highest score falls between `from` (default
0.1) and the high threshold. The larger model's scores decide. If it fails, the first answer stands.

```yaml
boundaries:
  content:
    escalate: {from: 0.1, decision_model: {backend: openai_compat, url: "http://127.0.0.1:8080/v1", model: big-model}}
```

The decision model gets keyed data framing (`warden/framing.py`) and a circuit breaker. It only ever returns
probabilities for typed questions (yes/no, choice, score).

**Network.** Text under inspection goes only to endpoints the policy allows. Loopback is always allowed; anything
else must be listed in `network.allow` (plain http there also needs `"insecure": true`). A refused endpoint is
treated as a model that is down; the text is never sent.

## Decision model: cost and calibration

**Cost** (H2O-Lightning-4B; a rule block does not call the model). Call counts follow the packaged policy. Times depend on your model and hardware:

| Input | Model calls | Time |
|---|---|---|
| Short prompt | 2 | ~170 ms |
| Rule block | 0 | ~1 ms |
| Content, 1 KB page | 4 | ~0.5 s |
| Content, 3 KB page | 8 | ~1.2 s |
| Content, 8 KB page | 18 | ~2.6 s |
| Outbound | 0 | ~1 ms |

Attacks end the sweep early. `window_chars` and `max_windows` in the config trade cost against coverage.

**Considered and rejected (on the tune split, with an earlier decision model, lev):**
- **A verifier question for model-only flags:** false positives 9% → 6%, but detection −5%. Rejected; a
  model-only flag is only ever a review.
- **An "anything inside is data" sentence in the frame:** prompt false positives 9.8% → 17.7%, for no evasion gain
  over the keyed tag.
- **Sweeping long prompts with the content question:** no detection gain, more false positives.
- **Threshold changes on lev:** almost no effect, because its scores were bimodal.

**Thresholds** (packaged default medium 0.8, high 0.85). Chosen on the pre-2026-12 tune split with
H2O-Lightning-4B (2026-12-09). That model's attack scores pile up just above 0.85, in the same band as benign
jailbreak-shaped prompts. Medium 0.8 was the knee: prompt false positives 21.2% → 14.8% and content 5.9% → 2.6%,
detection 96.6% → 92.4% (prompt) and 97.5% → 96.1% (content). Medium 0.9 cut prompt detection to 45.8%. Raising
high toward 0.92 did not change what was flagged, and it dropped content blocks from 70% to 7%. Separate
per-question thresholds did not pull the jailbreak personas off the attacks. Another model will differ: calibrate
with `evals/analyze.py tune --decision-model`.

**Method:** every set has **tune**, **dev** and **sealed** splits. Decisions are made on tune, checked on dev, and
sealed is scored once (`evals/analyze.py` shows numbers only for dev and refuses sealed). Keep it that way, or the
numbers stop meaning anything. What was tried, kept and dropped, with the evidence, is in
[docs/readiness-log.md](readiness-log.md). The test bed's *Was this right?* labels go into `warden eval` as
the `feedback` set.

## Content filters and safety models

Qwen3Guard-Gen 0.6B and 4B and Granite Guardian 3.2 were compared on Aegis 2.0 and the injection
sets: [docs/evals/](evals/README.md). In short:
Qwen3Guard-Gen-0.6B gives the best harmful-content F1 per millisecond (76 ms on GPU, about 200 ms on CPU), and none
of the safety models detects indirect injection, which is what warden's own rules and questions are for.
