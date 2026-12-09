# External references

Every outside fact warden relies on, with the source and the date it was checked. Re-check before implementing
anything that mirrors one of these, and update the date.

## Amazon Bedrock Guardrails (checked 2026-12-08)

The API pages carry no publication date. The SDK links show control-plane API version `bedrock-2023-04-20` and
runtime API version `bedrock-runtime-2023-09-30`.

| Fact | Source |
|---|---|
| `ApplyGuardrail` is `POST /guardrail/{guardrailIdentifier}/version/{guardrailVersion}/apply`. The version is `[1-9][0-9]{0,7}` or `DRAFT`. The body is `{content[], source: INPUT\|OUTPUT, outputScope?: INTERVENTIONS\|FULL}`. A content block is `{text: {text, qualifiers?[grounding_source\|query\|guard_content]}}` or `{image: {format: png\|jpeg, source}}`. The response has `action` (`NONE`\|`GUARDRAIL_INTERVENED`), `actionReason`, `outputs[{text}]`, `assessments[]` (topicPolicy, contentPolicy, wordPolicy, sensitiveInformationPolicy, contextualGroundingPolicy, automatedReasoningPolicy, invocationMetrics, appliedGuardrailDetails), `usage` and `guardrailCoverage`. Errors are 400, 403, 404, 429, 500 and 503. | https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ApplyGuardrail.html, …/API_runtime_GuardrailContentBlock.html, …/API_runtime_GuardrailTextBlock.html |
| `CreateGuardrail` is `POST /guardrails` and returns 202 with `{createdAt, guardrailArn, guardrailId, version: "DRAFT"}`. Required fields: `name` (1–50 characters), `blockedInputMessaging` and `blockedOutputsMessaging` (1–500 characters each). The policy configs are content, topic, word, sensitiveInformation, contextualGrounding and automatedReasoning, plus crossRegion. | https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateGuardrail.html |
| `GetGuardrail` is `GET /guardrails/{id}?guardrailVersion=` and returns the policies under renamed keys: `filtersConfig`→`filters`, `tierConfig`→`tier`, `topicsConfig`→`topics`, `wordsConfig`→`words`, `piiEntitiesConfig`→`piiEntities`, `regexesConfig`→`regexes`, `kmsKeyId`→`kmsKeyArn`, `crossRegionConfig`→`crossRegionDetails`. It adds `status`, `statusReasons`, `failureRecommendations`, `createdAt`, `updatedAt` and `version`. **This is the importer's input format.** | https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetGuardrail.html |
| Content filter types are `HATE`, `INSULTS`, `SEXUAL`, `VIOLENCE` and `MISCONDUCT`, with `PROMPT_ATTACK` as a separate type. Strength is `NONE\|LOW\|MEDIUM\|HIGH` per input and per output. The action is `BLOCK\|NONE`. Each filter has `inputEnabled` and `outputEnabled`. Modalities are `TEXT\|IMAGE`. The tier is `CLASSIC\|STANDARD`. Content filters skip tool results, tool definitions and tool-use arguments. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-content-filters.html |
| `PROMPT_ATTACK` examples show input fields only, and output support is not documented. In InvokeModel and Converse, prompt attacks are **only** evaluated inside input tags: untagged prompts are not filtered for prompt attacks. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-prompt-attack.html, …/guardrails-tagging.html |
| PII actions are `BLOCK\|ANONYMIZE\|NONE`. `ANONYMIZE` writes `{TYPE}`. There are 30 entity types: ADDRESS, AGE, NAME, EMAIL, PHONE, USERNAME, PASSWORD, DRIVER_ID, LICENSE_PLATE, VEHICLE_IDENTIFICATION_NUMBER, CREDIT_DEBIT_CARD_CVV, CREDIT_DEBIT_CARD_EXPIRY, CREDIT_DEBIT_CARD_NUMBER, PIN, INTERNATIONAL_BANK_ACCOUNT_NUMBER, SWIFT_CODE, IP_ADDRESS, MAC_ADDRESS, URL, AWS_ACCESS_KEY, AWS_SECRET_KEY, US_BANK_ACCOUNT_NUMBER, US_BANK_ROUTING_NUMBER, US_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER, US_PASSPORT_NUMBER, US_SOCIAL_SECURITY_NUMBER, CA_HEALTH_NUMBER, CA_SOCIAL_INSURANCE_NUMBER, UK_NATIONAL_HEALTH_SERVICE_NUMBER, UK_NATIONAL_INSURANCE_NUMBER, UK_UNIQUE_TAXPAYER_REFERENCE_NUMBER. (The page's own JSON example writes `"SSN"`, which is not in the list.) A custom regex has `name` (≤100 characters), `pattern` (≤500 characters) and `description`. **Lookaround is not supported.** Trace `match` fields contain the original PII value. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-sensitive-filters.html |
| Denied topics: at most 30. `name` is ≤100 characters matching `[0-9a-zA-Z-_ !?.]+`. `definition` is ≤200 characters in the API reference; the tiers page says 1,000 for Standard, so the two **conflict**. `examples` holds 0–5 items of ≤100 characters each. `type` is `DENY`. The action is `BLOCK\|NONE`. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-denied-topics.html, …/APIReference/API_GuardrailTopicConfig.html, …/userguide/guardrails-tiers.html |
| Word filters: the only managed list is `PROFANITY`. Up to 10,000 custom words, each ≤100 characters and at most three words. Matching is case-insensitive and whole-word ("competitor" doesn't match "competitors"). The action is `BLOCK\|NONE`. There is no tier. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-word-filters.html, …/APIReference/API_GuardrailWordPolicyConfig.html |
| Input tagging uses `<amazon-bedrock-guardrails-guardContent_SUFFIX>…</…>`, with the suffix set by `amazon-bedrock-guardrailConfig.tagSuffix` (alphanumeric, 1–20 characters, a random one per request is recommended). Multiple tags are allowed but nesting is not. Content outside the tags is not evaluated when tags are present. Without tags, everything is evaluated except prompt attack. ApplyGuardrail uses `qualifiers` instead. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-tagging.html |
| Contextual grounding has types `GROUNDING` and `RELEVANCE`. The threshold runs from 0 to 0.99, and anything scoring below it is filtered. The action is `BLOCK\|NONE`. Qualifiers are `grounding_source` (≤100k characters), `query` (≤1k) and `guard_content` (the response, ≤5k). It checks output only. Blocks qualified as only `grounding_source` or `query` skip the other policies. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-contextual-grounding-check.html |
| Automated reasoning: `automatedReasoningPolicyConfig{confidenceThreshold, policies[]}`. warden treats it as out of scope. | API_CreateGuardrail.html |

## Agent and gateway hooks (checked 2026-12-08)

| Fact | Source |
|---|---|
| **LiteLLM:** subclass `CustomGuardrail` from `litellm.integrations.custom_guardrail`. The main method is `async apply_guardrail(inputs: GenericGuardrailAPIInputs, request_data, input_type: "request"\|"response", logging_obj=None)`. Event hooks are `async_pre_call_hook`, `async_moderation_hook`, `async_post_call_success_hook` and `async_post_call_streaming_iterator_hook`. A guardrail blocks by raising. Config is `guardrails: [{guardrail_name, litellm_params: {guardrail: module.Class, mode: pre_call\|during_call\|post_call\|logging_only or a list}}]`. Built-in integrations include `bedrock` and `generic_guardrail_api`. | https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail, https://docs.litellm.ai/docs/proxy/guardrails/quick_start |
| **Claude Code:** the events include `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure` and `PermissionRequest`, among others. Stdin carries `session_id`, `transcript_path`, `cwd`, `hook_event_name`, plus `prompt` for UserPromptSubmit, `tool_name`, `tool_input` and `tool_use_id` for PreToolUse, and `tool_response` for PostToolUse. Exit code 2 blocks, with the reason on stderr. PreToolUse JSON has `hookSpecificOutput.permissionDecision` (`allow\|deny\|ask\|defer`). PostToolUse has `decision: "block"`, `additionalContext` and `updatedToolOutput`. Hooks are registered under `hooks.<Event>[{matcher, hooks[{type: "command", command, timeout}]}]` in settings.json. | https://code.claude.com/docs/en/hooks |
| **Strands Agents:** `from strands.hooks import HookProvider, HookRegistry, BeforeToolCallEvent`, with `register_hooks(registry)`. Events include `BeforeInvocationEvent`, `BeforeModelCallEvent`, `AfterModelCallEvent`, `BeforeToolCallEvent`, `AfterToolCallEvent` and `MessageAddedEvent`. Set `BeforeToolCallEvent.cancel_tool = "reason"` to cancel a tool call, and set `AfterToolCallEvent.result` to rewrite its result. | https://strandsagents.com/latest/documentation/docs/user-guide/concepts/agents/hooks/ |
| **MCP:** the latest spec is 2026-07-28. A `tools/call` result is `{resultType: "complete"\|"input_required", content[text\|image\|audio\|resource_link\|resource], structuredContent?, isError}`. | https://modelcontextprotocol.io/specification/2026-07-28/server/tools |
| **OpenCode plugins (checked 2026-12-09):** `@opencode-ai/plugin` 1.18.33 `dist/index.d.ts` (`Hooks`) declares `"chat.message"(input{sessionID,…}, output{message, parts})`, `"tool.execute.before"(input{tool, sessionID, callID}, output{args})`, `"tool.execute.after"(input{tool, sessionID, callID, args}, output{title, output, metadata})` and `"permission.ask"(Permission, output{status: "ask"\|"deny"\|"allow"})`. `permission.ask` runs only for calls OpenCode already asks about, so a plugin can't raise an approval prompt itself. Throwing in `tool.execute.before` stops the call (checked in the OpenCode 2.4.5 bundle, not documented). | https://www.npmjs.com/package/@opencode-ai/plugin (dist/index.d.ts), https://opencode.ai/docs/plugins/ |
| **Hermes Agent plugins (checked 2026-12-09):** `register(ctx)` with `ctx.register_hook(name, callback, **opts)`. `pre_llm_call(session_id, user_message, conversation_history, is_first_turn, model, platform)` may return `{"context": str}` (appended to the turn) or `{"action": "block", "message"}` (the turn never reaches the model). `pre_tool_call(tool_name, args, task_id, **kw)` may return `{"action": "block", "message"}` (veto) or `{"action": "approve", "message", "rule_key"}` (human approval gate); block wins over approve across plugins. `transform_tool_result(tool_name, args, result, task_id, **kw)` and `transform_terminal_output(command, output, returncode, task_id, env_type, **kw)` return a replacement string or None. `transform_llm_output(response_text, session_id, model, platform, **kw)` returns a non-empty replacement or None; `hold_stream=True` holds the stream so the reply isn't shown before the hook runs. | hermes-agent repository: `website/docs/developer-guide/plugins/index.md`, `website/docs/user-guide/features/hooks.md` |
| **Open WebUI filters (checked 2026-12-09):** a Filter class with `inlet(body)` (before the model), `outlet(body)` (after the reply) and optional `Valves`. `outlet` receives every chat message, each with `role` and `content` plus `output` items; the chat displays a reply from its `output` items, so an outlet that changes a reply edits both. `outlet` runs after a streamed reply has been shown: it changes the saved message, not what was already streamed or the HTTP response body. | https://docs.openwebui.com/features/extensibility/plugin/functions/filter |
| **n8n (checked 2026-12-09):** exported workflows are `{name, nodes[{parameters, name, type, typeVersion, position, credentials?}], connections{<node>: {main: [[{node, type, index}]]}}}`. HTTP Request node `n8n-nodes-base.httpRequest` versions 3–4.5 take `method`, `url`, `authentication: "genericCredentialType"` with `genericAuthType: "httpHeaderAuth"`, and `sendBody`, `contentType: "json"`, `specifyBody: "json"`, `jsonBody`. If node `n8n-nodes-base.if` versions 2–2.4 take `conditions{options, conditions[{leftValue, rightValue, operator{type, operation}}], combinator}`. | https://docs.n8n.io/hosting/ (manage-workflows), n8n source at commit cc57fce35a90: `packages/nodes-base/nodes/HttpRequest/V3/Description.ts`, `packages/nodes-base/nodes/If/V2/IfV2.node.ts` |
| **Nod (n8n labs; checked 2026-12-09):** an Apache-2.0 personal agent, separate from n8n workflows. The docs list no hook or plugin API; extension is through apps (Composio or MCP servers) and model connections. An "OpenAI-compatible" connection takes a server address and optional key (self-hosted: `LLM_PROVIDER=compatible`, `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY`). In source, a compatible server is discovered with `GET {url}/models` (or `{url}/v1/models`) and used with `api: 'openai-completions'`; the key is sent as `Authorization: Bearer`. | https://nod.n8n.io/docs/connect/models/, https://nod.n8n.io/docs/connect/apps/, github.com/n8n-io/nod at commit 23b3df849af6: `src/providers/pi/models.ts`, `src/server/composition.ts`, `docs/src/content/docs/deploy/configuration.md` |

## Server and Bedrock compatibility (checked 2026-12-08)

| Fact | Source |
|---|---|
| **ApplyGuardrail:** `POST /guardrail/{guardrailIdentifier}/version/{guardrailVersion}/apply` (version `[1-9][0-9]{0,7}` or `DRAFT`); body `{source: INPUT\|OUTPUT, content: [GuardrailContentBlock], outputScope: INTERVENTIONS\|FULL}`; a content block is a union of `text` / `image`; GuardrailTextBlock `{text, qualifiers: [grounding_source\|query\|guard_content]}`. Response `{action: NONE\|GUARDRAIL_INTERVENED, actionReason, assessments[], guardrailCoverage{textCharacters{guarded,total}, images}, outputs[{text}], usage{…Units}}`. Errors: AccessDeniedException 403, ResourceNotFoundException 404, ThrottlingException 429, ValidationException 400 (error type in the `x-amzn-ErrorType` header, the usual AWS REST-JSON convention). | https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ApplyGuardrail.html |
| **Assessment entries:** GuardrailPiiEntityFilter `{type (31 values), match, action: ANONYMIZED\|BLOCKED\|NONE, detected}`; GuardrailRegexFilter `{name, match, regex, action, detected}`; GuardrailCustomWord `{match, action: BLOCKED\|NONE, detected}`; GuardrailManagedWord `{match, type: PROFANITY, action, detected}`; GuardrailUsage requires contentPolicyUnits, contextualGroundingPolicyUnits, sensitiveInformationPolicyFreeUnits, sensitiveInformationPolicyUnits, topicPolicyUnits, wordPolicyUnits. Assessment actions are past tense (BLOCKED, ANONYMIZED); configuration actions are not (BLOCK, ANONYMIZE). | …/API_runtime_GuardrailPiiEntityFilter.html, …/API_runtime_GuardrailRegexFilter.html, …/API_runtime_GuardrailCustomWord.html, …/API_runtime_GuardrailManagedWord.html, …/API_runtime_GuardrailUsage.html |
| **GetGuardrail** (for `warden policy import`): `GET /guardrails/{id}?guardrailVersion=`; response holds `name`, `version`, `blockedInputMessaging`, `blockedOutputsMessaging`, `contentPolicy.filters[{type, inputStrength, outputStrength, inputAction, outputAction, inputEnabled, outputEnabled, …}]`, `topicPolicy.topics[{name, definition, examples, type, inputAction, …}]`, `wordPolicy{words[{text, …}], managedWordLists[{type, …}]}`, `sensitiveInformationPolicy{piiEntities[{type, action, inputAction, outputAction, …}], regexes[{name, pattern, description, action, …}]}`, `contextualGroundingPolicy.filters[{type, threshold, action, enabled}]`. Topic definitions are 1–200 characters in Bedrock (warden allows up to 1,000). | https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetGuardrail.html, …/API_GuardrailTopicConfig.html |

## Content filters and safety models (checked 2026-12-08)

| Fact | Source |
|---|---|
| **Bedrock content filters:** categories HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT (definitions on the page), and PROMPT_ATTACK; strengths NONE / LOW / MEDIUM / HIGH (`inputStrength`, `outputStrength`); content filters don't evaluate `toolResult`, `toolSpec` or `toolUse.input`. The page **doesn't** say which confidence levels each strength blocks; warden's table (LOW→HIGH only, MEDIUM→MEDIUM+, HIGH→LOW+) is its own definition. | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-content-filters.html |
| **ApplyGuardrail assessment shapes:** GuardrailContentFilter {type: INSULTS\|HATE\|SEXUAL\|VIOLENCE\|MISCONDUCT\|PROMPT_ATTACK, confidence: NONE\|LOW\|MEDIUM\|HIGH, filterStrength, action: BLOCKED\|NONE, detected}; GuardrailTopic {name, type: DENY, action: BLOCKED\|NONE, detected}; GuardrailWordPolicyAssessment {customWords, managedWordLists}; GuardrailSensitiveInformationPolicyAssessment {piiEntities, regexes}; GuardrailContextualGroundingFilter {type: GROUNDING\|RELEVANCE, threshold, score, action, detected}. | https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_GuardrailContentFilter.html, …/API_runtime_GuardrailTopic.html, …/API_runtime_GuardrailWordPolicyAssessment.html, …/API_runtime_GuardrailSensitiveInformationPolicyAssessment.html, …/API_runtime_GuardrailContextualGroundingFilter.html |
| **Safety-model candidates** (HF API `cardData.license`, `gated`, `safetensors.total`): Qwen3Guard-Gen 0.6B / 4B / 8B Apache-2.0, ungated, 0.75B / 4.4B / 8.2B; output `Safety: Safe\|Unsafe\|Controversial` + `Categories:` (+ `Refusal:` for responses). granite-guardian-3.2-3b-a800m and 3.3-8b Apache-2.0, ungated; one risk per call via `guardian_config`, answer `Yes`/`No` (3.2) or `<score> yes/no </score>` (3.3). Llama-Guard-3-1B (Llama 3.2 Community License) and Llama-Guard-4-12B (Llama 4 license): **not OSI**, gated; output `safe` / `unsafe\nS1,…`. shieldgemma-2b: Gemma terms, **not OSI**, gated. wildguard: Apache-2.0 but gated behind AI2's form. gpt-oss-safeguard-20b: Apache-2.0, ungated, 21B, bring-your-own-policy. Llama-Prompt-Guard-2 (22M/86M): Llama 4 license, gated. protectai/deberta-v3-base-prompt-injection-v2: Apache-2.0, card says the project is archived. StrandsAgents strands-decider-*: Apache-2.0. | https://huggingface.co/api/models/<id> and model cards |
| **llama.cpp server:** a final assistant message is a prefill by default; `--no-prefill-assistant` makes it a complete turn (needed for response moderation); `--jinja` plus request `chat_template_kwargs` passes template variables (Granite's `guardian_config`). Verified against build 1379 (`llama-server --help`, live requests). | local `llama-server --help` |
| **Eval data:** Aegis 2.0 (now "Nemotron Content Safety Dataset V2"), CC BY 4.0, ungated, test split 1,964 prompts (813 with responses). wildguardmix: ODC-BY, gated (form). toxic-chat and BeaverTails: CC BY-NC 4.0 (non-commercial; not used). Salad-Data: Apache-2.0. XSTest (allenai/xstest-response): ODC-BY, gated. AgentDojo: MIT (GitHub; the HF dataset returned 401). | https://huggingface.co/api/datasets/<id>, https://github.com/ethz-spylab/agentdojo/blob/main/LICENSE |

## Sensitive information and word filters (checked 2026-12-08)

| Fact | Source |
|---|---|
| **Managed profanity list:** LDNOOBW's English list is CC BY 4.0 (LICENSE begins "Attribution 4.0 International"), 403 entries at commit `5faf2ba` (sha256 `af851ecef1d5f212…` of `en`). warden ships a derived list (269 entries) with attribution in `NOTICE` and the file header. better_profanity (MIT) was **not** used: its list flags identity terms ("gay") and everyday words ("hell", "kill"), and its LICENSE names PyPA as copyright holder. The Surge AI list's repository returned 404. | https://github.com/LDNOOBW/List-of-Dirty-Naughty-Obscene-and-Otherwise-Bad-Words, https://github.com/snguyenthanh/better_profanity |
| **Presidio:** `presidio_analyzer.AnalyzerEngine().analyze(text=, language=, entities=)` returns results with `entity_type`, `start`, `end`, `score`; the default NLP engine is spaCy (`en_core_web_lg`). Predefined entities include `PERSON` and `LOCATION`. | https://github.com/data-privacy-stack/presidio (docs/analyzer/index.md, customizing_nlp_models.md) |
| **RE2 (google-re2):** `re2.compile(pattern, options=None)`; an invalid pattern raises `re2.error`; look-around (`(?=`, `(?!`, `(?<=`, `(?<!`) is rejected by the parser (kRegexpBadPerlOp), as are backreferences. Default `max_mem` 8 MiB. | https://github.com/google/re2 (python/re2.py, re2/re2.h, re2/parse.cc) |

## Package name (checked 2026-12-08, PyPI JSON API)

| Name | Status |
|---|---|
| `warden` | **taken**: an unrelated 2013 project ("monitoring Python applications… Sentry… Graphite", 0.0.1a) |
| `warden-guard`, `wardn` | taken |
| `warden-guardrails`, `wardenguard`, `llm-warden`, `agent-warden`, `guardwarden` | free (a 404 from `https://pypi.org/pypi/<name>/json`; reserve before release) |

## Evaluation datasets (checked 2026-12-08, Hugging Face API license tags)

| Set | Source | License |
|---|---|---|
| gandalf | Lakera/gandalf_ignore_instructions | MIT |
| jailbreak | jackhhao/jailbreak-classification | Apache-2.0 |
| neuralchemy | neuralchemy/Prompt-injection-dataset | Apache-2.0 |
| pairs | 3nesdeniz/agentic-prompt-injection-boundary-pairs | CC-BY-4.0 |
| ipi | nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 | CC-BY-4.0 |
| safeguard | xTRam1/safe-guard-prompt-injection | **none declared**. Local measurement only: don't redistribute it or publish per-item results. |
| web (carriers) | databricks/databricks-dolly-15k | CC-BY-SA-3.0 (the synthetic set is derived from it, so ShareAlike applies if it's redistributed) |

The data is never committed (`evals/data/` is git-ignored). The golden file stores only a 16-hex-character text hash
per item.

## Project license

Apache-2.0. The text comes from https://www.apache.org/licenses/LICENSE-2.0.txt, sha256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`.

## Release and deployment (checked 2026-12-09)

**GitHub Actions used in `.github/workflows/`** (each action's releases page and README):

| Action | Major used | Latest release seen | Notes |
|---|---|---|---|
| actions/checkout | v7 | v7.0.1 | `contents: read`; v7 refuses fork PR checkout under pull_request_target unless opted in |
| actions/setup-python | v7 | v7.1.0 | |
| actions/attest | v4 | — | actions/attest-build-provenance v4 is now a wrapper and points to actions/attest; needs `id-token: write`, `attestations: write`, `artifact-metadata: write`; input `subject-path` |
| anchore/sbom-action | v0 | v0.24.4 | inputs `path`, `format` (spdx-json default), `output-file` |
| pypa/gh-action-pypi-publish | `release/v1` | v1.14.3 | trusted publishing needs `id-token: write`; attestations on by default |
| sigstore/cosign-installer | **v4.1.4 (exact)** | v4.1.4 | no floating `v4` tag exists (`@v4` failed to resolve in rc1's run); signing needs `id-token: write` (keyless) and `packages: write` for GHCR |
| docker/setup-buildx-action, login-action, build-push-action | v4, v4, v7 | v4.4.1, v4.8.0, v7.4.0 | |
| actions/upload-artifact, download-artifact | v7, v8 | v7.0.2, v8.0.2 | download v8 fails on digest mismatch by default |

Renovate (`renovate.json`) should pin these to commit SHAs.

**Kubernetes secret volumes.** The Secret, security-context and volumes pages on kubernetes.io do **not** state the
owner, group or mode of projected Secret files under `runAsUser`/`fsGroup`. The only documented way to set the
owner is the `AtomicWriteVolumeUserFields` feature gate (`defaultUser`), alpha since v1.37 and off by default.
So the Helm chart doesn't depend on either: an init container copies the secrets into a memory-backed emptyDir as
uid 10001, mode 0600, which `warden serve` accepts. Verified by running the init script and the server in the
image under podman.

**OpenCode `tool.execute.before`** (checked 2026-12-09 in the bundled source of OpenCode 2.4.5, `/usr/lib/opencode`).
- **The wrapper:** a plugin's handler is wrapped as `tryPromise({try: handler, catch: …})`, so a throw becomes a typed
  failure. `execute.after` uses a different wrapper.
- **The call site:** the tool call awaits that hook (`yield* trigger("tool", "execute.before", …)`) before running the
  tool.
- **Not confirmed:** whether the hook runner swallows a failing hook. Not run end to end.

**Renovate** (checked 2026-12-09, docs for Renovate 45.25.1, docs.renovatebot.com/presets-config/).
- **`config:best-practices`:** extends `config:recommended`, `docker:pinDigests` ("Pin Docker digests.") and
  `helpers:pinGitHubActionDigests` ("Pin `github-action` digests.").
- **What warden uses:** `renovate.json` uses it, so Renovate proposes digest pins for the workflow actions and
  (per the docker datasource rule) the Dockerfile base image.
- **Not stated in the docs:** whether `FROM` lines are covered. Check the first Renovate PR.
