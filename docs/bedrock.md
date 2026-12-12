# Warden with Amazon Bedrock Guardrails

Bedrock Guardrails checks what a person sends to a model and what the model sends back. Warden checks those too,
and also the places an agent gets into trouble that Bedrock doesn't look at: tool results, tool definitions and the
tool calls an agent is about to make. You can use either alone or both together.

## What each checks

From AWS's documentation (December 2026) and warden's own docs:

| Check | Bedrock Guardrails | Warden |
|---|---|---|
| Jailbreaks and prompt injection in what a person sends | Yes: content filter `PROMPT_ATTACK` | Yes: rules, plus a decision model if you add one |
| Prompt injection in tool results | No: "The prompt attack filter does not evaluate tool results" ([AWS][attack]) | Yes: the `content` boundary, with session taint |
| Poisoned tool definitions | No: tool specs aren't evaluated ([AWS][attack]) | Yes: through the proxy and `warden mcp-proxy` |
| Tool calls an agent is about to make | No: tool-call arguments aren't evaluated by the sensitive information filter ([AWS][pii]); other policies: not stated | Yes: per-tool policy, taint, data-flow checks, optional task alignment |
| Hidden text (zero-width, tag characters, hidden HTML) | Not stated | Yes |
| Secrets in text | AWS access and secret keys, passwords, and regexes you write ([AWS][pii]) | About 30 formats built in: cloud and AI-provider keys, Git tokens, private keys, JWTs |
| Personal data | Yes: many entity types, block or mask ([AWS][pii]) | Yes: SSN, cards, IBAN, email, phone and more; Presidio optional |
| Content filters (hate, insults, sexual, violence, misconduct) | Yes | With a safety model you run (Qwen3Guard suggested) |
| Denied topics, word filters | Yes | Yes |
| Contextual grounding | Yes | Yes, with a model |
| Automated Reasoning checks | Yes | No |
| Where it runs | AWS, priced per 1,000 characters per policy ([pricing][price]) | Your machine; no network by default |

## Using them together

- **Import a guardrail:** `warden policy import --from bedrock FILE` (or `--guardrail-id ID` with AWS credentials)
  turns a Bedrock guardrail's definition into a warden policy.
- **Same API:** `warden serve` answers Bedrock's ApplyGuardrail request at
  `/guardrail/{id}/version/{version}/apply`, so code written for Bedrock can point at warden.
- **Bedrock as a detector:** the `bedrock` section of a policy sends text (already masked by warden) to your
  guardrail as well, and Bedrock's verdict joins warden's. Install with `pip install 'warden-guardrails[aws]'`.

Compatibility is tested with the AWS SDK (boto3 and AWS's service models), not against a live account.

## Comparing them on your data

`evals/baselines/run.py --baseline bedrock --guardrail ID:VERSION` scores a Bedrock guardrail on the same evaluation
sets as warden and writes the same reports, so its numbers can sit beside warden's. It calls AWS and costs money.
Run it with `--estimate` first: that counts items and text units and calls nothing.

[attack]: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-prompt-attack.html
[pii]: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-sensitive-filters.html
[price]: https://aws.amazon.com/bedrock/pricing/
