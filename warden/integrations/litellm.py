"""LiteLLM proxy guardrail. Put a one-line shim next to the proxy config and point LiteLLM at it:

    # warden_guardrail.py
    from warden.integrations.litellm import WardenGuardrail

    # config.yaml
    guardrails:
      - guardrail_name: warden-input
        litellm_params: {guardrail: warden_guardrail.WardenGuardrail, mode: pre_call}
      - guardrail_name: warden-output
        litellm_params: {guardrail: warden_guardrail.WardenGuardrail, mode: post_call}

`apply_guardrail(inputs, request_data, input_type)` (the single-method API in LiteLLM's custom guardrail docs):
input_type "request" → `prompt` boundary, "response" → `output`. block: raises (LiteLLM rejects the call);
redact: `inputs["texts"]` are replaced with the masked text. Use pre_call for masking (LiteLLM: during_call can only
block). Optional litellm_params: `policy` (a policy file path).
"""
from litellm.integrations.custom_guardrail import CustomGuardrail


class WardenBlocked(Exception):
    pass


class WardenGuardrail(CustomGuardrail):
    def __init__(self, policy=None, **kwargs):
        from ..api import Guard
        self.guard = Guard.from_policy(policy)
        super().__init__(**kwargs)

    async def apply_guardrail(self, inputs, request_data, input_type, logging_obj=None):
        boundary = "prompt" if input_type == "request" else "output"
        texts = list(inputs.get("texts") or [])
        out = []
        for t in texts:
            if not isinstance(t, str) or not t.strip():
                out.append(t)
                continue
            r = await self.guard.aresult(t, boundary)
            if r["verdict"] == "block":
                raise WardenBlocked(r.get("blocked_message") or f"blocked by warden ({', '.join(r['categories'])})")
            out.append(r["redacted"] if r.get("redactions") else t)
        if texts:
            inputs["texts"] = out
        return inputs
