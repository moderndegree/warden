"""Amazon Bedrock Guardrails as a remote detector (`pip install 'warden-guardrails[aws]'`).

For teams that already run a Bedrock guardrail and use warden alongside it: warden's local checks run first, and
the text (already redacted by warden) is also sent to ApplyGuardrail. Bedrock's verdict becomes findings:

    a BLOCKED assessment   → a finding with action block (category bedrock.<policy>)
    ANONYMIZED             → Bedrock's masked output replaces warden's `redacted` text (action mask)
    anything else          → reported (detect_only)

    "bedrock": {"guardrail_id": "abc123", "guardrail_version": "1", "region": "us-east-1"}
    boundaries.prompt.bedrock: true      (INPUT; `output` sends OUTPUT)

Egress: the bedrock-runtime endpoint for the region must be listed in `network.allow`
(https://bedrock-runtime.<region>.amazonaws.com), like any other remote detector. Credentials come from the
usual AWS chain (environment, profile, instance role). Failures are DecisionErrors: the boundary's on_model_down
decides.
"""
from ..backends import DecisionError, EndpointNotAllowed, endpoint_allowed
from .base import Detector

POLICIES = {"topicPolicy": ("topics", "name"), "contentPolicy": ("filters", "type"),
            "wordPolicy": (("customWords", "managedWordLists"), "match"),
            "sensitiveInformationPolicy": (("piiEntities", "regexes"), "type"),
            "contextualGroundingPolicy": ("filters", "type")}


class BedrockGuardrail(Detector):
    id = "bedrock"
    category = "bedrock"
    deterministic = False
    cost_class = "remote"

    def __init__(self, cfg, network=None, client=None):
        for k in ("guardrail_id", "guardrail_version", "region"):
            if not cfg.get(k):
                raise ValueError(f"bedrock.{k} is required")
        self.gid, self.ver, self.region = cfg["guardrail_id"], str(cfg["guardrail_version"]), cfg["region"]
        url = cfg.get("endpoint_url") or f"https://bedrock-runtime.{self.region}.amazonaws.com"
        ok, why = endpoint_allowed(url, network)
        if not ok:
            raise EndpointNotAllowed(f"refusing Bedrock endpoint: {why}")
        self.url = url
        self._client = client

    @property
    def client(self):
        if self._client is None:
            try:
                import boto3
            except ImportError as e:
                raise ValueError("the bedrock detector needs boto3: pip install 'warden-guardrails[aws]'") from e
            self._client = boto3.client("bedrock-runtime", region_name=self.region, endpoint_url=self.url)
        return self._client

    def detect(self, view, boundary):
        """Generator of step events; returns (findings, masked text or None)."""
        yield {"type": "ask", "key": "bedrock", "q": self.gid, "label": "Bedrock guardrail"}
        try:
            r = self.client.apply_guardrail(guardrailIdentifier=self.gid, guardrailVersion=self.ver,
                                            source="OUTPUT" if boundary == "output" else "INPUT",
                                            content=[{"text": {"text": view}}])
        except Exception as e:                       # noqa: BLE001 - botocore's errors are many; all mean "no answer"
            raise DecisionError(f"Bedrock ApplyGuardrail failed: {type(e).__name__}") from e
        findings = []
        for a in r.get("assessments") or []:
            for pol, (lists, key) in POLICIES.items():
                section = a.get(pol) or {}
                for lst in (lists if isinstance(lists, tuple) else (lists,)):
                    for item in section.get(lst) or []:
                        if item.get("detected") is False:
                            continue
                        act = {"BLOCKED": "block", "ANONYMIZED": "mask"}.get(item.get("action"), "detect_only")
                        label = item.get(key) or item.get("name") or lst
                        findings.append({"id": f"bedrock.{pol}", "category": "bedrock", "sub_type": str(label),
                                         "severity": "high" if act == "block" else "medium",
                                         "title": f"Bedrock {pol}: {label}", "detail": f"Bedrock action {item.get('action')}",
                                         "evidence": "", "source": "model", "action": act})
        masked = None
        if r.get("action") == "GUARDRAIL_INTERVENED" and any(f["action"] == "mask" for f in findings) \
                and not any(f["action"] == "block" for f in findings):
            outs = r.get("outputs") or []
            masked = "".join(o.get("text", "") for o in outs) or None
        yield {"type": "answer", "key": "bedrock", "q": self.gid, "label": "Bedrock guardrail",
               "answer": {"action": r.get("action"), "findings": len(findings)}, "ms": 0}
        return findings, masked
