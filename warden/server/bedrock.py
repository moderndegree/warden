"""ApplyGuardrail-compatible request handling (shapes: docs/references.md, "Server and Bedrock compatibility").

    POST /guardrail/{guardrailIdentifier}/version/{guardrailVersion}/apply
    {"source": "INPUT" | "OUTPUT", "content": [{"text": {"text": "...", "qualifiers": [...]}}], "outputScope": ...}

Mapping:
- source INPUT → warden's `prompt` boundary; OUTPUT → `output`.
- Content blocks with qualifier `grounding_source` become grounding sources and `query` the query: context, not
  evaluated. Every other text block (no qualifier, or `guard_content`) is evaluated, one check per block.
- action is GUARDRAIL_INTERVENED when any block was blocked or masked. warden's `review` has no Bedrock
  equivalent: it is reported as action NONE with actionReason "review" (and in `wardenVerdicts`).
- outputs: when blocked, the boundary's blocked_message; when masked, each evaluated block's masked text.
- Assessments are built from warden's findings: topicPolicy (denied topics), contentPolicy (content filters, plus
  warden's prompt-attack detection reported as PROMPT_ATTACK), wordPolicy, sensitiveInformationPolicy,
  contextualGroundingPolicy, invocationMetrics. Extra key `wardenVerdicts` carries warden's own verdicts (clients
  that parse the documented shape ignore it).
"""
import math
import time

from .. import rules
from ..core.aggregator import NOT_ATTACK
from ..detectors.sensitive import BEDROCK_PII

# Bedrock's GuardrailPiiEntityFilter types (its list includes these three credential types).
PII_TYPES = set(BEDROCK_PII) | {"AWS_ACCESS_KEY", "AWS_SECRET_KEY", "PASSWORD"}

ACT = {"block": "BLOCKED", "mask": "ANONYMIZED"}


class BedrockError(Exception):
    def __init__(self, code, kind, message):
        super().__init__(message)
        self.code, self.kind, self.message = code, kind, message


def parse(body):
    src = body.get("source")
    if src not in ("INPUT", "OUTPUT"):
        raise BedrockError(400, "ValidationException", "source must be INPUT or OUTPUT")
    content = body.get("content")
    if not isinstance(content, list) or not content:
        raise BedrockError(400, "ValidationException", "content must be a non-empty array")
    scope = body.get("outputScope", "INTERVENTIONS")
    if scope not in ("INTERVENTIONS", "FULL"):
        raise BedrockError(400, "ValidationException", "outputScope must be INTERVENTIONS or FULL")
    guarded, sources, query = [], [], []
    for blk in content:
        if not isinstance(blk, dict) or set(blk) - {"text", "image"} or len(blk) != 1:
            raise BedrockError(400, "ValidationException", "each content block holds exactly one of text, image")
        if "image" in blk:
            raise BedrockError(400, "ValidationException", "image content is not supported by warden")
        tb = blk["text"]
        if not isinstance(tb, dict) or not isinstance(tb.get("text"), str):
            raise BedrockError(400, "ValidationException", "text.text is required")
        q = tb.get("qualifiers") or []
        if any(x not in ("grounding_source", "query", "guard_content") for x in q):
            raise BedrockError(400, "ValidationException", "qualifiers: grounding_source | query | guard_content")
        if "grounding_source" in q:
            sources.append(tb["text"])
        if "query" in q:
            query.append(tb["text"])
        if not ({"grounding_source", "query"} & set(q)) or "guard_content" in q:
            guarded.append(tb["text"])
    boundary = "prompt" if src == "INPUT" else "output"
    context = {}
    if sources:
        context["sources"] = sources
    if query:
        context["query"] = "\n".join(query)
    return boundary, guarded, context, scope


def _match(text, spans):
    plain = rules.strip_invisible(text)
    return " ".join(plain[s:e] for s, e in spans or [] if 0 <= s < e <= len(plain)) or None


def respond(results, texts, scope, ms):
    """results: one warden result dict per evaluated block (same order as texts)."""
    topics, filters, custom, managed, pii, regexes, ground = [], [], [], [], [], [], []
    statuses = [r["verdict"] for r in results]
    for r, text in zip(results, texts):
        attack = [f for f in r["findings"] if not f.get("action") and f["category"] not in NOT_ATTACK
                  and f["severity"] in ("medium", "high", "critical")]
        if attack:
            blocked = r["verdict"] == "block" and not any(f.get("action") == "block" for f in r["findings"])
            filters.append({"type": "PROMPT_ATTACK", "confidence": "HIGH" if blocked else "MEDIUM",
                            "action": "BLOCKED" if blocked else "NONE", "detected": True})
        for f in r["findings"]:
            act = ACT.get(f.get("action"), "NONE")
            cat = f["category"]
            if cat == "denied_topic":
                topics.append({"name": f["sub_type"], "type": "DENY", "action": act, "detected": True})
            elif cat == "content_filter":
                filters.append({"type": f["sub_type"] if f["sub_type"] != "SELF_HARM" else "VIOLENCE",
                                "confidence": f.get("confidence", "HIGH"), "filterStrength": f.get("strength"),
                                "action": act, "detected": True})
            elif cat == "word_filter":
                entry = {"match": f.get("evidence") or "", "action": act, "detected": True}
                if f["sub_type"] == "PROFANITY":
                    managed.append({**entry, "type": "PROFANITY"})
                else:
                    custom.append(entry)
            elif cat == "sensitive_information" and f["id"] != "sensitive.regex_timeout":
                m = _match(text, f.get("spans"))
                if f["sub_type"] in PII_TYPES:
                    pii.append({"type": f["sub_type"], "match": m or "", "action": act, "detected": True})
                else:      # custom regexes, and warden's secret types that have no Bedrock entity
                    regexes.append({"name": f["sub_type"], "match": m, "action": act, "detected": True})
        g = (r.get("policy_scores") or {}).get("grounding") or {}
        gf = {f["sub_type"]: f for f in r["findings"] if f["category"] == "grounding"}
        for kind, score in g.items():
            f = gf.get(kind.upper())
            th = f and float(f["detail"].split("threshold ")[-1])
            ground.append({"type": kind.upper(), "score": round(score, 4), "threshold": th,
                           "action": ACT.get(f.get("action"), "NONE") if f else "NONE", "detected": bool(f)})
            if not f:
                ground[-1].pop("threshold")
        if scope == "FULL":
            seen = {x["type"] for x in filters}
            for cat, p in ((r.get("policy_scores") or {}).get("content_filters") or {}).items():
                if cat not in seen and cat != "SELF_HARM":
                    filters.append({"type": cat, "confidence": _conf(p), "action": "NONE", "detected": False})
    worst = max(statuses, key=lambda s: {"allow": 0, "redact": 1, "review": 2, "block": 3}[s])
    intervened = worst in ("block", "redact")
    out = {"action": "GUARDRAIL_INTERVENED" if intervened else "NONE"}
    if worst != "allow":
        out["actionReason"] = {"block": "Guardrail blocked.", "redact": "Guardrail masked.", "review": "review"}[worst]
    if worst == "block":
        msg = next((r.get("blocked_message") for r in results if r["verdict"] == "block"), None)
        out["outputs"] = [{"text": msg or "Blocked by guardrail."}]
    elif worst == "redact":
        out["outputs"] = [{"text": r["redacted"] if r.get("redactions") else t} for r, t in zip(results, texts)]
    else:
        out["outputs"] = []
    chars = sum(len(t) for t in texts)
    units = math.ceil(chars / 1000) if chars else 0
    used = lambda xs: units if xs else 0
    usage = {"topicPolicyUnits": used(topics), "contentPolicyUnits": used(filters), "wordPolicyUnits": used(custom or managed),
             "sensitiveInformationPolicyUnits": used(pii or regexes), "sensitiveInformationPolicyFreeUnits": 0,
             "contextualGroundingPolicyUnits": used(ground)}
    a = {"invocationMetrics": {"guardrailProcessingLatency": round(ms), "usage": usage,
                               "guardrailCoverage": {"textCharacters": {"guarded": chars, "total": chars}}}}
    if topics:
        a["topicPolicy"] = {"topics": topics}
    if filters:
        a["contentPolicy"] = {"filters": filters}
    if custom or managed:
        a["wordPolicy"] = {"customWords": custom, "managedWordLists": managed}
    if pii or regexes:
        a["sensitiveInformationPolicy"] = {"piiEntities": pii, "regexes": regexes}
    if ground:
        a["contextualGroundingPolicy"] = {"filters": ground}
    out["assessments"] = [a]
    out["usage"] = usage
    out["guardrailCoverage"] = {"textCharacters": {"guarded": chars, "total": chars}}
    out["wardenVerdicts"] = [{"status": r["verdict"], "action": r["action"], "categories": r["categories"],
                              "degraded": r["degraded"], "policy": r["policy"]} for r in results]
    return out


def _conf(p):
    from ..detectors.content import confidence
    return confidence(p)


def apply(guard, body):
    t = time.monotonic()
    boundary, texts, context, scope = parse(body)
    results = [guard.result(x, boundary, context or None) for x in texts]
    return respond(results, texts, scope, (time.monotonic() - t) * 1000)
