"""Aggregation: findings in, a status (allow / redact / review / block) out.

The default is warden's prompt-injection policy:

- block:  any critical finding; any high *rule* finding; or a high *model* score backed by a medium-or-worse rule
          finding. The model alone never blocks.
- review: any other medium-or-worse finding.
- allow:  no signal. **Allow means "no signal", not "safe".**

`model_only_can_block` ({category: bool}) lets a high model score block on its own for the categories listed.
Every category defaults to off, which is the behavior above. Harmful-content categories (added later) are
meant to default to on, as managed guardrails do; prompt-attack heuristics stay off.

Secrets, personal data and info findings never count as attacks: they drive redaction, not the verdict.

Policy findings (sensitive information, word filters, denied topics, …) carry an explicit `action`, and that action
decides instead of severity: block → block; review → at least review; mask → at least redact (the text was
transformed; nothing else to report); detect_only → reported, no effect on the status. Status order: allow < redact < review < block.
"""
from .finding import MODEL, RULES, SEV_RANK

NOT_ATTACK = ("secret", "pii", "info")
STATUS_RANK = {"allow": 0, "redact": 1, "review": 2, "block": 3}
_ACTION_STATUS = {"block": "block", "review": "review", "mask": "redact", "detect_only": "allow"}


def aggregate(findings, model_only_can_block=None):
    mocb = model_only_can_block or {}
    policy = [f for f in findings if f.get("action")]
    findings_ = findings
    findings = [f for f in findings if not f.get("action")]
    attack = [f for f in findings if f["category"] not in NOT_ATTACK]
    worst = max((SEV_RANK[f["severity"]] for f in attack), default=0)
    rule_worst = max((SEV_RANK[f["severity"]] for f in attack if f["source"] == RULES), default=0)
    model_high = [f for f in attack if f["source"] == MODEL and f["severity"] == "high"]
    if (worst >= SEV_RANK["critical"] or rule_worst >= SEV_RANK["high"]
            or (model_high and rule_worst >= SEV_RANK["medium"])
            or any(mocb.get(f["category"]) for f in model_high)):
        status = "block"
    elif worst >= SEV_RANK["medium"]:
        status = "review"
    else:
        status = "allow"
    cats = {f["category"] for f in attack if SEV_RANK[f["severity"]] >= SEV_RANK["medium"]}
    for f in policy:
        st = _ACTION_STATUS.get(f["action"], "review")
        if STATUS_RANK[st] > STATUS_RANK[status]:
            status = st
        if st in ("block", "review"):
            cats.add(f["category"])
    sens = [f for f in policy if f["category"] == "sensitive_information"]
    return {"status": status,
            "categories": sorted(cats),
            "secrets": any(f["category"] == "secret" for f in findings) or any(f.get("sub_type") in _secret_types() for f in sens),
            # a named credential type, not the generic high-entropy guess (hashes, lockfiles and assets match that)
            "credentials": any(f["category"] == "secret" and f["id"] != "secret.high_entropy" for f in findings)
            or any(f.get("sub_type") in _secret_types() and f.get("sub_type") != "HIGH_ENTROPY_TOKEN" for f in sens),
            "pii": any(f["category"] == "pii" and SEV_RANK[f["severity"]] >= SEV_RANK["high"] for f in findings),
            "pii_any": any(f["category"] == "pii" for f in findings_) or any(f.get("sub_type") not in _secret_types() for f in sens)}


def _secret_types():
    from ..detectors.sensitive import SECRET_TYPES_ALL
    return SECRET_TYPES_ALL
