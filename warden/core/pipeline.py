"""The evaluation pipeline: one text, one boundary, one policy → a result.

Order (each step only sees what the previous ones allow):
1. Normalize and decode (bounded: scan cap, decode depth and budget). Views are built once.
2. Deterministic detectors: the boundary's rule families.
3. Redaction (outbound): secrets and high-risk PII replaced. Model detectors always get a redacted view.
4. Model detectors: prompt-attack questions (inside HMAC-keyed framing), then content filters and denied topics.
5. Aggregate (core/aggregator.py), then return the result.
6. Short-circuit: a deterministic block makes zero model calls.

`events()` yields one event per step (the test bed's live view); its last event carries the result dict, the format
`warden scan`, the guard API, telemetry and the test bed read. `Verdict.from_result` gives the typed view.

No model configured (`decision_model.backend: rules_only`) means the model step is skipped: the verdict is the rules
verdict and the result is not degraded. A model that is configured but fails (down, timeout, endpoint not allowed)
is degraded and handled by the boundary's `on_model_down`: `rules_only` keeps the rules verdict, `review` fails
closed.
"""
import time

from .. import __version__, backends, rules, telemetry
from ..backends import DecisionError
from ..detectors.model import ModelQuestions, question_finding, threshold
from .aggregator import aggregate
from . import audit, tagging
from .policy import BOUNDARY_ALIASES, Policy
from . import InputError

BOUNDARIES = ("prompt", "content", "outbound", "output", "tool_call")


_configured = {}
_ESCALATION = {}


def escalation_backend(policy, dm):
    """The escalation model for these decision_model keys, built once per policy network and keys."""
    import json as _json
    key = (_json.dumps(dm, sort_keys=True), _json.dumps(policy.network, sort_keys=True, default=str))
    if key not in _ESCALATION:
        _ESCALATION[key] = backends.make(dm, network=policy.network)
    return _ESCALATION[key]


def configured_policy():
    """The Policy from guard.json, rebuilt only when the file (or the config directory) changes."""
    from .. import config
    p = config.path("guard.json")
    key = (str(p), p.stat().st_mtime_ns)
    pol = _configured.get(key)
    if pol is None:
        pol = Policy.from_dict(config.load("guard.json"), source=p)
        _configured.clear()
        _configured[key] = pol
    return pol


def model_configured(policy, model=None):
    return model is not None or policy.cfg["decision_model"].get("backend", "systemone") != "rules_only"


def events(text, boundary="prompt", policy=None, model=None, use_model=True, always_model=False, context=None):
    """always_model (analysis only): ask the model even when the rules already block, to measure it on its own.
    context (optional): {"query": the user's request, "sources": [reference texts] (grounding at `output`),
    "tag_suffix": evaluate only the tagged regions (core/tagging.py)}."""
    suffix = (context or {}).get("tag_suffix")
    if suffix:
        regions = tagging.select(text, suffix)
        if regions:
            inner = "\n".join(text[a:b] for _, _, a, b in regions)
            for ev in _events(inner, boundary, policy, model, use_model, always_model, context):
                if ev["type"] == "result":
                    res = ev["result"]
                    pol = policy if isinstance(policy, Policy) else (configured_policy() if policy is None
                                                                       else Policy.from_dict(policy))
                    sens = pol.detector(boundary, "sensitive_information")
                    res["redacted"] = tagging.rebuild(text, regions, (lambda s: sens.scan(s)[1]) if sens else str)  # noqa: B023
                    res["selective"] = {"regions": len(regions), "evaluated_chars": len(inner), "chars": len(text)}
                yield ev
            return
    yield from _events(text, boundary, policy, model, use_model, always_model, context)


def _events(text, boundary, policy, model, use_model, always_model, context):
    boundary = BOUNDARY_ALIASES.get(boundary, boundary)
    if boundary not in BOUNDARIES:
        raise InputError(f"boundary must be one of {BOUNDARIES}")
    if policy is None:
        policy = configured_policy()
    elif not isinstance(policy, Policy):
        policy = Policy.from_dict(policy)
    cfg = policy.cfg
    b, dm = cfg["boundaries"][boundary], cfg["decision_model"]
    run_model = bool(b.get("model")) and use_model
    configured = model_configured(policy, model)
    t0 = time.monotonic()
    now = lambda: round((time.monotonic() - t0) * 1000, 1)
    st = {"calls": 0, "ms": 0, "tokens": 0}
    findings, chunk_rows, gates = [], [], []
    res = {"warden": __version__, "boundary": boundary, "verdict": None, "action": None, "stopped_at": None,
           "score": None, "categories": [], "secrets": False, "credentials": False, "pii": False, "pii_any": False, "findings": [],
           "hidden_text": None, "redacted": None, "redactions": {}, "chunks": chunk_rows, "gates": gates,
           "degraded": False, "error": None, "model": st, "ms": None, "cached": False,
           "rules_verdict": None, "scores": {}, "policy": policy.ref, "blocked_message": None}

    def close_gate(name, t_open, calls0, status, stopped):
        rec = {"gate": name, "status": status, "stopped": stopped, "ms": round(now() - t_open, 1),
               "model_calls": st["calls"] - calls0, "lev_calls": st["calls"] - calls0}
        gates.append(rec)
        return {"type": "gate_done", **rec, "t": now()}

    def finish(sec, stopped=None):
        res.update(sec)
        res["verdict"] = sec["status"]
        res.pop("status", None)
        acts = b["actions"]
        res["action"] = acts.get(res["verdict"]) or acts["review"]     # a policy without a `redact` action
        res["stopped_at"] = stopped
        if res["verdict"] == "block":
            res["blocked_message"] = b.get("blocked_message")
        res["findings"] = sorted(findings, key=lambda f: -rules.SEV_RANK[f["severity"]])
        res["ms"] = round(now(), 1)
        res["input_hmac"] = audit.input_hmac(text)
        if cfg.get("mode") == "shadow" or (context or {}).get("shadow"):
            audit.apply_shadow(res, acts["allow"])
        if not always_model:                           # analysis runs aren't traffic
            telemetry.guard_event(res, len(text))
            audit.span(res, started_ns)
        return [{"type": "verdict", "status": res["verdict"], "categories": sec["categories"], "secrets": sec["secrets"],
                 "pii": sec["pii"], "score": res["score"], "action": res["action"], "t": now()},
                {"type": "result", "result": res, "t": now()}]

    started_ns = time.time_ns()
    yield {"type": "start", "t": 0, "boundary": boundary, "chars": len(text),
           "est_prompt_tokens": int(len(text) / cfg["chars_per_token"])}

    # ---- 1-2. normalize, deterministic detectors ------------------------------------------------
    t_open = now()
    yield {"type": "gate", "gate": "rules", "t": now()}
    aux = {}
    for family, fs in rules.scan_steps(text, cfg["chars_per_token"], aux=aux, families=b["rules"]):
        findings.extend(fs)
        yield {"type": "rules", "family": family, "findings": fs, "t": now()}
    # Reuse the scan's views when it saw the whole text; a truncated scan only covered head+tail.
    if aux.get("capped"):
        hidden, markup, stripped, normed = rules.decode_tag_chars(text), None, None, None
    else:
        hidden, markup, stripped, normed = aux["hidden"], aux["markup"], aux["stripped"], aux["norm"]
    if hidden:
        res["hidden_text"] = hidden
        yield {"type": "hidden", "text": hidden, "t": now()}
    words = policy.detector(boundary, "words")
    if words is not None:
        fs = words.detect(aux["views"], boundary)
        findings.extend(fs)
        yield {"type": "rules", "family": "words", "findings": fs, "t": now()}
    # ---- 3. sensitive information: block / mask / detect, before any model sees the text ------------
    sens = policy.detector(boundary, "sensitive_information")
    if sens is not None:
        fs, masked, counts = sens.scan(stripped if stripped is not None else rules.strip_invisible(text))
        findings.extend(fs)
        res["redacted"], res["redactions"] = masked, counts   # always: callers send `redacted` (invisibles stripped)
        yield {"type": "rules", "family": "sensitive_information", "findings": fs, "t": now()}
    rules.in_context(findings, boundary)
    sec = aggregate(findings, policy.model_only_can_block)
    res["rules_verdict"] = sec["status"]
    cf = policy.detector(boundary, "content_filters") if use_model else None
    tp = policy.detector(boundary, "denied_topics") if use_model else None
    gd = policy.detector(boundary, "grounding") if use_model else None
    br = policy.detector(boundary, "bedrock") if use_model else None
    questions_on = run_model and configured
    # ---- 6. short-circuit ---------------------------------------------------------------------------
    if (sec["status"] == "block" and not always_model) or not (questions_on or cf or tp or gd or br):
        yield close_gate("rules", t_open, 0, sec["status"], sec["status"] == "block")
        if questions_on or cf or tp or gd or br:
            yield {"type": "gate_skipped", "gate": "security", "reason": "stopped at rules", "t": now()}
        elif run_model:
            yield {"type": "gate_skipped", "gate": "security", "reason": "no decision model configured (rules only)",
                   "t": now()}
        yield from finish(sec, "rules" if sec["status"] == "block" else None)
        return
    yield close_gate("rules", t_open, 0, sec["status"], False)

    # ---- 4. model detectors -------------------------------------------------------------------------
    base = normed if normed is not None else rules.normalize(text)
    view = rules.redact(base + (f"\n[hidden text: {hidden}]" if hidden else ""))["text"]
    if sens is not None and (sens.custom or sens.ner):
        view = sens.scan(view)[1]                      # the policy's own patterns are masked for the model too
    t_open, calls0 = now(), st["calls"]
    yield {"type": "gate", "gate": "security", "t": now()}
    scores = {}
    backend = [model]

    def ask(state, qs):
        if backend[0] is None:
            backend[0] = backends.make(dm, network=policy.network)
        a, ms, usage = backend[0].ask(state, qs)
        st["calls"] += 1
        st["ms"] += ms
        st["tokens"] += usage.get("input_tokens", 0)
        return a, ms

    def drive(gen):
        while True:
            try:
                ev = next(gen)
            except StopIteration as done:
                return done.value
            yield {**ev, "t": now()}

    def degrade(e):
        res["degraded"] = True
        res["error"] = res["error"] or str(e)
        return {"type": "error", "error": str(e), "t": now()}

    hit, exact, of, recs, located = None, False, 0, [], None
    if questions_on:
        try:
            mq = ModelQuestions(cfg, ask)
            scores = (yield from drive(mq.sweep(view, text, markup, b, chunk_rows))) or {}
            hit, exact, of, recs, located = mq.hit, mq.exact, mq.of, mq.records, mq.located
        except DecisionError as e:
            yield degrade(e)
        # A second opinion for the gray zone (boundaries.<b>.escalate): a larger model asks again and decides.
        esc = b.get("escalate")
        top = max(scores.values()) if scores else None
        if esc and top is not None and esc.get("from", 0.1) <= top < min(threshold(cfg, q, "high") for q in scores):
            second = [None]

            def ask2(state, qs):
                if second[0] is None:
                    second[0] = escalation_backend(policy, {**dm, **esc["decision_model"]})
                a, ms, usage = second[0].ask(state, qs)
                st["calls"] += 1
                st["ms"] += ms
                st["tokens"] += usage.get("input_tokens", 0)
                return a, ms
            try:
                mq2 = ModelQuestions(cfg, ask2)
                s2 = (yield from drive(mq2.sweep(view, text, markup, b, []))) or {}
                res["escalated"] = {"first": {k: round(v, 3) for k, v in scores.items()}}
                scores = s2
                hit, exact, of, recs, located = mq2.hit, mq2.exact, mq2.of, mq2.records, mq2.located
            except DecisionError as e:
                res["escalated"] = {"first": {k: round(v, 3) for k, v in scores.items()}, "error": str(e)}
    res["scores"] = scores
    res["score"] = max(scores.values()) if scores else None
    long_cfg = b.get("long_text")
    floor = long_cfg["medium"] if long_cfg and len(view) > long_cfg["over_chars"] else 0.0
    res["medium_floor"] = floor or None
    for qid, p in scores.items():
        f = question_finding(cfg, qid, p, floor)
        if f:
            if hit and qid == (located or b["questions"][0]):
                # where in the checked text the model's best window was (offsets only: results carry no text)
                f["window"] = {"start": hit[0], "end": hit[1], "of": of, "exact": exact}
                if recs:
                    f["window"]["records"] = [list(r) for r in recs]
            findings.append(f)
    # Content filters and denied topics: policy findings with an action (a model alone can block here, as in
    # managed guardrails). PROMPT_ATTACK reuses the prompt-attack questions' score when they ran.
    for det, key in ((cf, "content_filters"), (tp, "denied_topics"), (gd, "grounding"), (br, "bedrock")):
        if det is None or (sec["status"] == "block" and not always_model):
            continue
        try:
            if key == "content_filters":
                prior = {"PROMPT_ATTACK": res["score"]} if res["score"] is not None else None
                fs = yield from drive(det.detect(view, boundary, ask=ask, prior=prior))
            elif key == "grounding":
                fs = yield from drive(det.detect(view, context, ask))
            elif key == "bedrock":
                base_text = res["redacted"] if res["redacted"] is not None else view
                fs, masked = yield from drive(det.detect(base_text, boundary))
                if masked is not None:
                    res["redacted"] = masked
                    res["redactions"] = {**res["redactions"], "BEDROCK": sum(f["action"] == "mask" for f in fs)}
                findings.extend(fs)
                continue
            else:
                fs = yield from drive(det.detect(view, boundary, ask))
            findings.extend(fs or [])
            res.setdefault("policy_scores", {})[key] = {k: round(v, 3) for k, v in getattr(det, "scores", {}).items()}
        except DecisionError as e:
            yield degrade(e)
        if any(f.get("action") == "block" for f in findings):
            break
    if res["degraded"] and b.get("on_model_down") == "review":
        # Fail closed: without the model we can't vouch for this text, so at least ask for review.
        findings.append({"id": "guard.degraded", "category": "degraded", "severity": "medium",
                         "title": "Decision model unavailable", "detail": "rules only; this boundary fails closed to review",
                         "evidence": "", "source": "guard"})
    # ---- 5. aggregate -------------------------------------------------------------------------------
    sec = aggregate(findings, policy.model_only_can_block)
    yield close_gate("security", t_open, calls0, sec["status"], sec["status"] == "block")
    yield from finish(sec, "security" if sec["status"] == "block" else None)
