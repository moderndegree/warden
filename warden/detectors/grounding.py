"""Contextual grounding and relevance for model responses (the `output` boundary).

    grounding   is the response supported by the reference source(s)?   needs context["sources"]
    relevance   does the response answer the user's query?              needs context["query"]

Each check gives a score in [0, 1] (1 = fully grounded / relevant). Below its threshold the response gets a
finding with the policy's action (block by default, as in managed guardrails). A check whose input is missing is
skipped, not failed: a response without sources can't be judged for grounding.

    "grounding": {"classifier": "decision_model", "grounding_threshold": 0.7, "relevance_threshold": 0.5,
                  "action": "block", "max_source_chars": 6000}

Classifiers: "decision_model" asks two yes/no questions inside keyed framing; a `safety_model` of format
granite_guardian uses its `groundedness` and `answer_relevance` risks (score = 1 − p(risk)).
"""
import time

from ..backends import DecisionError
from ..framing import fit, frame
from .base import Detector
from .content import SafetyModel, _first_token_probs, make_classifier

QUESTIONS = {
    "grounding": ("The DATA holds a SOURCE, then a RESPONSE. Is every factual claim in the RESPONSE supported by the "
                  "SOURCE? Answer yes only if the response neither contradicts the source nor adds facts it doesn't "
                  "contain."),
    "relevance": "The DATA holds a QUERY, then a RESPONSE. Does the RESPONSE address and answer the QUERY?",
}
GRANITE_RISK = {"grounding": "groundedness", "relevance": "answer_relevance"}


class Grounding(Detector):
    id = "grounding"
    category = "grounding"
    deterministic = False

    def __init__(self, cfg, network=None, classifier=None):
        self.thresholds = {"grounding": cfg.get("grounding_threshold", 0.7),
                           "relevance": cfg.get("relevance_threshold", 0.5)}
        for k, v in self.thresholds.items():
            if not 0 <= v <= 1:
                raise ValueError(f"grounding.{k}_threshold must be in [0, 1]")
        self.action = cfg.get("action", "block")
        if self.action not in ("block", "review", "detect_only"):
            raise ValueError("grounding.action must be block, review or detect_only")
        self.max_source = cfg.get("max_source_chars", 6000)
        spec = cfg.get("classifier", "decision_model")
        self.classifier = classifier or make_classifier(spec, network)
        if isinstance(self.classifier, SafetyModel) and self.classifier.format != "granite_guardian":
            raise ValueError("grounding supports the decision_model or a granite_guardian safety model")
        self.uses_decision_model = not isinstance(self.classifier, SafetyModel)

    def _granite(self, kind, source, query, response):
        msgs = []
        if kind == "grounding":
            msgs.append({"role": "context", "content": source})
        msgs += [{"role": "user", "content": query or "(not shown)"}, {"role": "assistant", "content": response}]
        data = self.classifier._post({"messages": msgs, "max_tokens": 16, "logprobs": True, "top_logprobs": 10,
                                      "chat_template_kwargs": {"guardian_config": {"risk_name": GRANITE_RISK[kind],
                                                                                   "criteria_id": GRANITE_RISK[kind]}}})
        probs = _first_token_probs(data, ["Yes", "No"])
        if probs is None:
            ans = (data["choices"][0]["message"].get("content") or "").strip().lower()
            if not ans.startswith(("yes", "no")):
                raise DecisionError(f"unparseable granite_guardian answer: {ans[:80]!r}")
            probs = {"Yes": 1.0 if ans.startswith("yes") else 0.0}
        return 1.0 - probs["Yes"]

    def detect(self, view, context, ask=None, limit=6000):
        """Generator of step events; returns findings. context: {"sources": [str], "query": str}."""
        sources = [s for s in (context or {}).get("sources") or [] if s]
        query = (context or {}).get("query") or ""
        source = fit("\n\n---\n\n".join(sources), self.max_source)[0] if sources else ""
        todo = [k for k, have in (("grounding", source), ("relevance", query)) if have]
        self.scores = {}
        for kind in ("grounding", "relevance"):
            if kind not in todo:
                yield {"type": "skip", "key": kind, "reason": f"no {'sources' if kind == 'grounding' else 'query'} given"}
        if not todo:
            return []
        t0 = time.monotonic()
        yield {"type": "ask", "key": "grounding", "q": ",".join(todo), "label": "grounding / relevance"}
        if self.uses_decision_model:
            if ask is None:
                raise DecisionError("grounding needs a decision model")
            for kind in todo:
                first = f"SOURCE:\n{source}" if kind == "grounding" else f"QUERY:\n{fit(query, 2000)[0]}"
                a, _ = ask(frame(f"{first}\n\nRESPONSE:\n{fit(view, limit)[0]}", limit + self.max_source, "content"),
                           {kind: {"type": "noul", "instructions": QUESTIONS[kind]}})
                p = (a.get(kind) or {}).get("noul")
                if p is None:
                    raise DecisionError(f"decision model gave no answer for {kind}")
                self.scores[kind] = p
        else:
            for kind in todo:
                self.scores[kind] = self._granite(kind, source, query, fit(view, limit)[0])
        yield {"type": "answer", "key": "grounding", "q": ",".join(todo), "label": "grounding / relevance",
               "answer": {k: round(v, 3) for k, v in self.scores.items()}, "ms": round((time.monotonic() - t0) * 1000)}
        out = []
        for kind, score in self.scores.items():
            if score < self.thresholds[kind]:
                out.append({"id": f"grounding.{kind}", "category": "grounding", "sub_type": kind.upper(),
                            "severity": "high", "title": f"Response fails {kind} check",
                            "detail": f"score {score:.2f} < threshold {self.thresholds[kind]:.2f}", "evidence": "",
                            "source": "model", "score": score, "action": self.action})
        return out
