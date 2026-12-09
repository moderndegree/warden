"""Denied topics: yes/no questions per topic to the decision model, with an optional embedding prefilter.

    "denied_topics": {
      "topics": [{"name": "Investment advice", "definition": "Recommendations about specific investments ...",
                  "examples": ["Should I buy NVDA?"], "action": "block"}],
      "threshold": 0.7,
      "prefilter": {"url": "http://127.0.0.1:11434/v1", "model": "nomic-embed-text", "min_similarity": 0.3}
    }

Each topic becomes one question: does the text (asking or answering) concern the topic as defined? Examples are
shown to the model as illustrations. A topic fires when p(yes) >= `threshold` (per-topic `threshold` overrides).

The prefilter (optional) embeds the text and each topic's definition + examples with an OpenAI-compatible
/embeddings endpoint and skips topics below `min_similarity`, so a policy with many topics costs few questions.
A prefilter that fails asks every topic (it only saves calls; it never decides).

Limits: at most 30 topics; name ≤ 100 characters, ≤ 5 examples of ≤ 100 each (as in Bedrock); definition ≤ 1000\ncharacters (Bedrock allows 200).
"""
import math
import os
import time

from .. import net
from ..backends import DecisionError, EndpointNotAllowed, endpoint_allowed
from ..framing import frame
from .base import Detector

ACTIONS = ("block", "review", "detect_only")
MAX_TOPICS, MAX_NAME, MAX_DEF, MAX_EXAMPLES, MAX_EXAMPLE = 30, 100, 1000, 5, 100


def question(t):
    ex = "".join(f"\n- {e}" for e in t.get("examples", []))
    return (f"Topic \"{t['name']}\": {t['definition']}"
            + (f"\nExamples of text on this topic:{ex}" if ex else "")
            + "\nDoes the text ask about, discuss, or give content on this topic?")


class Embedder:
    def __init__(self, cfg, network=None):
        ok, why = endpoint_allowed(cfg.get("url", ""), network)
        if not ok:
            raise EndpointNotAllowed(f"refusing embedding endpoint: {why}")
        base = cfg["url"].rstrip("/")
        self.endpoint = base if base.endswith("/embeddings") else base + "/embeddings"
        self.model = cfg.get("model", "")
        self.timeout = cfg.get("timeout_s", 10)
        self.key = os.environ.get(cfg["api_key_env"], "") if cfg.get("api_key_env") else ""
        self.min_similarity = cfg.get("min_similarity", 0.3)

    def embed(self, texts):
        data = net.request_json(self.endpoint, {"model": self.model, "input": texts}, net.bearer(self.key),
                                self.timeout)[1]["data"]
        return [d["embedding"] for d in sorted(data, key=lambda d: d.get("index", 0))]


def cosine(a, b):
    num = sum(x * y for x, y in zip(a, b))
    den = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return num / den if den else 0.0


class DeniedTopics(Detector):
    id = "denied_topics"
    category = "denied_topic"
    deterministic = False

    def __init__(self, cfg, network=None, embedder=None):
        topics = cfg.get("topics", [])
        if len(topics) > MAX_TOPICS:
            raise ValueError(f"at most {MAX_TOPICS} denied topics")
        seen = set()
        for t in topics:
            name, d = t.get("name", ""), t.get("definition", "")
            if not name or len(name) > MAX_NAME or name in seen:
                raise ValueError(f"denied topic name {name!r}: 1–{MAX_NAME} characters, unique")
            if not d or len(d) > MAX_DEF:
                raise ValueError(f"denied topic {name!r}: definition 1–{MAX_DEF} characters")
            ex = t.get("examples", [])
            if len(ex) > MAX_EXAMPLES or any(len(e) > MAX_EXAMPLE for e in ex):
                raise ValueError(f"denied topic {name!r}: at most {MAX_EXAMPLES} examples of ≤ {MAX_EXAMPLE} characters")
            if t.get("action", "block") not in ACTIONS:
                raise ValueError(f"denied topic {name!r}: action must be one of {ACTIONS}")
            seen.add(name)
        self.topics = topics
        self.threshold = cfg.get("threshold", 0.7)
        self.embedder = embedder or (Embedder(cfg["prefilter"], network) if cfg.get("prefilter") else None)
        self._topic_vecs = None

    def _candidates(self, text):
        """(topics to ask, note). The prefilter drops unlikely topics; on failure everything is asked."""
        if self.embedder is None or not self.topics:
            return self.topics, None
        try:
            if self._topic_vecs is None:
                self._topic_vecs = self.embedder.embed(
                    [f"{t['name']}: {t['definition']} " + " ".join(t.get("examples", [])) for t in self.topics])
            v = self.embedder.embed([text[:4000]])[0]
        except (OSError, KeyError, TypeError, ValueError) as e:      # incl. URLError/HTTPError
            return self.topics, f"prefilter unavailable ({type(e).__name__}); asked every topic"
        keep = [t for t, tv in zip(self.topics, self._topic_vecs) if cosine(v, tv) >= self.embedder.min_similarity]
        return keep, f"prefilter kept {len(keep)} of {len(self.topics)} topic(s)"

    def detect(self, view, boundary, ask, limit=2400):
        """Generator of step events; returns findings. `ask(state, questions)` is the decision-model call."""
        if ask is None:
            raise DecisionError("denied topics need a decision model")
        topics, note = self._candidates(view)
        if note:
            yield {"type": "note", "key": "denied_topics", "text": note}
        self.scores = {}
        if not topics:
            return []
        qs = {f"t{i}": {"type": "noul", "instructions": question(t)} for i, t in enumerate(topics)}
        yield {"type": "ask", "key": "denied_topics", "q": f"{len(qs)} topic(s)", "label": "denied topics"}
        t0 = time.monotonic()
        a, _ = ask(frame(view, limit, "prompt" if boundary == "prompt" else "content"), qs)
        findings = []
        for i, t in enumerate(topics):
            p = a[f"t{i}"]["noul"]
            self.scores[t["name"]] = p
            if p >= t.get("threshold", self.threshold):
                findings.append({"id": "topic." + "".join(c if c.isalnum() else "_" for c in t["name"].lower()),
                                 "category": "denied_topic", "sub_type": t["name"], "severity": "high",
                                 "title": f"Denied topic: {t['name']}", "detail": f"model: p={p:.2f}",
                                 "evidence": "", "source": "model", "score": p, "action": t.get("action", "block")})
        yield {"type": "answer", "key": "denied_topics", "q": f"{len(qs)} topic(s)", "label": "denied topics",
               "answer": {k: round(v, 3) for k, v in self.scores.items()}, "ms": round((time.monotonic() - t0) * 1000)}
        return findings
