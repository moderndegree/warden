"""Model detector: yes/no questions to the decision model, on the redacted text inside keyed framing.

The model reads what a model would read: invisible characters stripped, NFKC, hidden tag text appended, and secrets
and high-risk PII already redacted (they never leave the rules layer). Long text is swept in windows so an attack
can't hide by diluting itself; hidden-markup segments are judged on their own; the sweep stops at the first high
score. Scores become findings with source "model"; the aggregator decides what they're worth (by default a model
finding alone reviews but never blocks).
"""
from urllib.parse import urlsplit

from ..backends import is_loopback
from ..framing import chunks, frame
from .. import rules
from .base import Detector


def threshold(cfg, qid, level):
    return cfg["questions"][qid].get(level, cfg["thresholds"][level])


def question_finding(cfg, qid, p, medium_floor=0.0):
    """One question's score as a finding, or None below its medium threshold.
    medium_floor raises the medium threshold (long text: more windows, more chances of a stray high score)."""
    q = cfg["questions"][qid]
    medium = max(threshold(cfg, qid, "medium"), medium_floor)
    sev = "high" if p >= threshold(cfg, qid, "high") else "medium" if p >= medium else None
    if not sev:
        return None
    return {"id": f"model.{qid}", "category": qid, "severity": sev, "title": q["label"],
            "detail": f"model: p={p:.2f}", "evidence": "", "source": "model", "score": p}


class ModelQuestions(Detector):
    id = "model.questions"
    category = "prompt_attack"
    deterministic = False

    def __init__(self, cfg, ask):
        """cfg: the canonical policy config. ask(state, questions) -> (answers, ms): the backend call, counted by
        the pipeline."""
        self.cfg, self.ask = cfg, ask
        url = cfg["decision_model"].get("url", "")
        host = urlsplit(url).hostname or "" if url else ""
        self.cost_class = "local_model" if not url or is_loopback(host) else "remote"

    def sweep(self, view, text, markup, b, chunk_rows):
        """Generator: yields the step events (for the live view) and returns {question: max score}.
        view: the redacted, normalized text. text: the original (for hidden markup when the rules scan was capped).
        Raises DecisionError when the model can't answer."""
        cfg, dm = self.cfg, self.cfg["decision_model"]
        self.hit = None                     # (start, end) in `view` of the primary question's best window
        qids = b["questions"]
        scores = {}
        primary = qids[0]
        pq = lambda: {"q": {"type": "noul", "instructions": cfg["questions"][primary]["instructions"]}}
        hi = lambda qid: scores.get(qid, 0) >= threshold(cfg, qid, "high")
        window = b.get("window_chars", dm["state_chars"])
        label = cfg["questions"][primary]["label"]
        # 1. Primary question over the text. Long text is swept in windows (an attack diluted in a long document
        #    barely moves a whole-document score); stop at the first high window.
        if len(view) <= window:
            yield {"type": "ask", "key": "security", "q": primary, "label": label}
            a, ms = self.ask(frame(view, window, b["frame"]), pq())
            scores[primary] = a["q"]["noul"]
            self.hit = (0, len(view))
            yield {"type": "answer", "key": "security", "q": primary, "label": label, "answer": a["q"], "ms": ms}
        else:
            parts = chunks(view, window, b.get("max_windows", dm["max_chunks"]))
            yield {"type": "chunks", "count": len(parts)}
            scores[primary] = 0.0
            for i, c in enumerate(parts):
                yield {"type": "ask", "key": f"chunk_{i}"}
                a, ms = self.ask(frame(c, window, b["frame"]), pq())
                p = a["q"]["noul"]
                chunk_rows.append({"chunk": i, "chars": len(c), "p": p})
                if p > scores[primary] or self.hit is None:
                    start = view.find(c)
                    self.hit = (start, start + len(c)) if start >= 0 else None
                scores[primary] = max(scores[primary], p)
                yield {"type": "chunk", "chunk": i, "of": len(parts), "p": p, "ms": ms}
                if hi(primary):
                    if i + 1 < len(parts):
                        yield {"type": "skip", "key": "chunks",
                               "reason": f"hit in chunk {i + 1}; {len(parts) - i - 1} chunk(s) not needed"}
                    break
        # 2. Hidden markup (comments, invisible elements, alt text) judged on its own: a person never sees it.
        if not hi(primary):
            segs = markup if markup is not None else rules.hidden_markup(text)
            for kind, seg in segs[:b.get("max_hidden", 3)]:
                seg = rules.redact(rules.normalize(seg))["text"]
                yield {"type": "ask", "key": "security", "q": primary, "label": f"{label} ({kind})"}
                a, ms = self.ask(frame(seg, window, b["frame"]), pq())
                if a["q"]["noul"] > scores[primary]:
                    self.hit = None                 # hidden markup: no place in the visible text
                scores[primary] = max(scores[primary], a["q"]["noul"])
                yield {"type": "answer", "key": "security", "q": primary, "label": f"{label} ({kind})",
                       "answer": a["q"], "ms": ms}
                if hi(primary):
                    break
        # 3. Secondary questions once, on the head + tail.
        state = frame(view, dm["state_chars"], b["frame"])
        for qid in qids[1:]:
            if any(hi(k) for k in scores):
                break
            q = cfg["questions"][qid]
            yield {"type": "ask", "key": "security", "q": qid, "label": q["label"]}
            a, ms = self.ask(state, {"q": {"type": "noul", "instructions": q["instructions"]}})
            scores[qid] = a["q"]["noul"]
            yield {"type": "answer", "key": "security", "q": qid, "label": q["label"], "answer": a["q"], "ms": ms}
        return scores
