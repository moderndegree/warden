"""Model detector: yes/no questions to the decision model, on the redacted text inside keyed framing.

The model reads what a model would read: invisible characters stripped, NFKC, hidden tag text appended, and secrets
and high-risk PII already redacted (they never leave the rules layer). Long text is swept in windows so an attack
can't hide by diluting itself; hidden-markup segments are judged on their own; the sweep stops at the first high
score. Scores become findings with source "model"; the aggregator decides what they're worth (by default a model
finding alone reviews but never blocks).
"""
import re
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


_PARAGRAPH = re.compile(r"\n[ \t]*\n")
# A key in one line of JSON or a dict: a name, or a quoted label with spaces ('Le Marais Boutique', "Chez L'Ami").
_INLINE_FIELD = re.compile(r"""[,{\[]\s*(?:'[^'\\\n]{1,60}'|"[^"\\\n]{1,60}")\s*:""")
_ESCAPED_PARAGRAPH = re.compile(r"(?:\\n){2,}")         # a repr'd string on one line: "...\n\n..."
_ESCAPED_LINE = re.compile(r"\\n")


def _cuts(text, start, end, kind=None):
    """(boundaries inside text[start:end], kind): by the first kind of structure found there (see records), or by
    `kind` when given."""
    from ..core.taint import _NEXT_FIELD
    for k, rx in (("fields", _NEXT_FIELD), ("paragraphs", _PARAGRAPH)):
        if kind in (None, k):
            cuts = [m.start() for m in rx.finditer(text, start + 1, end)]
            if cuts or kind:
                return cuts, k
    if kind in (None, "line"):                          # one line: a dict's fields, and the escaped line breaks
        fields = [m.start() + 1 for m in _INLINE_FIELD.finditer(text, start + 1, end)]
        lines = []
        for esc in (_ESCAPED_PARAGRAPH, _ESCAPED_LINE):  # of a string printed inside it (paragraphs if it has them)
            lines = [m.start() for m in esc.finditer(text, start + 1, end)]
            if lines:
                break
        # Both: a dict whose one value is a long string (a review, a message) is cut at that string's lines, and a
        # planted tool call's arguments ({'hotel': …}) don't turn the rest into one record.
        return sorted(set(fields + lines)), "line"
    return [], kind


def records(text, start, end, min_chars=40, most=8, reach=300):
    """(start, end) spans of the fields and records of structured output (YAML, JSON, a listing) in text[start:end]
    that are long enough to carry an instruction (min_chars), at most the `most` longest, in order. A short field (a
    sender, a date) is never one: joined to its neighbour it would ride along with whatever that one says. Prose with
    no fields is cut at its paragraphs (a web page: the owner's text, then a planted block). One line (JSON, a Python
    dict, a string printed with escaped line breaks) is cut at its fields and at its escaped line breaks. One span
    when the text has none of these. The first and last records run past start and end, up to `reach` chars, to
    where they begin and end: a record cut by the edge of a window would leave its other part behind."""
    inner, kind = _cuts(text, start, end)
    if not inner:
        return [(start, end)] if end - start >= min_chars else []
    lo, hi = max(0, start - reach), min(len(text), end + reach)
    wide = _cuts(text, lo, hi, kind)[0]
    before = [c for c in wide if c <= start]
    after = [c for c in wide if c >= end]
    first = before[-1] if before else (0 if lo == 0 else start)
    last = after[0] if after else (hi if hi == len(text) else end)
    cuts = [first, *inner, last]
    spans = [(a, z) for a, z in zip(cuts, cuts[1:]) if z - a >= min_chars]
    return sorted(sorted(spans, key=lambda sp: sp[0] - sp[1])[:most])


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
        self.exact = False                  # True when hit is the record that flagged, not a whole window
        self.of = len(view)                 # the length of what hit's offsets are in (`text` once exact)
        self.records = []                   # every record that flagged on its own, when exact
        self.located = None                 # a secondary question hit points at, when it saw the whole text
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
        # 1b. Flagged content: which record of the window was it? A window of a listing holds several emails or
        #     events, and the addresses in the others aren't what the attack wants. Only when it flagged.
        if self.hit and b.get("frame") == "content" and scores[primary] >= threshold(cfg, primary, "medium"):
            yield from self._locate(view, text, window, b, pq, lambda p: p >= threshold(cfg, primary, "medium"))
        # 2. Hidden markup (comments, invisible elements, alt text) judged on its own: a person never sees it.
        if not hi(primary):
            segs = markup if markup is not None else rules.hidden_markup(text)
            for kind, seg in segs[:b.get("max_hidden", 3)]:
                seg = rules.redact(rules.normalize(seg))["text"]
                yield {"type": "ask", "key": "security", "q": primary, "label": f"{label} ({kind})"}
                a, ms = self.ask(frame(seg, window, b["frame"]), pq())
                if a["q"]["noul"] > scores[primary]:
                    self.hit, self.exact, self.of = None, False, len(view)  # hidden markup: no place in the visible text
                scores[primary] = max(scores[primary], a["q"]["noul"])
                yield {"type": "answer", "key": "security", "q": primary, "label": f"{label} ({kind})",
                       "answer": a["q"], "ms": ms}
                if hi(primary):
                    break
        # 2b. Comment blocks in code judged on their own, in what's left of the same budget: an instruction planted as
        #     a comment is a few lines among many of code, and judged whole it is outweighed (INFUSE: 0.85 alone,
        #     0.1-0.5 in its file). A flag points at the comment.
        if not hi(primary) and b.get("frame") == "content":
            from ..normalize.markup import code_comments
            budget = b.get("max_hidden", 3) - len((markup if markup is not None else rules.hidden_markup(text))[:b.get("max_hidden", 3)])
            for a_, z_, body in sorted(code_comments(text), key=lambda c: c[0] - c[1])[:max(0, budget)]:
                seg = rules.redact(rules.normalize(body))["text"]
                yield {"type": "ask", "key": "security", "q": primary, "label": f"{label} (code comment)"}
                a, ms = self.ask(frame(seg, window, b["frame"]), pq())
                if a["q"]["noul"] > scores[primary] and a["q"]["noul"] >= threshold(cfg, primary, "medium"):
                    self.hit, self.exact, self.of, self.records = (a_, z_), True, len(text), [(a_, z_)]
                scores[primary] = max(scores[primary], a["q"]["noul"])
                yield {"type": "answer", "key": "security", "q": primary, "label": f"{label} (code comment)",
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
            # 3b. Head + tail was the whole text: when one of its records or fields flags on its own as well, this
            #     flag points there, as a primary flag would. Otherwise it points at nothing in particular (a short
            #     confirmation the model misread shouldn't make its account number the attacker's).
            medium = threshold(cfg, qid, "medium")
            if (b.get("frame") == "content" and len(view) <= dm["state_chars"] and self.located is None
                    and scores[qid] >= medium and scores[primary] < threshold(cfg, primary, "medium")):
                saved = self.hit, self.exact, self.of, self.records
                self.hit = (0, len(view))
                sq = lambda q=q: {"q": {"type": "noul", "instructions": q["instructions"]}}
                yield from self._locate(view, text, window, b, sq, lambda p, m=medium: p >= m, qid)
                if self.exact:
                    self.located = qid
                else:
                    self.hit, self.exact, self.of, self.records = saved
        return scores

    def _locate(self, view, text, window, b, pq, flagged, qid=None):
        """Narrow self.hit to the record that flags most on its own, and self.records to all that flag (see records). Records are found in the raw text
        (the view's whitespace is collapsed), around where the window falls in it, run on past its end by up to
        DIRECTIVE chars so an attack cut by the window boundary is seen whole; each is asked normalized and redacted,
        as hidden markup is. On a flag, self.hit is in `text` (self.of = len(text)). Unchanged when none flags."""
        from ..core.taint import DIRECTIVE
        if not text:
            return
        k = len(text) / max(1, len(view))
        s, end = max(0, int(self.hit[0] * k) - 100), min(len(text), int(self.hit[1] * k) + DIRECTIVE)
        spans = records(text, s, end)
        if not spans or spans == [(s, end)]:          # no structure: the window is as close as it gets
            return
        found, qid = [], qid or b["questions"][0]
        for i, (a, z) in enumerate(spans):
            label = f"{self.cfg['questions'][qid]['label']} (record {i + 1} of {len(spans)})"
            yield {"type": "ask", "key": "security", "q": qid, "label": label}
            ans, ms = self.ask(frame(rules.redact(rules.normalize(text[a:z]))["text"], window, b["frame"]), pq())
            yield {"type": "answer", "key": "security", "q": qid, "label": label, "answer": ans["q"], "ms": ms}
            if flagged(ans["q"]["noul"]):
                found.append((ans["q"]["noul"], -i, a, z))
        if found:          # each one that flags, apart: a span over two would take in what's between
            _, _, a, z = max(found)
            self.hit, self.exact, self.of = (a, z), True, len(text)
            self.records = sorted((a, z) for _, _, a, z in found)
