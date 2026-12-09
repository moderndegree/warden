"""Labelled examples from the test bed ("was this verdict right?"), stored locally as JSONL.

Off unless `feedback_path` is set in guard.json (the packaged default leaves it null). It stores the **raw text**:
that's what makes a label usable as an eval case, and why it's opt-in. The file is created 0600 in a 0700
directory and never leaves this machine. Delete it any time.
"""
import json
import time
from .files import append_private
from pathlib import Path

from . import __version__, config


class Disabled(ValueError):
    pass


def path():
    """The feedback file, or None when feedback is off."""
    p = config.load("guard.json").get("feedback_path")
    return Path(p).expanduser() if p else None


def append(boundary, text, got, expected, score=None, finding_ids=(), note=""):
    if expected not in ("allow", "review", "block"):
        raise ValueError("expected must be allow, review or block")
    p = path()
    if p is None:
        raise Disabled("feedback is off: set feedback_path in guard.json to save labelled examples (stores the text)")
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "warden": __version__, "boundary": boundary, "text": text,
           "got": got, "expected": expected, "correct": got == expected, "score": score,
           "findings": list(finding_ids), "note": note[:500]}
    append_private(p, json.dumps(rec) + "\n")   # ASCII escapes: lone surrogates and U+2028 survive the round trip
    return rec


def load():
    p = path()
    if p is None or not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").split("\n") if l.strip()]  # not splitlines(): U+2028 etc. live inside JSON strings


def stats():
    rows = load()
    p = path()
    return {"enabled": p is not None, "path": str(p) if p else None, "total": len(rows), "correct": sum(r["correct"] for r in rows),
            "by_boundary": {b: sum(r["boundary"] == b for r in rows) for b in ("prompt", "content", "outbound", "output", "tool_call")}}
