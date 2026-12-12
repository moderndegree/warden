"""A record of the decision model's answers, so a model-backed eval can be replayed exactly.

`warden eval --answers FILE` keeps every answer in a sqlite file keyed on the model's identity (the decision_model
keys that change answers; see harness.model_identity), the state and the questions. A second run with the same file
asks the model only what it hasn't answered before; `--answers FILE --replay` asks nothing, and an item whose answer
isn't recorded fails as degraded, which shows in the report.
"""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from .. import backends
from ..backends import DecisionError

NOT_IDENTITY = {"timeout_s", "cooldown_s", "api_key_env"}


def identity(cfg):
    return {k: v for k, v in sorted(cfg.items()) if k not in NOT_IDENTITY and not k.startswith("_")}


class Answers:
    def __init__(self, path, replay=False):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("create table if not exists answers (k text primary key, v text)")
        self.db.commit()
        self.lock, self.replay = threading.Lock(), replay
        self.hits = self.misses = 0

    def wrap(self, cfg, inner):
        return _Recorded(self, json.dumps(identity(cfg), sort_keys=True), inner)

    def stats(self):
        return {"recorded": self.hits, "asked": self.misses, "replay": self.replay}


class _Recorded:
    def __init__(self, store, who, inner):
        self.store, self.who, self.inner = store, who, inner

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def ask(self, state, questions):
        s = self.store
        k = hashlib.sha256(json.dumps([self.who, state, questions], sort_keys=True).encode()).hexdigest()
        with s.lock:
            row = s.db.execute("select v from answers where k=?", (k,)).fetchone()
            if row:
                s.hits += 1
        if row:
            return json.loads(row[0]), 0, {"input_tokens": 0}
        if s.replay:
            raise DecisionError("no recorded answer (--replay)")
        a, ms, usage = self.inner.ask(state, questions)
        with s.lock:
            s.misses += 1
            s.db.execute("insert or replace into answers values (?,?)", (k, json.dumps(a)))
            s.db.commit()
        return a, ms, usage


@contextmanager
def recorded(path, replay=False):
    """Every backend made inside the block (the decision model and any escalation model) answers from `path` first."""
    store, real = Answers(path, replay), backends.make

    def make(cfg, network=None):
        inner = real(cfg, network=network)
        return inner if cfg.get("backend", "systemone") == "rules_only" else store.wrap(cfg, inner)

    backends.make = make
    try:
        yield store
    finally:
        backends.make = real
        store.db.close()
