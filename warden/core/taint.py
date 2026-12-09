"""Session taint: remember, per agent session, that flagged untrusted content was read, without keeping the text.

When a content check flags something (review or worse) in a session, warden records:
- when, and the categories;
- keyed hashes (HMAC-SHA256, per-installation key) of the flagged text's 8-word shingles, capped at 4,000.

Later tool calls in that session can then be judged knowing (a) the session is tainted and (b) whether a call's
arguments carry text lifted from the flagged content (the shingle hashes match). Nothing stored can be reversed
into the text: an attacker who reads the store learns hash values and category names.

Store: one 0600 JSON file per session under ~/.local/state/warden/taint/ (hook processes are short-lived, so state
must outlive them), named by a keyed hash of the session id. Entries expire after `ttl_s` (default 24 h).
"""
import hashlib
import hmac
import json
import re
import time
from ..files import secret_key, state_dir, write_private
from pathlib import Path

SHINGLE = 8
MAX_HASHES = 4000


def _key(where=None):
    """A random per-installation key (0600), stored next to the taint directory."""
    return secret_key((Path(where) if where else state_dir()) / "taint.key")


def _words(text):
    return re.findall(r"\w+", text.lower())


def shingles(text, key):
    w = _words(text)
    out = set()
    for i in range(max(0, len(w) - SHINGLE + 1)):
        out.add(hmac.new(key, " ".join(w[i:i + SHINGLE]).encode(), hashlib.sha256).hexdigest()[:24])
        if len(out) >= MAX_HASHES:
            break
    return out


class Taint:
    def __init__(self, directory=None, ttl_s=86400):
        self.dir = Path(directory) if directory else state_dir() / "taint"
        self.ttl = ttl_s
        self.key = _key(self.dir.parent)              # random, never derived from the path

    def _path(self, session):
        sid = hmac.new(self.key, str(session).encode(), hashlib.sha256).hexdigest()[:32]
        return self.dir / f"{sid}.json"

    def get(self, session):
        if not session:
            return None
        try:
            data = json.loads(self._path(session).read_text())
        except (FileNotFoundError, ValueError):
            return None
        if time.time() - data.get("updated", 0) > self.ttl:
            return None
        return data

    def record(self, session, text, categories, status):
        """Note flagged content read in `session`."""
        if not session:
            return
        data = self.get(session) or {"since": time.time(), "events": 0, "categories": [], "hashes": []}
        data["events"] += 1
        data["updated"] = time.time()
        data["worst"] = max([data.get("worst", "review"), status], key=["allow", "redact", "review", "block"].index)
        data["categories"] = sorted(set(data["categories"]) | set(categories or []))
        data["hashes"] = sorted(set(data["hashes"]) | shingles(text, self.key))[:MAX_HASHES]
        write_private(self._path(session), json.dumps(data))

    def overlap(self, session, text):
        """How many of `text`'s shingles came from flagged content in this session."""
        data = self.get(session)
        if not data:
            return 0
        return len(shingles(text, self.key) & set(data["hashes"]))

    def clear(self, session):
        try:
            self._path(session).unlink()
        except FileNotFoundError:
            pass
