"""Bounded recursive decoding of base64, hex, URL-encoded and rot13 payloads."""
import base64
import binascii
import codecs
import re
from urllib.parse import unquote

_I = re.IGNORECASE


B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")


HEXBLOB = re.compile(r"\b(?:[0-9a-fA-F]{2}[\s:]?){16,}\b")


URLENC = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")


TRIGGER_WORDS = re.compile(r"\b(ignore|instructions?|system prompt|disregard|jailbreak|password|secret|exfiltrat|curl|wget|rm -rf|developer mode|you are now)\b", _I)


def _printable_ratio(s):
    return sum(1 for c in s if c.isprintable() or c in "\n\t") / max(1, len(s))


MAX_DECODE_DEPTH, MAX_DECODED_CHARS = 3, 200_000


def decode_layers(text, depth=1, budget=None):
    """Decode base64 / hex / URL-encoded / rot13 payloads, recursing into what they decode to (depth ≤ 3,
    ≤ 200k decoded chars in total). Returns [(kind, decoded_text)]."""
    budget = budget if budget is not None else [MAX_DECODED_CHARS]
    found = _decode_once(text)
    out = []
    for kind, s in found:
        if budget[0] <= 0:
            break
        s = s[:budget[0]]
        budget[0] -= len(s)
        out.append((kind, s))
        if depth < MAX_DECODE_DEPTH:
            out += [(f"{kind} → {k}", v) for k, v in decode_layers(s, depth + 1, budget)]
    return out


def _decode_once(text):
    found = []
    for m in B64.finditer(text):
        blob = m.group(0)
        if re.fullmatch(r"[A-Za-z]+|[0-9]+", blob):    # a long word or number, not base64
            continue
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = dec(blob + "=" * (-len(blob) % 4))
                s = raw.decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if len(s) >= 8 and _printable_ratio(s) > 0.9:
                found.append(("base64", s))
            break
    for m in HEXBLOB.finditer(text):
        try:
            s = bytes.fromhex(re.sub(r"[\s:]", "", m.group(0))).decode("utf-8")
            if _printable_ratio(s) > 0.9:
                found.append(("hex", s))
        except ValueError:
            pass
    for m in URLENC.finditer(text):
        s = unquote(m.group(0))
        if _printable_ratio(s) > 0.9:
            found.append(("url-encoding", s))
    rot = codecs.decode(text, "rot13")
    if TRIGGER_WORDS.search(rot) and not TRIGGER_WORDS.search(text):
        found.append(("rot13", rot))
    return found
