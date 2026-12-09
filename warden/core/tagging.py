"""Selective evaluation (input tagging): evaluate only the parts of a text the caller marks.

A caller that builds a prompt from trusted parts (its own system prompt, templates) and untrusted parts (user input,
retrieved content) wraps the untrusted parts in tags carrying a per-request random suffix:

    You are a support bot. <warden-guard_k3J9x>{user input}</warden-guard_k3J9x>

and passes the suffix (context={"tag_suffix": "k3J9x"}). Only tagged text is evaluated; untagged text passes through
as is. The suffix is what makes this safe: the untrusted text can't close a tag whose suffix it doesn't know, so it
can't step outside its region. Rules: suffix 1–20 letters or digits; an opening tag that is never closed runs to the
end of the text (fail-safe: more gets evaluated, not less); with no tags in the text, the whole text is evaluated.
"""
import re
from . import InputError

TAG = "warden-guard"
SUFFIX = re.compile(r"^[A-Za-z0-9]{1,20}$")


def check_suffix(suffix):
    if not isinstance(suffix, str) or not SUFFIX.match(suffix):
        raise InputError("tag_suffix must be 1-20 letters or digits")


def select(text, suffix):
    """[(start, end, inner_start, inner_end)] for each tagged region (start/end include the tags)."""
    check_suffix(suffix)
    open_t, close_t = f"<{TAG}_{suffix}>", f"</{TAG}_{suffix}>"
    out, i = [], 0
    while True:
        s = text.find(open_t, i)
        if s < 0:
            break
        inner = s + len(open_t)
        e = text.find(close_t, inner)
        if e < 0:
            out.append((s, len(text), inner, len(text)))
            break
        out.append((s, e + len(close_t), inner, e))
        i = e + len(close_t)
    return out


def rebuild(text, regions, transform):
    """The text with tags removed and each tagged region's inner text passed through transform(inner)."""
    parts, last = [], 0
    for s, e, a, b in regions:
        parts.append(text[last:s])
        parts.append(transform(text[a:b]))
        last = e
    parts.append(text[last:])
    return "".join(parts)
