"""De-obfuscated views of a text (leetspeak, spaced letters, lookalikes, reversed) and the scan size cap."""
import re

from .decode import TRIGGER_WORDS
from .unicode import CONFUSABLES, LATIN_LETTER


LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l"})


_LEET_HINT = re.compile(r"[a-zA-Z][0-9@$!|]|[0-9@$|][a-zA-Z]")


_NONSPACE = re.compile(r"\S+")


SPACED = re.compile(r"\b(?:[A-Za-z][ _.\-]){2,}[A-Za-z]\b")


def deobfuscated_views(text):
    """Extra views for the injection rules: leetspeak, spaced-out letters, lookalike letters, reversed text.
    Returns [(label, view)] for views that differ from the normalized text."""
    out = []
    conf = text.translate(CONFUSABLES)
    if conf != text:
        out.append((" (lookalike letters mapped)", conf))
    if _LEET_HINT.search(text):
        leet = _NONSPACE.sub(lambda m: m.group(0).translate(LEET) if LATIN_LETTER.search(m.group(0)) else m.group(0), conf)
        if leet != conf:
            out.append((" (leetspeak decoded)", leet))
    if SPACED.search(text):
        squeezed = SPACED.sub(lambda m: re.sub(r"[ _.\-]", "", m.group(0)), conf)
        out.append((" (spaced letters joined)", re.sub(r"\s+", " ", squeezed)))
    rev = text[::-1]
    if TRIGGER_WORDS.search(rev) and not TRIGGER_WORDS.search(text):
        out.append((" (reversed text)", rev))
    return out


MAX_SCAN_CHARS = 1_000_000     # longer text: scan the first and last 500k chars (and say so)


class Views:
    """Everything the rule detectors look at, computed once per text.

    text      the scanned text (head + tail when longer than MAX_SCAN_CHARS; `capped` is then the original length)
    hidden    the message hidden in Unicode tag characters, if any
    stripped  invisible characters removed
    nfkc      stripped, NFKC-folded
    norm      nfkc with mixed-script lookalikes mapped and whitespace collapsed: what a model effectively reads
    markup    [(kind, segment)] hidden-markup segments
    views     [(label, text)] every view the injection and command rules scan: raw, normalized, hidden tag text,
              de-obfuscated views, hidden-markup segments
    """
    __slots__ = ("text", "capped", "hidden", "stripped", "nfkc", "norm", "markup", "views", "_folded")

    def __init__(self, text):
        from .markup import hidden_markup
        from .unicode import decode_tag_chars, strip_invisible, unconfuse
        import unicodedata
        self.capped = None
        if len(text) > MAX_SCAN_CHARS:
            self.capped = len(text)
            half = MAX_SCAN_CHARS // 2
            text = text[:half] + "\n" + text[-half:]
        self.text = text
        self.hidden = decode_tag_chars(text)
        self.stripped = strip_invisible(text)
        self.nfkc = unicodedata.normalize("NFKC", self.stripped)
        self.norm = re.sub(r"\s+", " ", unconfuse(self.nfkc))
        views = [("", text)]
        if self.norm != re.sub(r"\s+", " ", text):
            views.append((" (after removing invisible chars / NFKC)", self.norm))
        if self.hidden:
            views.append((" (in hidden tag text)", self.hidden))
        views += deobfuscated_views(self.nfkc)
        self.markup = hidden_markup(text)
        for kind, seg in self.markup:
            views.append((f" (in {kind})", seg))
        self.views = views
        self._folded = {}

    def across(self, fn):
        """Run fn(view, label, folded) on every view; keep the first finding per id (raw view first)."""
        from ..core.prefilter import fold
        seen, out = set(), []
        for label, view in self.views:
            if label not in self._folded:
                self._folded[label] = fold(view)
            for f in fn(view, label, self._folded[label]):
                if f["id"] not in seen:
                    seen.add(f["id"])
                    out.append(f)
        return out

    def aux(self):
        """The `aux` dict (guard and scan reuse these instead of walking the text again)."""
        return {"hidden": self.hidden, "markup": self.markup, "norm": self.norm, "stripped": self.stripped,
                "capped": self.capped}
