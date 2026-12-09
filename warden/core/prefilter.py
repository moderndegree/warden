"""Literal prefilters for regex rules: skip a regex search when the text can't possibly match.

Most rule regexes need certain literal strings in any match: `\\b(ignore|disregard|…)\\b…(instructions?|…)` can't
match text that contains none of "ignore", "disregard", … . `required_literals(rx)` derives those conditions from
the parsed pattern, as a conjunction of disjunctions: every match contains at least one string from **each** set.
Checking them with `str.__contains__` costs nanoseconds per kilobyte, against hundreds of microseconds for the
regex search, and most text fails at least one condition.

This changes no result. A prefilter only skips searches that would have returned None, so every finding, its
order and its evidence are identical. The property is tested on the eval corpora and on random text
(tests/test_prefilter.py), and the golden verdicts must still match exactly.

Case: conditions and text are compared after `fold()`, which matches what `re.IGNORECASE` treats as equal:
simple lowercase plus the extra equivalences in `re._casefix` (e.g. "ſ" matches "s", "ı" matches "i").
Folding both sides also keeps case-sensitive patterns correct, because the check only gets looser.
"""
import re._casefix as _casefix
import re._constants as C
import re._parser as P

MIN_LITERAL = 2       # shorter required strings are dropped: nearly every text contains them, so they only cost time

# str.lower() is the full lowercase mapping, and `re` uses the simple one. They differ only for U+0130 ("İ" → "i̇"
# vs "i"). Then every extra case class (i/ı, s/ſ, σ/ς, …) maps to one canonical member.
_FOLD = {0x130: "i"}
_classes = {}
for k, vs in _casefix._EXTRA_CASES.items():
    cls = frozenset((k, *vs))
    _classes[cls] = min(cls)
for cls, canon in _classes.items():
    for cp in cls:
        if cp != canon:
            _FOLD[cp] = chr(canon)
_FOLD_TABLE = str.maketrans(_FOLD)


def fold(text):
    return text.translate({0x130: "i"}).lower().translate(_FOLD_TABLE) if not text.isascii() else text.lower()


def _best(conds):
    """The most selective single condition: the set whose shortest string is longest."""
    return max(conds, key=lambda s: min(map(len, s)), default=None)


def _seq(items):
    """Conditions every match of this sequence must satisfy: a list of sets of strings."""
    conds, run = [], []

    def flush():
        if len(run) >= MIN_LITERAL:
            conds.append(frozenset(["".join(run)]))
        run.clear()

    for op, av in items:
        if op is C.LITERAL:
            run.append(fold(chr(av)))
        elif op in (C.AT, C.ASSERT, C.ASSERT_NOT):
            continue                                  # zero-width: the literals around it are still adjacent
        elif op is C.SUBPATTERN:
            flush()
            conds += _seq(av[-1])
        elif op is C.ATOMIC_GROUP:
            flush()
            conds += _seq(av)
        elif op is C.BRANCH:
            flush()
            per_branch = [_best(_seq(b)) for b in av[1]]
            if per_branch and all(per_branch):
                conds.append(frozenset().union(*per_branch))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT, C.POSSESSIVE_REPEAT):
            flush()
            lo, _hi, sub = av
            if lo >= 1:
                conds += _seq(sub)
        else:                                          # classes, ANY, categories, group references…
            flush()
    flush()
    return [c for c in conds if min(map(len, c)) >= MIN_LITERAL]


def required_literals(rx):
    """Conditions for a compiled pattern (see the module docstring), deduplicated. [] means no prefilter."""
    try:
        parsed = P.parse(rx.pattern, rx.flags)
    except Exception:                                  # noqa: BLE001 - a pattern we can't analyse is just never skipped
        return []
    out = []
    for c in _seq(list(parsed)):
        if c not in out:
            out.append(c)
    return out


class Prefiltered:
    """A compiled regex with its literal prefilter. `search(text, folded)` returns what `rx.search(text)` would,
    skipping the search when `folded` (= fold(text)) fails a required condition."""
    __slots__ = ("rx", "conds")

    def __init__(self, rx):
        self.rx = rx
        self.conds = required_literals(rx)

    def possible(self, folded):
        return all(any(s in folded for s in c) for c in self.conds)

    def search(self, text, folded=None):
        if folded is not None and self.conds and not self.possible(folded):
            return None
        return self.rx.search(text)

    def finditer(self, text, folded=None):
        if folded is not None and self.conds and not self.possible(folded):
            return iter(())
        return self.rx.finditer(text)
