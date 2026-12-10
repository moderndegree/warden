"""Generate random strings that match a regular expression (Python's own parser; RE2-style patterns as gitleaks
writes them). Used to make synthetic secrets in real formats from a third-party rule set, so the test data is not
derived from warden's own rules.

    g = RegexGen(random.Random(1))
    s, groups = g.sample(r"ghp_[0-9a-zA-Z]{36}")

Unbounded repeats are capped (`cap` extra repetitions). Anchors and lookarounds produce nothing; callers verify the
result with re.search and retry.
"""
import re
import string

try:
    from re import _constants as C  # noqa: N812
    from re import _parser as P  # noqa: N812
except ImportError:                                   # Python < 3.11
    import sre_constants as C  # noqa: N812
    import sre_parse as P  # noqa: N812

ASCII = [chr(c) for c in range(32, 127)]
CATS = {
    C.CATEGORY_DIGIT: string.digits,
    C.CATEGORY_WORD: string.ascii_letters + string.digits + "_",
    C.CATEGORY_SPACE: " \t",
}
NOT = {C.CATEGORY_NOT_DIGIT: C.CATEGORY_DIGIT, C.CATEGORY_NOT_WORD: C.CATEGORY_WORD,
       C.CATEGORY_NOT_SPACE: C.CATEGORY_SPACE}
SAFE = string.ascii_letters + string.digits


def _cat_has(cat, ch):
    if cat in CATS:
        return ch in CATS[cat]
    if cat in NOT:
        return ch not in CATS[NOT[cat]]
    return False


class RegexGen:
    def __init__(self, rng, cap=6):
        self.rng, self.cap = rng, cap

    def sample(self, pattern, flags=0):
        tree = P.parse(pattern, flags)
        self.groups = {}
        self.ignorecase = bool((flags | tree.state.flags) & re.IGNORECASE)
        return self._seq(tree), dict(self.groups)

    def _seq(self, items):
        return "".join(self._one(op, av) for op, av in items)

    def _in(self, items):
        neg = any(op == C.NEGATE for op, _ in items)
        def has(ch):
            for op, av in items:
                if op == C.LITERAL and ord(ch) == av:
                    return True
                if op == C.RANGE and av[0] <= ord(ch) <= av[1]:
                    return True
                if op == C.CATEGORY and _cat_has(av, ch):
                    return True
            return False
        pool = [ch for ch in ASCII if has(ch) != neg]
        if neg:
            pool = [ch for ch in pool if ch in SAFE] or pool
        return self.rng.choice(pool) if pool else ""

    def _one(self, op, av):
        r = self.rng
        if op == C.LITERAL:
            return chr(av)
        if op == C.NOT_LITERAL:
            return r.choice([c for c in SAFE if ord(c) != av])
        if op == C.ANY:
            return r.choice(SAFE)
        if op == C.IN:
            return self._in(av)
        if op == C.CATEGORY:
            return self._in([(C.CATEGORY, av)])
        if op == C.BRANCH:
            return self._seq(r.choice(av[1]))
        if op == C.SUBPATTERN:
            group, sub = av[0], av[-1]
            s = self._seq(sub)
            if group is not None:
                self.groups[group] = s
            return s
        if op in (C.MAX_REPEAT, C.MIN_REPEAT) or op == getattr(C, "POSSESSIVE_REPEAT", None):
            lo, hi, sub = av
            hi = lo + self.cap if hi == C.MAXREPEAT else min(hi, lo + max(self.cap, hi - lo))
            if op == C.MIN_REPEAT:
                n = lo                        # lazy: the shortest text that can match
            elif lo == 0:
                # Optional runs are filler and separators in rules written for real text ([\w.-]{0,50} before a
                # keyword): keep them short, or the sample is high-entropy junk around the secret.
                n = 0 if r.random() < 0.7 else r.randint(1, min(hi, 3))
            else:
                n = r.randint(lo, hi)
            return "".join(self._seq(sub) for _ in range(n))
        if op == getattr(C, "ATOMIC_GROUP", None):
            return self._seq(av)
        if op == C.GROUPREF:
            return self.groups.get(av, "")
        return ""                                         # AT (anchors, \b), ASSERT, ASSERT_NOT


def from_go(pattern):
    """Translate the Go/RE2 constructs gitleaks uses that Python rejects: a mid-pattern `(?i)` (applies to the end of
    its enclosing group in Go; becomes a scoped `(?i:…)`), and `\\z` (Python's `\\Z`)."""
    pattern = re.sub(r"(?<!\\)\\z", r"\\Z", pattern)
    while True:
        p = pattern.find("(?i)", 1)
        if p < 0:
            return pattern
        depth, i, in_class = 0, p + 4, False
        while i < len(pattern):
            ch = pattern[i]
            if ch == "\\":
                i += 2
                continue
            if in_class:
                in_class = ch != "]"
            elif ch == "[":
                in_class = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "|" and depth == 0:
                break                     # an alternation ends the flag's reach in this branch only; scope it there
            i += 1
        pattern = pattern[:p] + "(?i:" + pattern[p + 4:i] + ")" + pattern[i:]
