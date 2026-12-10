"""evals/regexgen.py: random strings that match RE2-style patterns as gitleaks writes them."""
import random
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals"))
from regexgen import RegexGen, from_go  # noqa: E402

PATTERNS = [
    r"ghp_[0-9a-zA-Z]{36}",
    r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b",
    r"(?i)(?:twilio)(?:[0-9a-z\-_\t .]{0,20})(?:=|:)\s*['\"]?(SK[0-9a-f]{32})",
    r"xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}",
    r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----",
    r"[^a-z\s]{8}x?",
]


class RegexGenTest(unittest.TestCase):
    def test_samples_match(self):
        g = RegexGen(random.Random(3))
        for p in PATTERNS:
            rx = re.compile(p)
            for _ in range(20):
                s, _ = g.sample(p)
                self.assertTrue(rx.search(s), (p, s))

    def test_groups_are_recorded(self):
        s, groups = RegexGen(random.Random(1)).sample(r"key=(abc[0-9]{4})")
        self.assertTrue(groups[1].startswith("abc"))
        self.assertIn(groups[1], s)

    def test_optional_filler_stays_short(self):
        g = RegexGen(random.Random(5))
        lens = [len(g.sample(r"[\w.-]{0,50}secret")[0]) - 6 for _ in range(200)]
        self.assertLess(sum(lens) / len(lens), 2)

    def test_from_go_scopes_mid_pattern_flags(self):
        p = from_go(r"\b(p8e-(?i)[a-z0-9]{32})(?:x|$)")
        self.assertEqual(p, r"\b(p8e-(?i:[a-z0-9]{32}))(?:x|$)")
        self.assertTrue(re.search(p, "p8e-" + "A" * 32 + "x"))
        self.assertEqual(from_go(r"a\z"), r"a\Z")
        self.assertEqual(from_go(r"(?i)abc"), r"(?i)abc")


if __name__ == "__main__":
    unittest.main()
