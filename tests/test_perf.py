"""ReDoS regression: every pathological input must scan in (roughly) linear time.
Each case is 50 KB; anything quadratic takes seconds here, linear takes well under 0.5 s."""
import base64
import os
import random
import time
import unittest

from warden import rules

N = 50_000
CASES = {
    "spaces": " " * N, "newlines": "\n" * N, "letters": "a" * N, "a-space": "a " * (N // 2), "dots": "a." * (N // 2),
    "a-dash": "a-" * (N // 2), "digits-space": "1 " * (N // 2), "span-open": '<span style="' * (N // 13),
    "comment-open": "<!--" * (N // 4), "img-open": "![" * (N // 2), "alt-open": 'alt="' * (N // 5),
    "tags": "<p hidden>" * (N // 10), "md-comment": "[//]: # (" * (N // 9), "ansi": "\x1b[" * (N // 2),
    "b64": base64.b64encode(random.Random(1).randbytes(N * 3 // 4)).decode(), "hex": "ab:" * (N // 3),
    "urlenc": "%41" * (N // 3), "email-ish": "a@" * (N // 2), "at-colon": "a:b@" * (N // 4),
    "conn": "postgres://" + "a:" * (N // 2), "env": "export A_SECRET=" * (N // 16), "curl": "curl " * (N // 5),
    "dd": "dd " * (N // 3), "md-img-url": "![a](http://x" * (N // 13), "inst": "<|im_start|>" * (N // 12),
    "instr": "what your previous " * (N // 19), "mixed-script": "аa" * (N // 2), "zw": "a\u200b" * (N // 2),
}


class Perf(unittest.TestCase):
    def test_no_quadratic_regex(self):
        slow = []
        for name, text in CASES.items():
            t0 = time.perf_counter()
            rules.scan(text)
            rules.redact(text)
            dt = time.perf_counter() - t0
            if dt > 1.0:
                slow.append(f"{name}: {dt:.2f}s")
        self.assertEqual(slow, [], "possible ReDoS: " + ", ".join(slow))

    def test_sensitive_entities_linear(self):
        """Every sensitive-information pattern, alone, on 50 KB adversarial inputs (worst measured: ~3 ms)."""
        from warden.detectors.sensitive import ENTITIES
        adv = ["a" * 50000, "1" * 50000, "1 " * 25000, "1-" * 25000, "aa:" * 16000, "routing " + "1 " * 25000,
               "account number " + " " * 50000, "driver's license " + "A-" * 25000, "license plate " + "A " * 25000,
               "age " * 12000, "+1 " * 16000, "http://" + "a" * 50000, "ab:" * 16000 + "::", "SWIFT " + "AAAA" * 12000]
        slow = []
        for e in ENTITIES:
            for s in adv:
                t0 = time.perf_counter()
                list(e.rx.finditer(s))
                if time.perf_counter() - t0 > 0.25:
                    slow.append(e.type)
        self.assertEqual(slow, [])

    def test_secret_formats_linear_on_their_keywords(self):
        """gitleaks patterns are written for Go's linear-time engine; each kept one, on runs of its own keywords."""
        from warden.detectors.sensitive import ENTITIES, SecretFormat
        slow = []
        for e in ENTITIES:
            if not isinstance(e, SecretFormat):
                continue
            for k in e.keywords[:4]:
                n = 50000 // (len(k) + 1)
                for s in ((k + " ") * n, (k + "=") * n, k + "=" + "a" * 50000, k + "\n" + "a\n" * 25000):
                    t0 = time.perf_counter()
                    list(e.rx.finditer(s))
                    if time.perf_counter() - t0 > 0.25 * float(os.environ.get("WARDEN_PERF_FACTOR", "1")):
                        slow.append(e.title)
        self.assertEqual(slow, [])


# Rules-only latency budgets. Measured on one core of a recent desktop CPU: 1 KB p95 2.1 ms, 10 KB p95 15.7 ms.
# The budgets leave ~2.5x headroom. Slower machines and CI
# runners scale them with WARDEN_PERF_FACTOR (e.g. 3 on shared runners).
BUDGET_MS = {1_000: 5.0, 10_000: 40.0}
WORDS = ("the system will show a message when you run the tool and the user can review the output before it is sent "
         "to the server please note that this page describes how to configure your account and update the settings "
         "<p>see <a href=\"https://example.com/docs?id=4\">docs</a></p> ![diagram of the network](https://cdn.example.com/a.png?w=640) "
         "email support@example.com or call 555-123-4567 instructions for installing the package are below").split(" ")


def _text(n, seed):
    r, out = random.Random(seed), []
    while sum(map(len, out)) + len(out) < n:
        out.append(r.choice(WORDS))
    return " ".join(out)[:n]


class Budget(unittest.TestCase):
    def test_rules_only_latency_budget(self):
        factor = float(os.environ.get("WARDEN_PERF_FACTOR", "1"))
        for n, budget in BUDGET_MS.items():
            rules.scan(_text(n, -1))                      # warm caches
            ts = []
            for i in range(40):
                t = _text(n, i)
                t0 = time.perf_counter()
                rules.scan(t)
                ts.append((time.perf_counter() - t0) * 1000)
            p95 = sorted(ts)[37]
            self.assertLessEqual(p95, budget * factor, f"{n} chars: p95 {p95:.1f} ms > {budget * factor:.1f} ms budget")


if __name__ == "__main__":
    unittest.main()
