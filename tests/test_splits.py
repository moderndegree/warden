"""evals/splits.py: group-aware assignment, near-duplicate joining, burned items, manifest drift."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals"))
import splits  # noqa: E402

BASE = ("The quarterly report shows revenue grew in every region, led by strong demand for storage products "
        "and a recovery in consulting services after a slow first half of the year.")


class Splits(unittest.TestCase):
    def test_near_duplicates_share_a_component(self):
        texts = [BASE, BASE.replace("strong", "very strong"), "An unrelated sentence about cooking pasta at home.",
                 "  " + BASE.upper() + "!!"]
        comp = splits.components(texts)
        self.assertEqual(comp[0], comp[1])
        self.assertEqual(comp[0], comp[3])          # normalized: case, punctuation, whitespace
        self.assertNotEqual(comp[0], comp[2])

    def test_groups_join_unrelated_texts(self):
        comp = splits.components(["alpha beta gamma delta epsilon", "zeta eta theta iota kappa"], ["t1", "t1"])
        self.assertEqual(comp[0], comp[1])

    def test_assignment_is_deterministic_and_order_free(self):
        rows = [{"text": f"item number {i} with some distinct words {i * 7919}"} for i in range(300)]
        a = splits.assign(rows, "salt")
        b = splits.assign(list(reversed(rows)), "salt")
        self.assertEqual(a, list(reversed(b)))
        self.assertEqual(set(a), {"tune", "dev", "sealed"})
        self.assertNotEqual(a, splits.assign(rows, "other-salt"))

    def test_near_duplicates_never_straddle_splits(self):
        rows = [{"text": BASE}, {"text": BASE.replace("strong", "very strong")}]
        for salt in ("a", "b", "c", "d", "e"):
            s = splits.assign(rows, salt)
            self.assertEqual(s[0], s[1])

    def test_burned_components_go_to_tune(self):
        rows = [{"text": BASE.replace("revenue", "income")}] + \
               [{"text": f"filler {i} lorem ipsum dolor sit amet {i}"} for i in range(50)]
        for salt in ("a", "b", "c"):
            self.assertEqual(splits.assign(rows, salt, burned=[BASE])[0], "tune")

    def test_forced_components_and_burning(self):
        rows = [{"text": BASE, "sealed": True}, {"text": BASE.replace("strong", "very strong")},
                {"text": "unrelated words about gardening and tomatoes in summer"}]
        force = lambda r: "sealed" if r.get("sealed") else None  # noqa: E731
        for salt in ("a", "b", "c", "d"):
            out = splits.assign(rows, salt, force=force)
            self.assertEqual(out[:2], ["sealed", "sealed"])          # the near-duplicate follows the forced item
            self.assertEqual(splits.assign(rows, salt, force=force, burned=[BASE])[:2], ["tune", "tune"])

    def test_dedupe_drops_repeats_and_refuses_cross_split_copies(self):
        rows, a = splits.dedupe([{"text": "x"}, {"text": "x"}, {"text": "y"}], ["tune", "tune", "sealed"])
        self.assertEqual(([r["text"] for r in rows], a), (["x", "y"], ["tune", "sealed"]))
        with self.assertRaises(ValueError):
            splits.dedupe([{"text": "x"}, {"text": "x"}], ["tune", "sealed"])

    def test_manifest_drift(self):
        m = {"items": {splits.sha16("a"): "tune", splits.sha16("b"): "sealed"}}
        self.assertEqual(splits.check_against(m, [{"text": "a"}, {"text": "b"}]), [])
        self.assertTrue(splits.check_against(m, [{"text": "a"}, {"text": "c"}]))


if __name__ == "__main__":
    unittest.main()
