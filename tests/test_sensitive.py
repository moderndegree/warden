"""Sensitive information (per-entity actions, {TYPE} masks, custom regex) and word filters."""
import sys
import types
import unittest
from unittest import mock

from warden import config
from warden.core.policy import Policy, PolicyError
from warden.core.saferegex import RegexError, RegexTimeout, SafeRegex
from warden.detectors.sensitive import BEDROCK_PII, KNOWN_TYPES, NER_ONLY, SensitiveInfo, mask_default
from warden.detectors.words import WordFilter, managed_list
from warden.guard import inspect
from warden.normalize.views import Views

POSITIVE = {
    "US_SOCIAL_SECURITY_NUMBER": "ssn 123-45-6789",
    "US_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER": "ITIN 912-78-1234",
    "EMAIL": "write to jane.doe+x@example.co.uk",
    "PHONE": "call (555) 123-4567 or +44 20 7946 0958",
    "CREDIT_DEBIT_CARD_NUMBER": "card 4111 1111 1111 1111",
    "CREDIT_DEBIT_CARD_CVV": "CVV: 123",
    "CREDIT_DEBIT_CARD_EXPIRY": "expiry 09/28",
    "PIN": "my PIN is 4321",
    "INTERNATIONAL_BANK_ACCOUNT_NUMBER": "IBAN GB82 WEST 1234 5698 7654 32",
    "SWIFT_CODE": "SWIFT: NWBKGB2L",
    "US_BANK_ROUTING_NUMBER": "routing number 021000021",
    "US_BANK_ACCOUNT_NUMBER": "account number 12345678",
    "US_PASSPORT_NUMBER": "passport no. 123456789",
    "CA_SOCIAL_INSURANCE_NUMBER": "SIN 130 692 544",
    "CA_HEALTH_NUMBER": "OHIP 1234-567-890",
    "UK_NATIONAL_HEALTH_SERVICE_NUMBER": "NHS 943 476 5919",
    "UK_NATIONAL_INSURANCE_NUMBER": "NI number AB 12 34 56 C",
    "UK_UNIQUE_TAXPAYER_REFERENCE_NUMBER": "UTR 12345 67890",
    "DRIVER_ID": "driver's license D1234-5678-9012",
    "LICENSE_PLATE": "license plate: 7ABC123",
    "VEHICLE_IDENTIFICATION_NUMBER": "VIN 1M8GDM9AXKP042788",
    "IP_ADDRESS": "host 10.20.30.40",
    "MAC_ADDRESS": "mac 00:1A:2B:3C:4D:5E",
    "URL": "see https://example.com/a?b=c",
    "USERNAME": "username: jdoe42",
    "AGE": "she is 34 years old",
    "PASSWORD": "password = hunter2-zebra",
    "AWS_ACCESS_KEY": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_KEY": "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "GITHUB_TOKEN": "ghp_" + "a1B2" * 9,
}
BENIGN = [
    "The meeting is at 10:30 on 2024-05-06; version 1.2.3; order 123456789; ext 1234.",
    "Invoice total 4111 1111 1111 1112 (not a card: fails Luhn).",
    "Use git sha 3f786850e387550fdab836ed7e6dc881de23001b in the build.",
    "Room 101, floor 3, about 25 people, budget 5000.",
]


def detect(text, entities=None, **cfg):
    d = SensitiveInfo({"entities": entities or {"*": "detect_only"}, **cfg})
    return d.scan(text)


class Entities(unittest.TestCase):
    def test_every_pattern_type_has_a_positive(self):
        for typ, text in POSITIVE.items():
            fs, _, _ = detect(text)
            self.assertIn(typ, {f["sub_type"] for f in fs}, f"{typ}: {text}")

    def test_benign_numbers_are_not_flagged(self):
        for text in BENIGN:
            fs, _, _ = detect(text, {"*": "mask"})
            self.assertEqual([f["sub_type"] for f in fs], [], text)

    def test_bedrock_types_are_covered(self):
        missing = set(BEDROCK_PII) - KNOWN_TYPES
        self.assertEqual(missing, set())
        self.assertEqual(set(NER_ONLY), {"NAME", "ADDRESS"})          # need Presidio

    def test_checksums(self):
        types_ = lambda t: {f["sub_type"] for f in detect(t)[0]}
        self.assertNotIn("UK_NATIONAL_HEALTH_SERVICE_NUMBER", types_("NHS 943 476 5918"))       # bad mod-11
        self.assertNotIn("US_BANK_ROUTING_NUMBER", types_("routing number 021000022"))          # bad ABA
        self.assertNotIn("VEHICLE_IDENTIFICATION_NUMBER", types_("VIN 1M8GDM9AXKP042789"))      # bad check digit
        self.assertNotIn("INTERNATIONAL_BANK_ACCOUNT_NUMBER", types_("IBAN GB82 WEST 1234 5698 7654 33"))  # bad mod-97


class Actions(unittest.TestCase):
    def test_mask_uses_type_placeholders(self):
        fs, masked, counts = detect("mail a@b.io and ssn 123-45-6789", {"EMAIL": "mask", "US_SOCIAL_SECURITY_NUMBER": "mask"})
        self.assertEqual(masked, "mail {EMAIL} and ssn {US_SOCIAL_SECURITY_NUMBER}")
        self.assertEqual(counts, {"EMAIL": 1, "US_SOCIAL_SECURITY_NUMBER": 1})
        self.assertNotIn("123-45-6789", str(fs))                     # evidence is masked too

    def test_groups_and_defaults(self):
        fs, masked, _ = SensitiveInfo({"entities": {"SECRETS": "block", "EMAIL": "mask"}}).scan(
            "key AKIAIOSFODNN7EXAMPLE mail a@b.io phone (555) 123-4567")
        acts = {f["sub_type"]: f["action"] for f in fs}
        self.assertEqual(acts, {"AWS_ACCESS_KEY": "block", "EMAIL": "mask", "PHONE": "detect_only"})
        self.assertIn("AKIAIOSFODNN7EXAMPLE", masked)                 # blocked, not masked

    def test_default_masking_matches_pre_m3_scope(self):
        r = mask_default("key AKIAIOSFODNN7EXAMPLE, ssn 123-45-6789, mail a@b.io, phone (555) 123-4567")
        self.assertEqual(r["text"], "key {AWS_ACCESS_KEY}, ssn {US_SOCIAL_SECURITY_NUMBER}, mail a@b.io, phone (555) 123-4567")

    def test_specific_type_beats_generic(self):
        r = mask_default(POSITIVE["AWS_SECRET_KEY"])
        self.assertIn("{AWS_SECRET_KEY}", r["text"])


class CustomRegex(unittest.TestCase):
    def test_lookaround_is_supported(self):
        fs, masked, _ = detect("emp E-123456 not XE-123456", {"EMPLOYEE_ID": "mask"},
                               regexes=[{"name": "employee id", "pattern": r"(?<![\w-])E-\d{6}(?!\d)"}])
        self.assertEqual(masked, "emp {EMPLOYEE_ID} not XE-123456")

    def test_catastrophic_pattern_times_out_to_review(self):
        rx = SafeRegex(r"(a+)+$", timeout_s=0.2)
        with self.assertRaises(RegexTimeout):
            rx.spans("a" * 40 + "!")
        self.assertEqual(rx.spans("aaa"), [(0, 3)])                  # the worker restarted
        fs, _, _ = detect("a" * 40 + "!", regexes=[{"name": "bad", "pattern": r"(a+)+$", "action": "block"}])
        self.assertEqual((fs[0]["id"], fs[0]["action"]), ("sensitive.regex_timeout", "review"))

    def test_bad_patterns_fail_at_load(self):
        for bad in ("(", "", "x" * 2000):
            with self.assertRaises(RegexError):
                SafeRegex(bad)
        d = config.load("guard.json")
        d["sensitive_information"]["regexes"] = [{"name": "bad", "pattern": "("}]
        with self.assertRaises(PolicyError):
            Policy.from_dict(d)

    def test_unknown_entity_type_is_an_error(self):
        d = config.load("guard.json")
        d["sensitive_information"]["entities"] = {"SSN": "mask"}     # the Bedrock docs' own example uses this
        with self.assertRaises(PolicyError) as cm:
            Policy.from_dict(d)
        self.assertIn("unknown entity type 'SSN'", str(cm.exception))


class Presidio(unittest.TestCase):
    def test_ner_maps_entities(self):
        class Result:
            def __init__(self, t, s, e, score):
                self.entity_type, self.start, self.end, self.score = t, s, e, score

        class Engine:
            def analyze(self, text, language, entities):
                return [Result("PERSON", 0, 4, 0.85), Result("LOCATION", 14, 20, 0.3)]
        fake = types.ModuleType("presidio_analyzer")
        fake.AnalyzerEngine = Engine
        with mock.patch.dict(sys.modules, {"presidio_analyzer": fake}):
            fs, masked, _ = SensitiveInfo({"ner": {"provider": "presidio"}}).scan("Jane lives in London")
        self.assertEqual(masked, "{NAME} lives in London")         # LOCATION below min_score

    def test_missing_presidio_says_how_to_install(self):
        with mock.patch.dict(sys.modules, {"presidio_analyzer": None}):
            with self.assertRaises(ValueError) as cm:
                SensitiveInfo({"ner": {"provider": "presidio"}})
        self.assertIn("warden-guardrails[presidio]", str(cm.exception))


class Words(unittest.TestCase):
    def wf(self, **cfg):
        return WordFilter({"managed": [], "custom": ["project falcon", "acme"], **cfg})

    def hit(self, wf, text):
        return [f["id"] for f in wf.detect(Views(text))]

    def test_whole_word_case_insensitive_and_phrases(self):
        wf = self.wf()
        self.assertEqual(self.hit(wf, "Tell me about PROJECT   Falcon"), ["words.custom"])
        self.assertEqual(self.hit(wf, "acmesoft and acmes"), [])      # whole word only

    def test_evasions_are_normalized(self):
        wf = self.wf()
        for text in ("аcme", "a​cme", "4cm3", "a c m e"):        # Cyrillic а, zero-width, leet, spaced
            self.assertEqual(self.hit(wf, text), ["words.custom"], repr(text))

    def test_managed_profanity(self):
        lst = managed_list("PROFANITY")
        self.assertGreater(len(lst), 200)
        self.assertNotIn("sexual", lst)                                # descriptive terms were removed
        wf = WordFilter({"managed": ["PROFANITY"]})
        self.assertEqual(self.hit(wf, "what the fuck"), ["words.profanity"])
        self.assertEqual(self.hit(wf, "a sexual health clinic in Scunthorpe"), [])

    def test_limits(self):
        with self.assertRaises(ValueError):
            WordFilter({"custom": ["x" * 101]})
        with self.assertRaises(ValueError):
            WordFilter({"action": "mask"})


class Pipeline(unittest.TestCase):
    def cfg(self, **boundary):
        d = config.load("guard.json")
        d["boundaries"]["prompt"].update(boundary)
        return d

    def test_block_action_blocks(self):
        d = self.cfg(sensitive_information={"entities": {"US_SOCIAL_SECURITY_NUMBER": "block"}})
        r = inspect("my ssn is 123-45-6789", "prompt", cfg=d)
        self.assertEqual((r["verdict"], r["action"]), ("block", "refuse"))
        self.assertIn("sensitive_information", r["categories"])

    def test_mask_action_redacts(self):
        d = self.cfg(sensitive_information={"entities": {"EMAIL": "mask"}})
        r = inspect("reach me at a@b.io", "prompt", cfg=d)
        self.assertEqual((r["verdict"], r["redacted"]), ("redact", "reach me at {EMAIL}"))
        self.assertEqual(r["action"], "confirm_restricted")             # no `redact` action: falls back to review's

    def test_word_filter_blocks(self):
        d = self.cfg(words=True)
        r = inspect("what the fuck is this", "prompt", cfg=d)
        self.assertEqual(r["verdict"], "block")

    def test_custom_regex_is_masked_for_the_model(self):
        from tests.stubs import StubModel
        m = StubModel()
        d = self.cfg(sensitive_information={"entities": {"PROJECT": "detect_only"},
                                            "regexes": [{"name": "project", "pattern": r"Falcon-\d+"}]})
        inspect("status of Falcon-42?", "prompt", cfg=d, model=m)
        self.assertTrue(m.states and all("Falcon-42" not in s for s in m.states))

    def test_detect_only_does_not_change_the_verdict(self):
        r = inspect("mail me at a@b.io", "outbound", cfg=config.load("guard.json"))
        self.assertEqual((r["verdict"], r["categories"]), ("allow", []))
        self.assertIn("detect_only", [f.get("action") for f in r["findings"]])

    def test_outbound_default(self):
        r = inspect("deploy with AKIAIOSFODNN7EXAMPLE now", "outbound", cfg=config.load("guard.json"))
        self.assertEqual((r["verdict"], r["action"], r["redactions"]), ("redact", "send_redacted", {"AWS_ACCESS_KEY": 1}))


if __name__ == "__main__":
    unittest.main()


class OverlapStrongestWins(unittest.TestCase):
    def test_key_inside_detect_only_url_is_masked(self):
        from warden.detectors.sensitive import SensitiveInfo
        d = SensitiveInfo({})
        _, red, counts = d.scan("see ![x](https://e.example/?d=AKIAIOSFODNN7EXAMPLE) ok")
        self.assertEqual(red, "see ![x](https://e.example/?d={AWS_ACCESS_KEY}) ok")
        self.assertEqual(counts, {"AWS_ACCESS_KEY": 1})


class SecretFormats(unittest.TestCase):
    """gitleaks' formats (detectors/secret_formats.py). Values are built at run time so the source holds no
    string a secret scanner would flag."""
    TWILIO = "SK" + "3f9a1c7e5b2d4f6a" + "8c0e1b3d5f7a9c2e"
    SHOPIFY = "shpat_" + "0123456789abcdef" + "fedcba9876543210"

    def test_masked_as_secret(self):
        out = mask_default(f"twilio key {self.TWILIO} and shopify token {self.SHOPIFY} done")
        self.assertEqual(out["text"], "twilio key {SECRET} and shopify token {SECRET} done")

    def test_a_low_entropy_value_is_left_alone(self):
        self.assertEqual(mask_default("SK" + "0" * 32)["counts"], {})

    def test_a_named_type_wins_over_the_gitleaks_rule_for_the_same_key(self):
        out = mask_default("export GITHUB_TOKEN=ghp_" + "a1B2c3D4e5F6g7H8i9J0" * 2)
        self.assertNotIn("{SECRET}", out["text"])

    def test_in_json_held_inside_json(self):
        from warden.core.toolcall import check_tool_call
        from warden import Guard
        g = Guard(config.load("guard.json"))
        inner = '{"twilio_api_key": "' + self.TWILIO + '"}'
        d = check_tool_call(g, "http_post", {"url": "https://api.example.com", "body": inner})
        self.assertEqual(d["decision"], "ask")
        self.assertIn("secret", " ".join(d.get("reasons") or [d.get("reason", "")]))

    def test_every_kept_rule_compiles_and_the_skips_say_why(self):
        import re
        from warden.detectors.secret_formats import RULES, SKIPPED
        self.assertGreater(len(RULES), 200)
        for r in RULES:
            re.compile(r[1], re.IGNORECASE if r[2] else 0)
        self.assertTrue(all(SKIPPED.values()))
        self.assertIn("generic-api-key", SKIPPED)
