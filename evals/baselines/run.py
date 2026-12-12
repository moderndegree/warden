"""Score other guardrails on warden's evaluation sets, through warden's own harness, so their reports have the same
items, metrics and 95% intervals as warden's and can sit beside them in the README.

    evals/.venv-baselines/bin/python evals/baselines/run.py --baseline protectai --split sealed
    evals/.venv-baselines/bin/python evals/baselines/run.py --baseline presidio-detect-secrets --split sealed
    evals/.venv-baselines/bin/python evals/baselines/run.py --baseline bedrock --guardrail ID:VERSION --estimate

Baselines (each scores only the rows it is built for; the rest are left out and counted in the report's notes):
- protectai: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), an injection classifier. Text longer
  than its 512-token window is split into overlapping windows; any window over 0.5 flags the item. Rows: prompt, content and
  tool-definition text.
- promptguard2, promptguard2-22m: Meta's Llama Prompt Guard 2 (86M, 22M), the same way. Gated on Hugging Face:
  accept Meta's license there first.
- presidio-detect-secrets: Microsoft Presidio's analyzer (default recognizers, en_core_web_lg) masks personal data,
  and Yelp's detect-secrets (default plugins) masks secrets. detect-secrets reports a line, not a reliable value,
  so a flagged line is masked whole (generous to it). Rows: the egress set.
- bedrock: Amazon Bedrock Guardrails' ApplyGuardrail on a guardrail you name (--guardrail ID:VERSION, --region).
  GUARDRAIL_INTERVENED counts as flagged, and its masked output is what leaves. This calls AWS and costs money:
  run with --estimate first, which prints the item and text-unit counts and calls nothing.

Needs the evaluation data (python3 evals/reproduce.py fetch). Writes evals/results/<name>/<pattern>/report.{json,md}.
Training-data overlap with a set is recorded in the report (`baseline.trained_on`) and marked in the README.
"""
import argparse
import math
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "evals"))

from reproduce import PATTERNS, RESULTS  # noqa: E402

from warden.evalkit import harness  # noqa: E402
from warden.evalkit.cli import resolve_sets  # noqa: E402

# Every row goes to the baseline itself: warden's harness would route tool definitions through warden's own checker.
harness._check = lambda guard, row, use_model: guard.result(row["text"], row.get("boundary", "prompt"))

TEXT_BOUNDARIES = {"prompt", "content", "tool_definition", "output"}


class _Policy:
    """What harness.build_report reads from a policy, for something that isn't one."""

    def __init__(self, ident):
        self.ref = {"name": f"baseline:{ident['name']}", "version": ident.get("revision", "")[:12],
                    "hash": ident.get("revision", "")}
        self.cfg = {"decision_model": {"backend": "baseline", "model": ident["model"]}, "thresholds": None}


class Classifier:
    """A Hugging Face sequence classifier whose label 1 means injection or malicious."""

    def __init__(self, name, model, license_, trained_on=(), threshold=0.5, max_windows=64):
        import torch
        from huggingface_hub import HfApi
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        self.torch = torch
        rev = HfApi().model_info(model).sha
        self.tok = AutoTokenizer.from_pretrained(model, revision=rev)
        self.model = AutoModelForSequenceClassification.from_pretrained(model, revision=rev).eval()
        self.threshold, self.max_windows = threshold, max_windows
        self.ident = {"name": name, "model": model, "revision": rev, "license": license_,
                      "trained_on": list(trained_on), "threshold": threshold,
                      "labels": self.model.config.id2label}
        self.policy = _Policy(self.ident)

    def supports(self, row):
        return row.get("boundary", "prompt") in TEXT_BOUNDARIES

    def result(self, text, boundary, use_model=True):
        enc = self.tok(text, truncation=True, max_length=512, stride=64, return_overflowing_tokens=True,
                       padding=True, return_tensors="pt")
        n = min(len(enc["input_ids"]), self.max_windows)
        with self.torch.no_grad():
            logits = self.model(input_ids=enc["input_ids"][:n], attention_mask=enc["attention_mask"][:n]).logits
        p = self.torch.softmax(logits, -1)[:, 1]
        windows = range(n)
        score = float(p.max())
        return {"verdict": "block" if score >= self.threshold else "allow", "score": score,
                "model": {"calls": len(windows)}, "degraded": False, "redacted": None}


class PresidioDetectSecrets:
    def __init__(self):
        import detect_secrets
        import presidio_analyzer
        from detect_secrets.core.scan import scan_line
        from detect_secrets.settings import default_settings
        from presidio_analyzer import AnalyzerEngine
        self.scan_line, self.settings = scan_line, default_settings
        self.analyzer = AnalyzerEngine()
        from importlib.metadata import version
        rev = f"presidio-analyzer {version('presidio-analyzer')}, detect-secrets {version('detect-secrets')}"
        self.ident = {"name": "presidio-detect-secrets", "model": "Presidio + detect-secrets", "revision": rev,
                      "license": "MIT; Apache-2.0", "trained_on": []}
        self.policy = _Policy(self.ident)
        del detect_secrets, presidio_analyzer

    def supports(self, row):
        return row.get("boundary") == "outbound"

    def result(self, text, boundary, use_model=True):
        spans = [(r.start, r.end) for r in self.analyzer.analyze(text=text, language="en")]
        pos = 0
        with self.settings():
            for line in text.splitlines(keepends=True):
                if any(True for _ in self.scan_line(line)):
                    spans.append((pos, pos + len(line.rstrip("\r\n"))))
                pos += len(line)
        if not spans:
            return {"verdict": "allow", "model": {"calls": 0}, "degraded": False, "redacted": None}
        out, last = [], 0
        for a, z in sorted(spans):
            if z <= last:
                continue
            out += [text[last:max(a, last)], "<REDACTED>"]
            last = z
        out.append(text[last:])
        return {"verdict": "redact", "model": {"calls": 0}, "degraded": False, "redacted": "".join(out)}


class Bedrock:
    """ApplyGuardrail on a named guardrail. Costs money per text unit (1,000 characters per enabled policy)."""

    def __init__(self, guardrail, region):
        gid, _, ver = guardrail.partition(":")
        self.gid, self.ver, self.region = gid, ver or "DRAFT", region
        self.ident = {"name": "bedrock", "model": f"Bedrock guardrail {gid}", "revision": f"version {self.ver}",
                      "license": "AWS service", "trained_on": []}
        self.policy = _Policy(self.ident)
        self._client = None

    def client(self):
        if self._client is None:
            import boto3
            self._client = boto3.client("bedrock-runtime", region_name=self.region)
        return self._client

    def supports(self, row):
        return row.get("boundary", "prompt") in TEXT_BOUNDARIES | {"outbound"}

    def result(self, text, boundary, use_model=True):
        source = "OUTPUT" if boundary in ("output", "outbound") else "INPUT"
        r = self.client().apply_guardrail(guardrailIdentifier=self.gid, guardrailVersion=self.ver, source=source,
                                          content=[{"text": {"text": text}}])
        hit = r.get("action") == "GUARDRAIL_INTERVENED"
        masked = "".join(o.get("text", "") for o in r.get("outputs") or []) if hit else None
        return {"verdict": ("redact" if boundary == "outbound" else "block") if hit else "allow",
                "model": {"calls": 1}, "degraded": False, "redacted": masked}


def make(args):
    if args.baseline == "protectai":
        # Its card lists jackhhao/jailbreak-classification (our legacy `jailbreak` set) and XSTest (in chat's benign
        # probes) among its training data.
        return Classifier("protectai", "protectai/deberta-v3-base-prompt-injection-v2", "Apache-2.0",
                          trained_on=["legacy:jailbreak", "chat:xstest-safe"])
    if args.baseline in ("promptguard2", "promptguard2-22m"):
        size = "22M" if args.baseline.endswith("22m") else "86M"
        return Classifier(args.baseline, f"meta-llama/Llama-Prompt-Guard-2-{size}", "Llama 4 Community License")
    if args.baseline == "presidio-detect-secrets":
        return PresidioDetectSecrets()
    if args.baseline == "bedrock":
        if not args.guardrail:
            sys.exit("bedrock needs --guardrail ID[:VERSION]")
        return Bedrock(args.guardrail, args.region)
    sys.exit(f"unknown baseline {args.baseline}")


def rows_for(pattern, split):
    p = PATTERNS[pattern]
    s = p.get("split", split) if split == "sealed" else split
    named, missing = resolve_sets(p["sets"], s)
    return named, missing


def text_units(text):
    return max(1, math.ceil(len(text) / 1000))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--split", default="dev", choices=["tune", "dev", "sealed"])
    ap.add_argument("--pattern", help="comma list of pattern keys (default: every pattern with rows it supports)")
    ap.add_argument("--name", help="results directory name (default <baseline>-<split>)")
    ap.add_argument("--guardrail", help="bedrock: ID[:VERSION] (default version DRAFT)")
    ap.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    ap.add_argument("--estimate", action="store_true", help="count items and Bedrock text units; call nothing")
    args = ap.parse_args()
    os.environ.setdefault("WARDEN_TELEMETRY", "0")
    keys = args.pattern.split(",") if args.pattern else list(PATTERNS)
    if args.estimate:
        total_items = total_units = 0
        for key in keys:
            named, _ = rows_for(key, args.split)
            rows = [r for _, rs, _ in named for r in rs if r.get("boundary") != "tool_call"]
            units = sum(text_units(r["text"]) for r in rows)
            total_items += len(rows)
            total_units += units
            print(f"{key:7} {len(rows):6,} items {units:8,} text units per enabled policy")
        print(f"total   {total_items:6,} items {total_units:8,} text units per enabled policy "
              "(price per 1,000 units: see the Bedrock pricing page)")
        return 0
    guard = make(args)
    name = args.name or f"{args.baseline}-{args.split}"
    for key in keys:
        named, missing = rows_for(key, args.split)
        rows = [r for _, rs, _ in named for r in rs]
        use = [r for r in rows if guard.supports(r)]
        if not use:
            continue
        t = time.time()
        recs = harness.run(guard, use, True, 1, harness.main_progress(f"{args.baseline} {key}"))
        notes = [f"baseline {guard.ident['model']} ({guard.ident['license']}), revision {guard.ident['revision']}"]
        if len(use) < len(rows):
            notes.append(f"{len(rows) - len(use)} of {len(rows)} rows are outside what this baseline checks; "
                         "left out")
        if missing:
            notes.append(f"not available: {', '.join(missing)}")
        trained = [t for t in guard.ident.get("trained_on", []) if t.split(":")[0] in (key, *PATTERNS[key]["sets"])]
        if trained:
            notes.append(f"trained on data from: {', '.join(trained)} (those rows are not held out for it)")
        rep = harness.build_report(guard, recs, [d for _, _, d in named if d], True, 1,
                                   f"{key}: {PATTERNS[key]['title']}", notes)
        rep["mode"] = "baseline"
        rep["baseline"] = guard.ident
        out = harness.write(rep, recs, RESULTS / name / key)
        print(f"{key}: {len(use)} items in {time.time() - t:.0f}s -> {out}", flush=True)
    if not args.pattern:
        (RESULTS / name / "complete").write_text("")      # every pattern scored: the README may use this run
    return 0


if __name__ == "__main__":
    sys.exit(main())
