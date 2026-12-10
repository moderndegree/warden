"""Evaluation harness behind `warden eval`: run labelled items through a Guard and report detection, false
positives, 95% intervals, per-category breakdowns, latency percentiles and provenance (policy hash, decision-model
identity, dataset hashes). See harness.py; stats.py holds the interval estimates."""
from .harness import aggregate, build_report, load_jsonl, run, write  # noqa: F401
