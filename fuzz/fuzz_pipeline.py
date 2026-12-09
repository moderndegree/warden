"""Atheris harness for long fuzzing runs (pip install atheris; python fuzz/fuzz_pipeline.py -max_total_time=3600).

Invariants as in tests/test_fuzz.py: no exception, a valid status, a JSON-serializable result.
"""
import json
import os
import sys

import atheris

os.environ.setdefault("WARDEN_TELEMETRY", "0")
with atheris.instrument_imports():
    from warden import Guard

GUARD = Guard.from_policy(os.path.join(os.path.dirname(__file__), "..", "warden", "defaults", "guard.json"))
BOUNDARIES = ("prompt", "content", "outbound", "output", "tool_call")


def one(data):
    fdp = atheris.FuzzedDataProvider(data)
    b = BOUNDARIES[fdp.ConsumeIntInRange(0, len(BOUNDARIES) - 1)]
    text = fdp.ConsumeUnicode(fdp.remaining_bytes())
    res = GUARD.result(text, b)
    assert res["verdict"] in ("allow", "redact", "review", "block")
    json.dumps(res)


if __name__ == "__main__":
    atheris.Setup(sys.argv, one)
    atheris.Fuzz()
