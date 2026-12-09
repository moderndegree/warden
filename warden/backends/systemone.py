"""/v1/systemone backend: a typed-decision endpoint (e.g. a small decision model served by llama.cpp).

The typed-decision interface (choice, score, noul) follows Jev from Typesafe AI (typesafe.ai).

The endpoint returns probabilities, not text, so injected text can at most skew a score; it can't make warden
do anything. It re-reads `state` for every question (no prefix cache), so cost ≈ questions × state tokens:
ask only what you need, and keep `state` short.
"""
import time

from .. import net

from . import Breaker, DecisionError


class SystemOne(Breaker):
    _down_until = 0.0

    def __init__(self, cfg):
        super().__init__(cfg)
        self.model = cfg.get("model", "")
        self.timeout = cfg.get("timeout_s", 8)

    def ask(self, state, questions):
        self.check()
        t = time.monotonic()
        try:
            _, data = net.request_json(self.url, {"model": self.model, "state": state, "questions": questions},
                                       timeout=self.timeout)
        except (OSError, ValueError) as e:       # incl. HTTPError and URLError
            raise self.trip(e) from e
        if "answers" not in data:
            raise DecisionError(f"no answers from {self.url}")       # never the body: it may echo the input
        return data["answers"], round((time.monotonic() - t) * 1000), data.get("usage", {})

    def health(self):
        base = self.url.split("/v1/")[0]
        try:
            ok = net.request_json(base + "/health", timeout=3)[1].get("status") == "ok"
        except (OSError, ValueError, AttributeError):
            return False
        if ok:
            self.reset()
        return ok
