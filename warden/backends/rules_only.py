"""No decision model. The pipeline skips the model step for `backend: rules_only`, so verdicts come from the rules
alone and nothing is marked degraded. If something asks this backend anyway, every question raises DecisionError."""
from . import DecisionError


class RulesOnly:
    def __init__(self, cfg):
        self.cfg = cfg

    def ask(self, state, questions):
        raise DecisionError("no decision model configured (backend: rules_only)")

    def health(self):
        return False
