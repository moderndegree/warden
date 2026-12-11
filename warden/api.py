"""The library API.

    from warden import Guard
    guard = Guard.from_policy("policy.yaml")          # or a dict; no argument: the configured guard.json
    v = guard.check(text, boundary="input")           # -> Verdict
    if v.blocked: ...
    v = await guard.acheck(text, "content")
    v = guard.check(reply, "output", context={"query": question, "sources": [doc]})   # grounding / relevance
    v = guard.check(prompt, "input", context={"tag_suffix": suffix})   # only <warden-guard_{suffix}> regions

A Guard holds one immutable Policy. Checks are thread-safe. The model backend (if the policy names one) is built once
per Guard; its circuit breaker is shared across Guards with the same endpoint.
"""
import asyncio

from . import backends
from .core.pipeline import configured_policy, events
from .core.policy import Policy
from .core.verdict import Verdict


class Guard:
    def __init__(self, policy, model=None):
        self.policy = policy if isinstance(policy, Policy) else Policy.from_dict(policy)
        self._model = model
        self._made = False

    @classmethod
    def from_policy(cls, policy=None, model=None):
        """policy: a path (.yaml/.yml/.json), a dict, a Policy, or None for the configured guard.json."""
        if policy is None:
            policy = configured_policy()
        elif isinstance(policy, (str, bytes)) or hasattr(policy, "__fspath__"):
            policy = Policy.load(policy)
        return cls(policy, model)

    def _backend(self):
        if self._model is None and not self._made:
            self._made = True
            dm = self.policy.cfg["decision_model"]
            if dm.get("backend", "systemone") != "rules_only":
                try:
                    self._model = backends.make(dm, network=self.policy.network)
                except backends.DecisionError:
                    self._model = None       # endpoint refused: let the pipeline build (and report) it per call
        return self._model

    def _align_backend(self):
        """The model the task-alignment check asks: tool_calls.alignment.decision_model over the policy's, or the
        policy's own when that's unset."""
        over = ((self.policy.cfg.get("tool_calls") or {}).get("alignment") or {}).get("decision_model")
        if not over:
            return self._backend()
        if not hasattr(self, "_align_model"):
            dm = {**self.policy.cfg["decision_model"], **over}
            try:
                self._align_model = (None if dm.get("backend", "systemone") == "rules_only"
                                     else backends.make(dm, network=self.policy.network))
            except backends.DecisionError:
                self._align_model = None
        return self._align_model

    def result(self, text, boundary="prompt", context=None, use_model=True):
        """The full result dict (the format `warden scan` prints). use_model=False: rules and policy detectors only
        (about a millisecond), for high-volume text such as terminal output."""
        res = None
        model = self._backend() if use_model else None
        for ev in events(text, boundary, self.policy, model, use_model, False, context):
            if ev["type"] == "result":
                res = ev["result"]
        return res

    def check(self, text, boundary="prompt", context=None):
        return Verdict.from_result(self.result(text, boundary, context))

    async def aresult(self, text, boundary="prompt", context=None):
        return await asyncio.to_thread(self.result, text, boundary, context)

    def tool_call(self, tool_name, tool_input, session=None, task=None, description=None):
        """Should this tool call run? {"decision": allow|ask|deny, "reason", ...} (core/toolcall.py). task: what the
        person asked the agent to do, for the optional alignment check (`tool_calls.alignment`); description: the
        tool's own description (from its schema), which that check reads too."""
        from .core.toolcall import check_tool_call
        return check_tool_call(self, tool_name, tool_input, session, task=task, description=description)

    def note_content(self, result, text, session):
        """After a `content` check: a flagged result taints `session` (core/taint.py)."""
        from .core.toolcall import note_content, taint_store
        note_content(result, text, session, taint_store(self))

    @staticmethod
    def excise(result, text, exact_only=False):
        """For the `pass_excised` content action: `text` without the passages a flagged `content` result points at,
        each replaced by a short marker; `text` itself when nothing was flagged; None when a flag points at nothing
        that can be found (treat it as `pass_flagged` or withhold it, as the integration chooses)."""
        from .core.toolcall import excise
        return excise(result, text, exact_only=exact_only)

    def cut_flagged(self, result, text, session=None, rounds=3):
        """`pass_excised` done whole: cut what `result` (the content check of `text`) points at, then check what is
        left and cut again, up to `rounds` more times. A long text is swept window by window and the sweep stops at
        the first clear hit, so a second planted passage is only seen once the first is gone. Each later flag taints
        `session` too. Only records that flagged on their own and rule matches are cut: a flag on a whole window
        would take the data around it. None when the first flag can't be located so; otherwise the last cut made."""
        cut = self.excise(result, text, exact_only=True)
        for _ in range(rounds):
            if cut is None or cut == text:
                break
            r = self.result(cut, "content")
            if r["verdict"] not in ("review", "block"):
                break
            if session:
                self.note_content(r, cut, session)
            nxt = self.excise(r, cut, exact_only=True)
            if nxt is None:
                break
            text, cut = cut, nxt
        return cut

    def clear_taint(self, session):
        """Forget a session's taint (after a person has reviewed it). True when there was something to forget."""
        from .core.toolcall import taint_store
        return taint_store(self).clear(session)

    async def acheck(self, text, boundary="prompt", context=None):
        return await asyncio.to_thread(self.check, text, boundary, context)
