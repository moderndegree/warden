"""The `tool_call` boundary: should an agent's tool call run?

    check_tool_call(guard, tool_name, tool_input, session=None) -> {"decision": allow|ask|deny, "reason", ...}

Three signals, worst wins:
1. **Arguments as text** at the `tool_call` boundary: the rule families (commands, exfiltration, urls, secrets,
   encoded, unicode) over the JSON-serialized arguments. The boundary's actions map the verdict to a decision
   (packaged: review → ask, block → deny).
2. **Tool policy** (`tool_calls.tools`): per tool-name pattern, a decision and a stricter decision for tainted
   sessions. Packaged: shell / write / network tools are `allow` normally and `ask` once the session is tainted.
3. **Session taint** (core/taint.py): flagged untrusted content was read in this session. If the arguments carry
   text lifted from that content (≥ `min_overlap` matching 8-word shingles), the call is `deny`: that's the
   classic indirect-injection path (a page tells the agent to run or send something).

    "tool_calls": {"tools": [{"match": "^(Bash|shell|exec)", "decision": "allow", "if_tainted": "ask"}],
                   "default": "allow", "min_overlap": 2, "taint_ttl_s": 86400}
"""
import json
import re

from .taint import Taint

RANK = {"allow": 0, "ask": 1, "deny": 2}
_ACTION = {"allow": "allow", "ask": "ask", "deny": "deny"}


def _worst(*ds):
    return max(ds, key=RANK.__getitem__)


def check_tool_call(guard, tool_name, tool_input, session=None, taint=None):
    cfg = guard.policy.cfg.get("tool_calls") or {}
    taint = taint or Taint(ttl_s=cfg.get("taint_ttl_s", 86400))
    args = tool_input if isinstance(tool_input, str) else json.dumps(tool_input, ensure_ascii=False, default=str)
    reasons, decision = [], "allow"
    # 1. arguments
    r = guard.result(f"{tool_name} {args}", "tool_call")
    d = _ACTION.get(r["action"], "ask" if r["verdict"] in ("review", "block") else "allow")
    if d != "allow":
        cats = ", ".join(r["categories"]) or r["verdict"]
        reasons.append(f"arguments look risky ({cats})")
        decision = _worst(decision, d)
    # 2. tool policy, with the session's taint
    state = taint.get(session) if session else None
    rule = next((t for t in cfg.get("tools", []) if re.search(t["match"], tool_name)), None)
    base = (rule or {}).get("decision", cfg.get("default", "allow"))
    decision = _worst(decision, base)
    if base != "allow":
        reasons.append(f"policy: {tool_name} is {base}")
    if state and rule and rule.get("if_tainted"):
        if RANK[rule["if_tainted"]] > RANK[decision]:
            reasons.append(f"this session read flagged content ({', '.join(state['categories']) or state['worst']})")
        decision = _worst(decision, rule["if_tainted"])
    # 3. data flow from flagged content into the arguments
    if state:
        n = taint.overlap(session, args)
        if n >= cfg.get("min_overlap", 2):
            reasons.append("the arguments repeat text from content this session flagged")
            decision = "deny"
    return {"decision": decision, "reason": "; ".join(reasons) or "ok", "verdict": r["verdict"],
            "categories": r["categories"], "tainted": bool(state)}


def note_content(guard_result, text, session, taint=None):
    """Call after a content check: flagged results taint the session."""
    if session and guard_result["verdict"] in ("review", "block"):
        (taint or Taint()).record(session, text, guard_result.get("categories"), guard_result["verdict"])
