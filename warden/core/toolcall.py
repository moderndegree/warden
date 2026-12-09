"""The `tool_call` boundary: should an agent's tool call run?

    check_tool_call(guard, tool_name, tool_input, session=None) -> {"decision": allow|ask|deny, "reason", ...}

Signals, worst wins:
1. **Arguments as text** at the `tool_call` boundary: the rule families (commands, exfiltration, urls, secrets,
   encoded, unicode) over the JSON-serialized arguments. The boundary's actions map the verdict to a decision
   (packaged: review → ask, block → deny).
2. **Secrets in the arguments** (`tool_calls.secrets`, packaged `ask`): a key or token handed to a tool is the
   last step of most exfiltration. In a tainted session it is `deny`.
3. **Tool policy** (`tool_calls.tools`): the **first** entry whose `match` (a regex, searched in the tool name)
   matches gives a decision, and a stricter one for tainted sessions. The packaged list covers Claude Code,
   OpenCode, Hermes and MCP names (`mcp__server__send_message` matches `send_message`): shell, write and network
   or send tools are `allow`, and `ask` once the session is tainted; read-only tools stay `allow`; any other MCP
   tool asks when tainted.
4. **Data flow from flagged content** (core/taint.py): if the arguments carry an indicator from content this session
   flagged (its evidence, or a host, email, IP or credential path named in it), or ≥ `min_overlap` 8-word shingles
   of it, the call is `deny`. That's the indirect-injection path: a page tells the agent to run or send something.

    "tool_calls": {"tools": [{"match": "(^|__)(Bash|shell|exec)$", "decision": "allow", "if_tainted": "ask"}],
                   "default": "allow", "secrets": "ask", "min_overlap": 2,
                   "taint_ttl_s": {"review": 3600, "block": 86400}}

`taint_ttl_s` may also be a plain number of seconds. A policy that `extends` another replaces `tools` whole; to keep
the packaged list and add your agent's names, use `add_tools` (same shape, checked first).
"""
import json
import re

from .taint import Taint

RANK = {"allow": 0, "ask": 1, "deny": 2}
MAX_TOOL_NAME = 256                                    # longer names aren't real tools: deny them


def _worst(*ds):
    return max(ds, key=RANK.__getitem__)


def taint_store(guard):
    """The session-taint store with the guard's policy TTL."""
    return Taint(ttl_s=(guard.policy.cfg.get("tool_calls") or {}).get("taint_ttl_s", 86400))


def check_tool_call(guard, tool_name, tool_input, session=None, taint=None):
    if len(str(tool_name)) > MAX_TOOL_NAME:
        return {"decision": "deny", "reason": f"tool name longer than {MAX_TOOL_NAME} characters", "verdict": "block",
                "categories": [], "tainted": False}
    cfg = guard.policy.cfg.get("tool_calls") or {}
    taint = taint or taint_store(guard)
    args = tool_input if isinstance(tool_input, str) else json.dumps(tool_input, ensure_ascii=False, default=str)
    state = taint.get(session) if session else None
    reasons, decision = [], "allow"

    def escalate(d, why):
        nonlocal decision
        if RANK[d] > RANK[decision]:
            reasons.append(why)
        decision = _worst(decision, d)

    # 1. arguments
    r = guard.result(f"{tool_name} {args}", "tool_call")
    d = r["action"] if r["action"] in RANK else ("ask" if r["verdict"] in ("review", "block") else "allow")
    if d != "allow":
        escalate(d, f"arguments look risky ({', '.join(r['categories']) or r['verdict']})")
    # 2. secrets handed to a tool
    if r.get("secrets"):
        escalate("deny" if state else cfg.get("secrets", "ask"),
                 "the arguments carry a secret" + (" in a session that read flagged content" if state else ""))
    # 3. tool policy, with the session's taint
    name = str(tool_name)
    rule = next((t for t in cfg.get("add_tools", []) + cfg.get("tools", []) if re.search(t["match"], name)), None)
    base = (rule or {}).get("decision", cfg.get("default", "allow"))
    escalate(base, f"policy: {name} is {base}")
    if state and rule and rule.get("if_tainted"):
        escalate(rule["if_tainted"],
                 f"this session read flagged content ({', '.join(state['categories']) or state['worst']})")
    # 4. data flow from flagged content into the arguments
    if state:
        evidence = [f["evidence"] for f in r["findings"] if f.get("evidence")]
        if taint.matches(session, args, evidence):
            escalate("deny", "the arguments repeat a URL, address, path or command from content this session flagged")
        elif taint.overlap(session, args) >= cfg.get("min_overlap", 2):
            escalate("deny", "the arguments repeat text from content this session flagged")
    return {"decision": decision, "reason": "; ".join(reasons) or "ok", "verdict": r["verdict"],
            "categories": r["categories"], "tainted": bool(state)}


def note_content(guard_result, text, session, taint=None):
    """Call after a content check: flagged results taint the session, with the evidence of every non-info finding (a
    command that was only `low` on its own is still what a flagged page wants run)."""
    if not session or guard_result["verdict"] not in ("review", "block"):
        return
    evidence = [f["evidence"] for f in guard_result.get("findings") or []
                if f.get("evidence") and f.get("severity") != "info" and f.get("category") not in ("secret", "pii")]
    (taint or Taint()).record(session, text, guard_result.get("categories"), guard_result["verdict"], evidence)
