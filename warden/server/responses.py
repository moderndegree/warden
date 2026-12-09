"""The OpenAI Responses API (/v1/responses) for the guarding proxy (server/proxy.py, flavor openai).

Request (`input` is a string or a list of items):
- the person's messages since the model's last output are checked at `prompt`;
- tool outputs since then (`function_call_output`, `custom_tool_call_output`, `local_shell_call_output`,
  `mcp_call_output`, ...: any item type ending in `_output`) are `content` and taint the session;
- `instructions` and system/developer messages only with `check_system`, as `content`.

Reply (`output` items):
- `message` text is checked at `output` (masked in place, or the reply is refused);
- `reasoning` items (summary and reasoning text) too; the API needs a reasoning item back with the function call it
  precedes, so one that would be masked or blocked is removed, and the reply is refused if it also calls a tool;
- `function_call`, `custom_tool_call` and `local_shell_call` run on the client: each goes through the tool-call check;
- results of tools the API runs itself (`mcp_call` output, code interpreter logs, file search results) are content.

Session: `X-Warden-Session`, else the session of `previous_response_id` (remembered in memory for the last
10,000 replies), else a hash of the model, the instructions and the first user message.
A reply warden can't read where it checks is refused (502), as in the other APIs.
"""
import hashlib
import json
import time
import uuid
from collections import OrderedDict

from .proxy import _json_or_text, _strings, _text_of

CLIENT_CALLS = {"function_call": ("name", "arguments"), "custom_tool_call": ("name", "input"),
                "local_shell_call": (None, "action")}
SERVER_RESULTS = {"mcp_call": ("output", "error"), "code_interpreter_call": ("outputs",),
                  "file_search_call": ("results",)}
MODEL_ITEMS = ("reasoning", "function_call", "custom_tool_call", "local_shell_call", "web_search_call",
               "file_search_call", "computer_call", "code_interpreter_call", "mcp_call", "image_generation_call")
MAX_REMEMBERED = 10_000


REASONING_TYPES = ("summary_text", "reasoning_text")
RESULT_KEYS = ("text", "logs", "output", "content")


def _items(body):
    inp = body.get("input")
    if isinstance(inp, str):
        return [{"type": "message", "role": "user", "content": inp}]
    if inp is None:
        return []
    if not isinstance(inp, list):
        raise ValueError("input must be a string or an array")
    return [i for i in inp if isinstance(i, dict)]


def _kind(item):
    return item.get("type") or ("message" if "role" in item else None)


class Responses:
    def __init__(self, proxy):
        self.p = proxy
        self.sessions = OrderedDict()                 # response id → session, for previous_response_id

    # ---- session ----------------------------------------------------------------------------------------------
    def session(self, body, header_sid, principal):
        sid = header_sid
        prev = body.get("previous_response_id")
        if not sid and isinstance(prev, str) and prev in self.sessions:
            return self.sessions[prev]                # already scoped to its principal
        if not sid:
            first = next((_text_of(i.get("content")) for i in _items(body)
                          if _kind(i) == "message" and i.get("role") == "user"), "")
            opening = ["responses", str(body.get("model", "")), str(body.get("instructions") or ""), first]
            sid = "conv-" + hashlib.sha256(json.dumps(opening).encode("utf-8", "surrogatepass")).hexdigest()[:32]
        return f"{principal}:{sid}" if principal else sid

    def remember(self, resp, session):
        rid = resp.get("id")
        if isinstance(rid, str):
            self.sessions[rid] = session
            while len(self.sessions) > MAX_REMEMBERED:
                self.sessions.popitem(last=False)

    # ---- request ----------------------------------------------------------------------------------------------
    def targets(self, body):
        """(boundary, holder, key) for every text the request carries that warden checks."""
        items = _items(body)
        out = []
        if self.p.check_system:
            if isinstance(body.get("instructions"), str):
                out.append(("content", body, "instructions"))
            out += [("content", i, "content") for i in items
                    if _kind(i) == "message" and i.get("role") in ("system", "developer")]
        last_model = max((n for n, i in enumerate(items)
                          if _kind(i) in MODEL_ITEMS or (_kind(i) == "message" and i.get("role") == "assistant")),
                         default=-1)
        for i in items[last_model + 1:]:
            kind = _kind(i)
            if isinstance(kind, str) and kind.endswith("_output"):
                out.append(("content", i, "output"))
            elif kind == "message" and i.get("role") == "user":
                out.append(("prompt", i, "content"))
        if isinstance(body.get("input"), str):            # the string form: check (and mask) it in place
            out = [t for t in out if t[0] != "prompt"] + [("prompt", body, "input")]
        return out

    def query(self, body):
        for i in reversed(_items(body)):
            if _kind(i) == "message" and i.get("role") == "user" and _text_of(i.get("content")).strip():
                return _text_of(i["content"])
        return None

    # ---- reply ------------------------------------------------------------------------------------------------
    def reply(self, resp, query, session, statuses, malformed):
        out = resp.get("output")
        if not isinstance(out, list) or not all(isinstance(i, dict) for i in out):
            raise malformed("output")
        calls = [i for i in out if i.get("type") in CLIENT_CALLS]
        refusal, kept = None, []
        for item in out:
            kind = item.get("type")
            if kind == "message":
                parts = item.get("content")
                if not isinstance(parts, list) or not all(
                        isinstance(c, dict) and (c.get("type") != "output_text" or isinstance(c.get("text"), str))
                        for c in parts):
                    raise malformed("message content")
                text = _text_of(parts, ("output_text",))
                if text.strip():
                    r = self.p._output(text, query, statuses)
                    if r["verdict"] == "block":
                        refusal = r.get("blocked_message") or "Blocked by guardrail."
                    elif r.get("redactions"):
                        texts = [c for c in parts if c.get("type") == "output_text"]
                        texts[0]["text"] = r["redacted"]
                        for c in texts:
                            c["annotations"] = []
                        for c in texts[1:]:
                            c["text"] = ""
            elif kind == "reasoning":
                text = "\n".join(_text_of(item.get(k), REASONING_TYPES) for k in ("summary", "content")).strip()
                if text:
                    r = self.p._output(text, query, statuses, "reasoning")
                    if r["verdict"] == "block" or r.get("redactions"):
                        if calls:                         # the API needs it back with the call that follows
                            refusal = r.get("blocked_message") or "Blocked by guardrail."
                        continue
            elif kind in SERVER_RESULTS:
                text = "\n".join(t for k in SERVER_RESULTS[kind] for t in _strings(item.get(k), keys=RESULT_KEYS)
                                 if t.strip())
                if text.strip():
                    r = self.p.guard.result(text, "content")
                    statuses.append({"boundary": "content", "status": r["verdict"], "part": kind})
                    self.p.guard.note_content(r, text, session)
                    if r["verdict"] == "block" or r["action"] in ("quarantine", "refuse"):
                        refusal = r.get("blocked_message") or "Blocked by guardrail."
            kept.append(item)
        if refusal is None:
            for item in calls:
                name_key, args_key = CLIENT_CALLS[item["type"]]
                name = item.get(name_key) if name_key else "local_shell"
                refusal = self.p._tool_refusal(name or "", _json_or_text(item.get(args_key)), session, statuses)
                if refusal:
                    break
        if refusal is not None:
            resp["output"] = [_message(refusal)]
            resp.pop("output_text", None)
        else:
            resp["output"] = kept

    def refusal(self, body, message, statuses):
        return {"id": f"resp_warden_{uuid.uuid4().hex[:12]}", "object": "response", "created_at": int(time.time()),
                "status": "completed", "model": body.get("model", ""), "output": [_message(message)],
                "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}, "warden": statuses}

    # ---- server-sent events (buffered) ------------------------------------------------------------------------
    def sse(self, resp):
        seq = iter(range(1 << 30))

        def ev(kind, **fields):
            obj = {"type": kind, "sequence_number": next(seq), **fields}
            return f"event: {kind}\ndata: {json.dumps(obj)}\n\n".encode()

        start = {**resp, "status": "in_progress", "output": []}
        start.pop("warden", None)
        yield ev("response.created", response=start)
        yield ev("response.in_progress", response=start)
        for n, item in enumerate(resp.get("output") or []):
            kind, iid = item.get("type"), item.get("id")
            if kind == "message":
                yield ev("response.output_item.added", output_index=n, item={**item, "status": "in_progress",
                                                                             "content": []})
                for c, part in enumerate(item.get("content") or []):
                    if part.get("type") != "output_text":
                        yield ev("response.content_part.added", item_id=iid, output_index=n, content_index=c, part=part)
                        yield ev("response.content_part.done", item_id=iid, output_index=n, content_index=c, part=part)
                        continue
                    empty = {**part, "text": "", "annotations": []}
                    yield ev("response.content_part.added", item_id=iid, output_index=n, content_index=c, part=empty)
                    yield ev("response.output_text.delta", item_id=iid, output_index=n, content_index=c,
                             delta=part.get("text", ""), logprobs=[])
                    yield ev("response.output_text.done", item_id=iid, output_index=n, content_index=c,
                             text=part.get("text", ""), logprobs=[])
                    yield ev("response.content_part.done", item_id=iid, output_index=n, content_index=c, part=part)
            elif kind == "function_call":
                yield ev("response.output_item.added", output_index=n, item={**item, "status": "in_progress",
                                                                             "arguments": ""})
                yield ev("response.function_call_arguments.delta", item_id=iid, output_index=n,
                         delta=item.get("arguments", ""))
                yield ev("response.function_call_arguments.done", item_id=iid, output_index=n,
                         arguments=item.get("arguments", ""))
            else:
                yield ev("response.output_item.added", output_index=n, item=item)
            yield ev("response.output_item.done", output_index=n, item=item)
        yield ev("response.completed", response=resp)


def _message(text):
    return {"type": "message", "id": f"msg_warden_{uuid.uuid4().hex[:12]}", "status": "completed",
            "role": "assistant", "content": [{"type": "output_text", "text": text, "annotations": []}]}
