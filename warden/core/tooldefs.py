"""Tool definitions as text to check: an MCP server or plugin can hide instructions in a tool's description or its
parameter schema ("tool poisoning"). Used by the proxy (server/proxy.py) and the MCP gateway
(integrations/mcp_gateway.py).

    tool_definitions(tools) -> [(name, text)]     Chat Completions, Responses, Messages and MCP tools/list shapes
    ToolDefinitions(guard, mode).result(text)     the `content` check of one definition, cached by its hash
"""
import copy
import hashlib
import json
import threading
from collections import OrderedDict

TOOL_CHECKS = ("rules", "full", "off")
SCHEMA_KEYS = ("description", "title", "default", "enum", "examples", "const")
SCHEMA_DEPTH = 10
MAX_CACHED_TOOLS = 4096


def _schema_strings(v, depth=0):
    """The text a parameter schema carries: property names and the strings under SCHEMA_KEYS, at any depth. Past
    SCHEMA_DEPTH the rest is taken whole, as JSON, so nothing is skipped."""
    if depth > SCHEMA_DEPTH:
        return [json.dumps(v, ensure_ascii=False, default=str)]
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [t for x in v for t in _schema_strings(x, depth + 1)]
    if not isinstance(v, dict):
        return []
    out = []
    for k, x in v.items():
        if k in SCHEMA_KEYS:
            out += _schema_strings(x, depth + 1) if isinstance(x, (str, list, dict)) else []
        elif isinstance(x, (dict, list)):
            if k == "properties" and isinstance(x, dict):
                out += [str(name) for name in x]
            out += _schema_strings(x, depth + 1)
    return out


def tool_definitions(tools):
    """(name, text) for each tool a request defines: Chat Completions ({type: function, function: {...}}, custom
    tools), Responses (flat) and Messages ({name, description, input_schema}). The text is the name, the description
    and the schema's strings."""
    if tools is None:
        return []
    if not isinstance(tools, list):
        raise ValueError("tools must be an array")
    out = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        d = next((t[k] for k in ("function", "custom") if isinstance(t.get(k), dict)), t)
        name = str(d.get("name") or t.get("server_label") or t.get("type") or "")
        parts = [name] + [d[k] for k in ("title", "description") if isinstance(d.get(k), str)]
        for key in ("parameters", "input_schema", "inputSchema", "outputSchema", "format", "annotations"):
            parts += _schema_strings(d.get(key))
        out.append((name[:100], "\n".join(p for p in parts if p.strip())))
    return out


def tool_descriptions(tools):
    """{name: description} for the tools a request defines (any of the shapes tool_definitions reads), for the
    task-alignment check. Never raises."""
    out = {}
    for t in tools if isinstance(tools, list) else []:
        if isinstance(t, dict):
            d = next((t[k] for k in ("function", "custom") if isinstance(t.get(k), dict)), t)
            if isinstance(d.get("name"), str) and isinstance(d.get("description"), str):
                out[d["name"]] = d["description"]
    return out


class ToolDefinitions:
    """Checks tool definitions as `content`. mode: "rules" (rules only: clients resend every definition each turn),
    "full" (the model too) or "off". Verdicts are cached by the definition's hash. With the model, the questions are
    the content boundary's `definition_questions` when set: a tool description is always written for an AI, so the
    content questions about text aimed at an AI fit it badly."""

    def __init__(self, guard, mode="rules"):
        if mode not in TOOL_CHECKS:
            raise ValueError("check_tools must be rules, full or off")
        self.guard, self.mode = guard, mode
        self._cache, self._lock = OrderedDict(), threading.Lock()

    def _policy(self):
        pol = self.guard.policy
        qs = pol.cfg["boundaries"]["content"].get("definition_questions")
        if not qs:
            return pol
        if getattr(self, "_for", None) is not pol:
            from .policy import Policy
            cfg = copy.deepcopy(pol.cfg)
            cfg["boundaries"]["content"]["questions"] = list(qs)
            self._derived, self._for = Policy.from_dict(cfg, name=pol.name), pol
        return self._derived

    def _check(self, text):
        if self.mode != "full":
            return self.guard.result(text, "content", use_model=False)
        from .pipeline import events
        res = None
        for ev in events(text, "content", self._policy(), self.guard._backend(), True, False, None):
            if ev["type"] == "result":
                res = ev["result"]
        return res

    def result(self, text):
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
        r = self._check(text)
        with self._lock:
            self._cache[key] = r
            while len(self._cache) > MAX_CACHED_TOOLS:
                self._cache.popitem(last=False)
        return r
