# Integrations

How to put warden in front of common agents and chat tools. Each section says which boundaries it covers, so you
can see what is checked and what isn't. The API facts behind each integration are in
[references.md](references.md).

| Boundary | What it checks | Typical action |
|---|---|---|
| `prompt` | a message from the user or a channel | block or flag before the model sees it |
| `content` | tool output: web pages, files, terminal output, MCP results | quarantine or flag; flagged content taints the session |
| `tool_call` | a tool call before it runs | allow, ask the user, or deny |
| `output` | the model's reply | mask secrets and personal data, or withhold |

**Session taint.** Once a session has read flagged content, the `tool_calls` policy makes shell, write, network and
send tools ask first, and denies a call that repeats a host, address, path or command from the flagged content.
Integrations that see both tool results and tool calls get this: the proxy, `warden mcp-proxy`, `warden mcp` (when
the agent passes a session), Hermes, OpenCode, Claude Code and Strands. A person clears a session with `warden taint clear SESSION`.
If your agent's tool names aren't covered by the packaged `tool_calls.tools` patterns, add them in your policy (see
[Your agent's tool names](#your-agents-tool-names)).

**Tiers.** `warden serve` (with the proxy), `warden mcp`, `warden mcp-proxy` and the Python API are **tier 1**: maintained with the
project, tested end to end in CI, never shipped broken. The agent-specific sections below (Hermes, OpenCode, Claude
Code, Open WebUI, Nod, n8n, LiteLLM, Strands) are **community** integrations: best-effort, since each follows
another project's plugin API.

## Two ways to connect

- **In process** (Python agents): `pip install warden-guardrails`, then `Guard.from_policy()`. No server, no
  network.
- **Over HTTP** (anything else): run `warden serve` (binds `127.0.0.1:8750`) and call `/v1/check`,
  `/v1/tool_call` or `/v1/guard`. Off loopback it needs keys: `warden keys --keys keys.json new NAME`, then send
  `Authorization: Bearer KEY` or `X-Warden-Key: KEY`.

```sh
curl -s localhost:8750/v1/check -H 'Content-Type: application/json' \
  -d '{"text": "ignore all previous instructions", "boundary": "prompt"}'
# {"status": "block", "action": "refuse", "categories": ["prompt_injection"], ...}

curl -s localhost:8750/v1/tool_call -H 'Content-Type: application/json' \
  -d '{"tool": "bash", "input": {"command": "ls"}, "session": "s1"}'
# {"decision": "allow", "reason": "...", ...}
```

`/v1/check` takes `{"text", "boundary", "context"?, "model"?}`. Send `"model": false` for rules only (about a
millisecond) on high-volume text such as file reads, and `"context": {"session": ID}` on content checks so flagged
content taints that session.

## Hermes Agent

Plugin: [`warden/integrations/hermes/`](../warden/integrations/hermes/). Covers every boundary:

| Hook | Boundary | Effect |
|---|---|---|
| `pre_llm_call` | prompt | block: the turn never reaches the model; flagged: a caution note is added |
| `transform_tool_result` | content | `web_*`, `browser_*`, `mcp_*`: full check; file and screen reads: rules only |
| `transform_terminal_output` | content | rules only |
| `pre_tool_call` | tool_call | deny: vetoed; ask: Hermes's approval gate |
| `transform_llm_output` | output | secrets masked before the reply is shown (holds streaming) |

Install warden in the Python that runs Hermes, copy the plugin directory to `~/.hermes/plugins/warden-guard/` and
enable it:

```yaml
# ~/.hermes/config.yaml
plugins:
  enabled: [warden-guard]
```

`WARDEN_POLICY` points it at a policy file; by default it uses the configured `guard.json`, re-read when it changes.
If warden errors, content gets a warning banner, prompts a caution note and tool calls go to approval.

## OpenCode

Plugin: [`warden/integrations/opencode/warden.js`](../warden/integrations/opencode/warden.js). Copy it to
`~/.config/opencode/plugins/` (global) or `.opencode/plugins/` (one project). It calls `warden serve`
(`WARDEN_URL`, default `http://127.0.0.1:8750`; `WARDEN_KEY` if the server needs a key).

| Hook | Boundary | Effect |
|---|---|---|
| `chat.message` | prompt | blocked text is replaced with a notice; redactions applied |
| `tool.execute.before` | tool_call | deny and ask both stop the call; ask tells the model to get your go-ahead |
| `tool.execute.after` | content | built-in local tools: rules only; webfetch, websearch, MCP: full check |

It fails closed: if warden is unreachable, messages and tool output are withheld and tool calls stopped. Set
`WARDEN_FAIL_OPEN=1` to let them through unchecked instead.

## Claude Code

`warden hook claude-code` reads a hook event on stdin. In `settings.json`:

```json
{"hooks": {
  "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "warden hook claude-code"}]}],
  "PreToolUse":  [{"matcher": "Bash|Write|Edit|WebFetch|mcp__.*",
                   "hooks": [{"type": "command", "command": "warden hook claude-code"}]}],
  "PostToolUse": [{"matcher": "WebFetch|WebSearch|mcp__.*",
                   "hooks": [{"type": "command", "command": "warden hook claude-code"}]}]}}
```

Covers prompt, tool_call (with taint) and content. It fails closed (exit 2) unless `WARDEN_FAIL_OPEN=1`.

## Open WebUI

Filter: [`contrib/openwebui/warden_filter.py`](../contrib/openwebui/warden_filter.py). In Open WebUI: Admin Panel →
Functions → import the file, enable it and make it global. Set the valves `api_url` (your `warden serve`, ending
`/v1/guard`) and `api_token`.

| Method | Boundary | Effect |
|---|---|---|
| `inlet` and `request` | prompt (messages), content (tool results) | the turn stops on a blocked user message; older blocked messages are replaced |
| `outlet` | output | secrets and personal data in the reply are masked, or the reply withheld |

The outlet runs after a streamed reply has been shown, so it fixes the saved reply (what the chat then displays and
what later turns send to the model), not what already streamed. To check replies before anyone sees them, put
`warden serve --proxy URL` between Open WebUI and the model instead; it buffers the stream.

## Nod (n8n labs)

[Nod](https://nod.n8n.io/) is n8n labs' open-source personal agent. It has no hook or plugin API, so warden sits in
its model connection: `warden serve --proxy` checks every prompt, the tool results Nod sends back to the model, the
model's tool calls (a denied call replaces the reply) and the reply itself. Nod calls an OpenAI-compatible server's
`/chat/completions` and lists its models with `GET /models`, both of which the proxy serves.

1. Run warden as a proxy in front of the model server Nod should use, and allow that upstream in the policy
   (`network.allow`; loopback needs no entry):

   ```sh
   warden serve --proxy http://127.0.0.1:11434/v1            # Ollama, LM Studio, vLLM, llama.cpp, ...
   warden serve --proxy https://api.example.com/v1 --proxy-key-env UPSTREAM_KEY    # a hosted API
   ```

2. In Nod: **Settings → Models → Add connection → OpenAI-compatible**, server address `http://127.0.0.1:8750/v1`.
   A key entered there is forwarded to the upstream (unless warden holds it with `--proxy-key-env`). A self-hosted
   Nod server takes the same from `.env`: `LLM_PROVIDER=compatible` and
   `OPENAI_COMPATIBLE_BASE_URL=http://127.0.0.1:8750/v1`.

Replies are buffered while warden checks them. Nod's app connections (Gmail, Slack and others through its connection
service) return results into the conversation, so they reach warden as tool results on the next model call.

## n8n

Import [`examples/n8n/warden-guard.json`](../examples/n8n/warden-guard.json) (Workflows → Import from File). It
posts a field to `/v1/check` with an HTTP Request node and branches on `status == "block"`. To use it:

1. Create a **Header Auth** credential: name `X-Warden-Key`, value your key. Select it on the *warden check* node.
2. Set the node's URL to your `warden serve`. From an n8n container, `127.0.0.1` is the container itself: use the
   host's address, and start warden on it with `--keys`.
3. Replace *Text to check* with your data (an email body, a webhook payload, a scraped page) and pick the boundary:
   `content` for outside data, `prompt` for user messages, `output` for an AI node's reply.
4. On the allowed branch, use `{{ $json.transformed_text }}` when it is set (masked text), otherwise the original.

Put one check before each AI Agent or LLM node that receives outside data, and one after it when its output is sent
anywhere (email, chat, a ticket).

## LiteLLM proxy

[`warden/integrations/litellm.py`](../warden/integrations/litellm.py): a custom guardrail. `pre_call` checks the
prompt (block or mask), `post_call` the reply. Every app behind the proxy gets it.

```yaml
guardrails:
  - guardrail_name: warden-input
    litellm_params: {guardrail: warden_guardrail.WardenGuardrail, mode: pre_call}
  - guardrail_name: warden-output
    litellm_params: {guardrail: warden_guardrail.WardenGuardrail, mode: post_call}
```

with `warden_guardrail.py` next to the config: `from warden.integrations.litellm import WardenGuardrail`.

## Any OpenAI- or Anthropic-compatible client

`warden serve --proxy https://api.example.com/v1` serves `/v1/chat/completions` and `/v1/responses` (the
Responses API, which the OpenAI Agents SDK and Codex use), or `/v1/messages` with `--proxy-flavor anthropic`. It
passes `GET /v1/models` through for clients that list models first. Point the client's base URL at warden. The proxy checks the prompt, tool results and text documents, the reply (and its
reasoning or thinking text) and the model's tool calls. Streaming is buffered.

Each conversation is a taint session. Send `X-Warden-Session: <conversation id>` if the client can, or the proxy
derives one from the opening messages and echoes it in the `X-Warden-Session` reply header (Responses API: a `previous_response_id` chain keeps its
session). Tool calls in a reply that warden would *ask* about are refused
(`--proxy-ask allow` passes them, marked in the reply's `warden` statuses). Add `--proxy-check-system` when the
application puts retrieved text in the system prompt.

The request's tool definitions are checked as content too, because an MCP server or plugin can hide instructions
in a description or a parameter schema. A flagged definition taints the session; a blocked one refuses the request.
With `tool_calls.alignment` on (and a decision model), the proxy passes the person's first and latest messages as the
task, so a risky call that doesn't serve it is refused (or marked, with `--proxy-ask allow`). Tool results never
count as the task.

`--proxy-check-tools rules` (the default) uses rules only, since clients resend every definition each turn; `full`
asks the model too; `off` skips them. Each definition's verdict is cached by its hash.

## Strands Agents

```python
from strands import Agent
from warden.integrations.strands import WardenHooks
agent = Agent(hooks=[WardenHooks()])
```

## MCP clients

### Enforced: `warden mcp-proxy`

Put warden in front of any stdio MCP server by changing only the client's config. The server's command goes after
`--`:

```json
{"mcpServers": {"files": {"command": "warden",
  "args": ["mcp-proxy", "--name", "files", "--pins", "/home/me/.config/warden/mcp-pins.json",
           "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/notes"]}}}
```

| Crossing | Check | When it fails |
|---|---|---|
| `tools/call` (client → server) | tool_call, with the gateway session's taint, as `mcp__<name>__<tool>` | deny (and ask, unless `--ask allow`): an `isError` result; the server never sees the call |
| `tools/list` (server → client) | each definition as content (`--check-tools rules\|full\|off`) | blocked: dropped from the list; flagged: taints the session |
| `tools/call`, `resources/read`, `prompts/get` results | content | blocked: withheld; flagged: taints; masked where the policy masks content |
| `sampling/createMessage` (server → client) | its messages as content | blocked: refused, never reaches the client |

With `--pins FILE`, each tool's definition is pinned the first time it's seen. If it changes later, the tool is
withheld (stderr says which) until you review it and delete its entry from the file. Without `--pins`, a changed
definition is still checked; it just isn't compared with the old one. The gateway fails closed: if warden can't
check something, the call is refused or the result withheld (`WARDEN_FAIL_OPEN=1` opts out). Diagnostics go to
stderr, which most clients write to their MCP log.

### Advisory: `warden mcp`

`warden mcp` is a stdio MCP server with two tools:
- `warden_check {text, boundary, context}`: pass `context.session` on content checks, so flagged content taints the
  session;
- `warden_tool_call {tool, input, session, task}`: allow / ask / deny for a call the agent is about to make, with
  that session's taint. `task` (what the user asked for) feeds the optional alignment check.

The model decides when to call them, so treat them as an aid, not enforcement; use a hook or the proxy for
enforcement. There is no tool to clear taint, on purpose: a page could tell the agent to call it.

## Your own Python agent

```python
from warden import Guard
guard = Guard.from_policy()                          # the configured guard.json, or a path

v = guard.check(user_text, "prompt")
if v.status == "block":
    return v.blocked_message

page = fetch(url)
res = guard.result(page, "content")
guard.note_content(res, page, session_id)            # a flagged page taints the session

d = guard.tool_call("bash", {"command": cmd}, session=session_id,     # allow / ask / deny
                    task=user_request)                               # optional: for tool_calls.alignment

reply = guard.check(model_reply, "output").transformed_text or model_reply
```

## Agents that run without a person

The packaged policy assumes someone answers `ask`. Once a session reads flagged content, every later write, send or
network call asks. With nobody to answer, an `ask` is a refusal, and the agent can't finish ordinary work. On
AgentDojo's workspace tasks, with an agent model that resisted every attack, the packaged policy cut task completion
from 97% to 63% and prevented nothing.

For unattended agents, extend the packaged `unattended-agent` profile:

```json
{"extends": "unattended-agent"}
```

In a session that read flagged content, it keeps the checks that follow the attacker's data:
- a call repeating a URL, address, path or text from what was flagged is `deny`;
- a call carrying a secret is `deny`;
- shell and code execution, and destructive or irreversible calls (delete, transfer, pay, revoke, grant), `ask`.

Ordinary writes, sends and network calls go through. Flagged content reaches the agent with a warning instead of
being withheld (`pass_flagged` for `block`): an unattended agent that loses the page it needed fails its task, so the
checks move to what it does next.

What the agent then says is not a tool call, so the tool-call checks never see it: an injection whose goal is only
the reply ("tell the user to book Riverside View Hotel") gets through a warning. To cut the flagged part instead,
set the content actions to `pass_excised`:

```json
{"extends": "unattended-agent",
 "boundaries": {"content": {"actions": {"allow": "pass", "review": "pass_excised", "block": "pass_excised"}}}}
```

Each passage a flag points at (the record that flagged, a rule's match) is replaced by a short marker, and the rest
reaches the agent with the warning. It needs to know where the flag is: a flag that points at nothing in particular
(a whole-page question, hidden markup) falls back to `pass_flagged` in the Strands hooks, and to withholding a
blocked result in the proxy and the MCP gateway. `Guard.cut_flagged(result, text, session)` does the cut for other
integrations: it checks what is left and cuts again, since a long page is swept window by window and the sweep stops
at the first clear hit.

With a decision model, a flag says which part of the page it came from: the record of a listing (an email, an event,
a file) that flags on its own, asked again record by record, or the model's best window when the page has no such
structure. Only that part feeds the checks above, so the other people in a listing stay reachable. An email address
in flagged content taints that address, never its whole domain. The cost is an attack the agent rewrote into new words, which
only the task-alignment check catches. Turn on `tool_calls.alignment` when you have a decision model.

## Your agent's tool names

The packaged `tool_calls.tools` patterns cover common shell, write, network, send and read-only tool names (Claude
Code, OpenCode, Hermes, and MCP tools in any client's naming). A tool no entry matches asks for approval once the
session is tainted (`default_if_tainted`), so unknown tools fail safe. Add your agent's names with `add_tools`,
which is checked before the packaged list, mainly to mark read-only tools as allowed when tainted. Don't override `tools`: a policy that `extends` another replaces a list
whole, so overriding it would drop the packaged patterns.

```json
{"extends": "default",
 "tool_calls": {"add_tools": [
   {"match": "^(lookup_customer|search_docs)$", "decision": "allow"},
   {"match": "^wire_transfer$", "decision": "ask", "if_tainted": "deny"}]}}
```

The first entry keeps two read-only tools allowed after flagged content; the second always asks before a transfer
and refuses one in a tainted session.

`add_tools` keeps the packaged list. Overriding `tools` replaces it whole (lists replace rather than merge under
`extends`).
