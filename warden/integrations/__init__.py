"""Integrations: thin adapters from agent frameworks' hook points to warden's boundaries.

    claude_code   `warden hook claude-code`: UserPromptSubmit → prompt, PostToolUse → content, PreToolUse → tool_call
    mcp           `warden mcp`: an MCP stdio server with warden_check and warden_tool_call tools
    strands       WardenHooks(HookProvider) for Strands Agents
    litellm       WardenGuardrail(CustomGuardrail) for the LiteLLM proxy
    hermes/       a Hermes plugin (content boundary over web and browser tool results)
    opencode/     an OpenCode plugin (talks to `warden serve`)

Each adapter maps the framework's events onto prompt / content / tool_call / output and does nothing else; the
policy decides.
"""
