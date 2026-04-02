"""TracedAnthropic — drop-in replacement for the Anthropic SDK client.

Intercepts every messages.create() call and emits Aegis events for:
- LLM request/response tracing
- Token usage and cost tracking
- Security scanning of prompts and responses
- Tool-use monitoring
- Compliance evidence generation

Usage:
    from aegis.integrations.anthropic import TracedAnthropic

    client = TracedAnthropic(agent_name="my-claude-agent")
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=1024,
        messages=[{"role": "user", "content": "Hello"}],
    )
    # The call is fully traced — check client.aegis.summary()
"""

from __future__ import annotations

import time
from typing import Any

from aegis.core.aegis import Aegis, SessionContext
from aegis.core.agent import PermissionTier
from aegis.policy.rules import RuleSet

try:
    import anthropic

    _HAS_ANTHROPIC = True
except ImportError:
    _HAS_ANTHROPIC = False


class _TracedMessages:
    """Proxy for anthropic.Anthropic().messages that intercepts create()."""

    def __init__(
        self,
        real_messages: Any,
        aegis: Aegis,
        session_ctx: SessionContext | None = None,
    ):
        self._real = real_messages
        self._aegis = aegis
        self._session_ctx: SessionContext | None = session_ctx

    def create(self, **kwargs: Any) -> Any:
        """Intercept messages.create() with full Aegis tracing."""
        model = kwargs.get("model", "unknown")
        messages = kwargs.get("messages", [])
        max_tokens = kwargs.get("max_tokens", 0)
        tools = kwargs.get("tools", [])

        # Extract the last user message as the prompt content
        prompt_content = ""
        for msg in reversed(messages):
            if msg.get("role") == "user":
                content = msg.get("content", "")
                if isinstance(content, list):
                    text_parts = [
                        p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text"
                    ]
                    prompt_content = " ".join(text_parts)
                else:
                    prompt_content = str(content)
                break

        # Estimate input tokens (rough: 4 chars per token)
        estimated_input_tokens = sum(
            len(str(m.get("content", ""))) // 4 for m in messages
        )

        # Use existing session or create a new one
        if self._session_ctx is not None:
            return self._execute_in_session(
                self._session_ctx, kwargs, model, prompt_content,
                estimated_input_tokens, tools,
            )

        # Create a fresh session for this call
        with self._aegis.session(f"anthropic-{model}") as ctx:
            return self._execute_in_session(
                ctx, kwargs, model, prompt_content,
                estimated_input_tokens, tools,
            )

    def _execute_in_session(
        self,
        ctx: SessionContext,
        kwargs: dict[str, Any],
        model: str,
        prompt_content: str,
        estimated_input_tokens: int,
        tools: list[Any],
    ) -> Any:
        """Run the actual API call within an Aegis session context."""
        # Record the request
        ctx.llm_request(
            prompt=prompt_content[:500],
            model=model,
            tokens=estimated_input_tokens,
        )

        # Record tool definitions if present
        if tools:
            for tool in tools:
                tool_name = tool.get("name", "unknown")
                ctx.tool_call(tool_name=f"anthropic.tool_def.{tool_name}")

        start = time.monotonic()
        try:
            response = self._real.create(**kwargs)
            duration_ms = (time.monotonic() - start) * 1000

            # Extract response content
            response_text = ""
            if hasattr(response, "content"):
                for block in response.content:
                    if hasattr(block, "text"):
                        response_text += block.text
                    elif hasattr(block, "type") and block.type == "tool_use":
                        # Record tool use
                        tool_name = getattr(block, "name", "unknown")
                        tool_input = getattr(block, "input", {})
                        ctx.tool_call(
                            tool_name=f"anthropic.tool_use.{tool_name}",
                            **{k: str(v)[:200] for k, v in (tool_input if isinstance(tool_input, dict) else {}).items()},
                        )

            # Extract token usage
            output_tokens = 0
            input_tokens = estimated_input_tokens
            if hasattr(response, "usage"):
                input_tokens = getattr(response.usage, "input_tokens", input_tokens)
                output_tokens = getattr(response.usage, "output_tokens", 0)

            ctx.llm_response(
                content=response_text[:500],
                model=model,
                tokens=output_tokens,
            )

            return response

        except Exception as exc:
            duration_ms = (time.monotonic() - start) * 1000
            ctx.tool_result(error=f"Anthropic API error: {exc}")
            raise

    def __getattr__(self, name: str) -> Any:
        """Forward any other attribute access to the real messages object."""
        return getattr(self._real, name)


class _TracedBeta:
    """Proxy for anthropic.Anthropic().beta, handling beta.messages etc."""

    def __init__(self, real_beta: Any, aegis: Aegis):
        self._real = real_beta
        self._aegis = aegis

    @property
    def messages(self) -> _TracedMessages:
        return _TracedMessages(self._real.messages, self._aegis)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class TracedAnthropic:
    """Drop-in replacement for anthropic.Anthropic with Aegis tracing.

    All messages.create() calls are intercepted and instrumented with:
    - LLM request/response events
    - Token usage tracking and cost estimation
    - Security scanning of prompts and responses
    - Tool-use monitoring
    - Full audit trail for compliance

    Usage:
        client = TracedAnthropic(agent_name="my-agent")
        response = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1024,
            messages=[{"role": "user", "content": "Hello"}],
        )
        print(client.summary())
        print(client.compliance_report("eu_ai_act"))
    """

    def __init__(
        self,
        agent_name: str = "anthropic-agent",
        agent_model: str = "claude-sonnet-4-20250514",
        permission_tier: PermissionTier = PermissionTier.WORKSPACE,
        policy: RuleSet | None = None,
        auto_block: bool = True,
        **anthropic_kwargs: Any,
    ):
        if not _HAS_ANTHROPIC:
            raise ImportError(
                "The 'anthropic' package is required for TracedAnthropic. "
                "Install it with: pip install anthropic"
            )

        self._aegis = Aegis(
            agent_name=agent_name,
            agent_model=agent_model,
            agent_framework="anthropic",
            permission_tier=permission_tier,
            policy=policy,
            auto_block=auto_block,
        )
        self._client = anthropic.Anthropic(**anthropic_kwargs)
        self._call_count: int = 0

    @property
    def aegis(self) -> Aegis:
        """Access the underlying Aegis instance."""
        return self._aegis

    @property
    def messages(self) -> _TracedMessages:
        """Return a traced messages proxy."""
        self._call_count += 1
        return _TracedMessages(self._client.messages, self._aegis)

    @property
    def beta(self) -> _TracedBeta:
        """Return a traced beta proxy."""
        return _TracedBeta(self._client.beta, self._aegis)

    def session(self, name: str = "anthropic-session") -> Any:
        """Start a named session for grouping multiple API calls."""
        return self._aegis.session(name)

    def summary(self) -> dict[str, Any]:
        """Get the full Aegis summary."""
        result = self._aegis.summary()
        result["integration"] = {
            "type": "anthropic",
            "call_count": self._call_count,
        }
        return result

    def compliance_report(self, framework: str = "soc2") -> dict[str, Any]:
        """Generate a compliance report."""
        return self._aegis.compliance_report(framework=framework)

    def __getattr__(self, name: str) -> Any:
        """Forward any other attribute access to the real Anthropic client."""
        return getattr(self._client, name)
