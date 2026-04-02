"""TracedOpenAI — drop-in replacement for the OpenAI SDK client.

Intercepts every chat.completions.create() call and emits Aegis events for:
- LLM request/response tracing
- Token usage and cost tracking
- Security scanning of prompts and responses
- Tool-use / function-calling monitoring
- Compliance evidence generation

Usage:
    from aegis.integrations.openai import TracedOpenAI

    client = TracedOpenAI(agent_name="my-gpt-agent")
    response = client.chat.completions.create(
        model="gpt-4o",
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
    import openai

    _HAS_OPENAI = True
except ImportError:
    _HAS_OPENAI = False


class _TracedCompletions:
    """Proxy for openai.OpenAI().chat.completions that intercepts create()."""

    def __init__(
        self,
        real_completions: Any,
        aegis: Aegis,
        session_ctx: SessionContext | None = None,
    ):
        self._real = real_completions
        self._aegis = aegis
        self._session_ctx: SessionContext | None = session_ctx

    def create(self, **kwargs: Any) -> Any:
        """Intercept chat.completions.create() with full Aegis tracing."""
        model = kwargs.get("model", "unknown")
        messages = kwargs.get("messages", [])
        tools = kwargs.get("tools", [])
        functions = kwargs.get("functions", [])  # Legacy function calling

        # Extract the last user message as the prompt content
        prompt_content = ""
        for msg in reversed(messages):
            if msg.get("role") == "user":
                content = msg.get("content", "")
                if isinstance(content, list):
                    text_parts = [
                        p.get("text", "") for p in content
                        if isinstance(p, dict) and p.get("type") == "text"
                    ]
                    prompt_content = " ".join(text_parts)
                else:
                    prompt_content = str(content)
                break

        # Estimate input tokens (rough: 4 chars per token)
        estimated_input_tokens = sum(
            len(str(m.get("content", ""))) // 4 for m in messages
        )

        if self._session_ctx is not None:
            return self._execute_in_session(
                self._session_ctx, kwargs, model, prompt_content,
                estimated_input_tokens, tools, functions,
            )

        with self._aegis.session(f"openai-{model}") as ctx:
            return self._execute_in_session(
                ctx, kwargs, model, prompt_content,
                estimated_input_tokens, tools, functions,
            )

    def _execute_in_session(
        self,
        ctx: SessionContext,
        kwargs: dict[str, Any],
        model: str,
        prompt_content: str,
        estimated_input_tokens: int,
        tools: list[Any],
        functions: list[Any],
    ) -> Any:
        """Run the actual API call within an Aegis session context."""
        # Record the LLM request
        ctx.llm_request(
            prompt=prompt_content[:500],
            model=model,
            tokens=estimated_input_tokens,
        )

        # Record tool/function definitions
        all_tools = tools or []
        for tool in all_tools:
            func_def = tool.get("function", tool)
            tool_name = func_def.get("name", "unknown")
            ctx.tool_call(tool_name=f"openai.tool_def.{tool_name}")

        for func in (functions or []):
            func_name = func.get("name", "unknown")
            ctx.tool_call(tool_name=f"openai.function_def.{func_name}")

        start = time.monotonic()
        try:
            response = self._real.create(**kwargs)
            duration_ms = (time.monotonic() - start) * 1000

            # Extract response content
            response_text = ""
            output_tokens = 0
            input_tokens = estimated_input_tokens

            if hasattr(response, "choices") and response.choices:
                choice = response.choices[0]
                message = getattr(choice, "message", None)

                if message:
                    response_text = getattr(message, "content", "") or ""

                    # Record tool calls from the response
                    tool_calls = getattr(message, "tool_calls", None) or []
                    for tc in tool_calls:
                        func = getattr(tc, "function", None)
                        if func:
                            tc_name = getattr(func, "name", "unknown")
                            tc_args_raw = getattr(func, "arguments", "{}")
                            ctx.tool_call(
                                tool_name=f"openai.tool_use.{tc_name}",
                                raw_arguments=str(tc_args_raw)[:200],
                            )

                    # Legacy function_call
                    func_call = getattr(message, "function_call", None)
                    if func_call:
                        fc_name = getattr(func_call, "name", "unknown")
                        fc_args = getattr(func_call, "arguments", "{}")
                        ctx.tool_call(
                            tool_name=f"openai.function_call.{fc_name}",
                            raw_arguments=str(fc_args)[:200],
                        )

            # Extract token usage from response
            usage = getattr(response, "usage", None)
            if usage:
                input_tokens = getattr(usage, "prompt_tokens", input_tokens)
                output_tokens = getattr(usage, "completion_tokens", 0)

            ctx.llm_response(
                content=response_text[:500],
                model=model,
                tokens=output_tokens,
            )

            return response

        except Exception as exc:
            duration_ms = (time.monotonic() - start) * 1000
            ctx.tool_result(error=f"OpenAI API error: {exc}")
            raise

    def __getattr__(self, name: str) -> Any:
        """Forward any other attribute access to the real completions object."""
        return getattr(self._real, name)


class _TracedChat:
    """Proxy for openai.OpenAI().chat."""

    def __init__(self, real_chat: Any, aegis: Aegis):
        self._real = real_chat
        self._aegis = aegis

    @property
    def completions(self) -> _TracedCompletions:
        return _TracedCompletions(self._real.completions, self._aegis)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class _TracedResponses:
    """Proxy for openai.OpenAI().responses (Responses API)."""

    def __init__(self, real_responses: Any, aegis: Aegis):
        self._real = real_responses
        self._aegis = aegis

    def create(self, **kwargs: Any) -> Any:
        """Intercept responses.create() with Aegis tracing."""
        model = kwargs.get("model", "unknown")
        input_content = kwargs.get("input", "")

        prompt_str = ""
        if isinstance(input_content, str):
            prompt_str = input_content
        elif isinstance(input_content, list):
            for item in input_content:
                if isinstance(item, dict) and item.get("role") == "user":
                    content = item.get("content", "")
                    prompt_str = str(content) if not isinstance(content, str) else content
                    break

        with self._aegis.session(f"openai-responses-{model}") as ctx:
            ctx.llm_request(prompt=prompt_str[:500], model=model)

            start = time.monotonic()
            try:
                response = self._real.create(**kwargs)
                duration_ms = (time.monotonic() - start) * 1000

                output_text = ""
                if hasattr(response, "output_text"):
                    output_text = response.output_text or ""
                elif hasattr(response, "output"):
                    output_text = str(response.output)[:500]

                output_tokens = 0
                usage = getattr(response, "usage", None)
                if usage:
                    output_tokens = getattr(usage, "output_tokens", 0)

                ctx.llm_response(content=output_text[:500], model=model, tokens=output_tokens)
                return response

            except Exception as exc:
                ctx.tool_result(error=f"OpenAI Responses API error: {exc}")
                raise

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class TracedOpenAI:
    """Drop-in replacement for openai.OpenAI with Aegis tracing.

    All chat.completions.create() and responses.create() calls are
    intercepted and instrumented with:
    - LLM request/response events
    - Token usage tracking and cost estimation
    - Security scanning of prompts and responses
    - Tool-use and function-calling monitoring
    - Full audit trail for compliance

    Usage:
        client = TracedOpenAI(agent_name="my-agent")
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": "Hello"}],
        )
        print(client.summary())
    """

    def __init__(
        self,
        agent_name: str = "openai-agent",
        agent_model: str = "gpt-4o",
        permission_tier: PermissionTier = PermissionTier.WORKSPACE,
        policy: RuleSet | None = None,
        auto_block: bool = True,
        **openai_kwargs: Any,
    ):
        if not _HAS_OPENAI:
            raise ImportError(
                "The 'openai' package is required for TracedOpenAI. "
                "Install it with: pip install openai"
            )

        self._aegis = Aegis(
            agent_name=agent_name,
            agent_model=agent_model,
            agent_framework="openai",
            permission_tier=permission_tier,
            policy=policy,
            auto_block=auto_block,
        )
        self._client = openai.OpenAI(**openai_kwargs)
        self._call_count: int = 0

    @property
    def aegis(self) -> Aegis:
        """Access the underlying Aegis instance."""
        return self._aegis

    @property
    def chat(self) -> _TracedChat:
        """Return a traced chat proxy."""
        self._call_count += 1
        return _TracedChat(self._client.chat, self._aegis)

    @property
    def responses(self) -> _TracedResponses:
        """Return a traced responses proxy (OpenAI Responses API)."""
        self._call_count += 1
        if hasattr(self._client, "responses"):
            return _TracedResponses(self._client.responses, self._aegis)
        raise AttributeError(
            "responses API not available in this version of the openai package. "
            "Upgrade with: pip install --upgrade openai"
        )

    def session(self, name: str = "openai-session") -> Any:
        """Start a named session for grouping multiple API calls."""
        return self._aegis.session(name)

    def summary(self) -> dict[str, Any]:
        """Get the full Aegis summary."""
        result = self._aegis.summary()
        result["integration"] = {
            "type": "openai",
            "call_count": self._call_count,
        }
        return result

    def compliance_report(self, framework: str = "soc2") -> dict[str, Any]:
        """Generate a compliance report."""
        return self._aegis.compliance_report(framework=framework)

    def __getattr__(self, name: str) -> Any:
        """Forward any other attribute access to the real OpenAI client."""
        return getattr(self._client, name)
