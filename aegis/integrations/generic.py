"""GenericWrapper — wrap any agent with Aegis protection.

Works with any agent, any framework. Two ways to use it:

1. Wrap an existing agent object:
    wrapper = GenericWrapper(my_agent_func, agent_name="my-agent")
    result = wrapper.run(prompt="deploy staging")

2. Use the decorator:
    @aegis_protected("my-agent", model="claude-sonnet-4-20250514")
    def my_agent_func(prompt: str) -> str:
        return call_llm(prompt)

    result = my_agent_func(prompt="deploy staging")
    # All calls are now traced, scanned, and policy-checked.
"""

from __future__ import annotations

import functools
import time
import traceback
from typing import Any, Callable, TypeVar

from aegis.core.aegis import Aegis
from aegis.core.agent import PermissionTier
from aegis.core.event import EventType
from aegis.policy.rules import RuleSet

F = TypeVar("F", bound=Callable[..., Any])


class GenericWrapper:
    """Wrap any callable agent with full Aegis protection.

    Provides runtime security scanning, observability tracing,
    policy enforcement, and compliance evidence generation for
    any function or callable that acts as an AI agent.

    Usage:
        def my_agent(prompt: str, tools: list | None = None) -> str:
            return llm.complete(prompt)

        wrapper = GenericWrapper(my_agent, agent_name="deploy-bot")
        result = wrapper.run(prompt="deploy to staging")
        print(wrapper.summary())
        print(wrapper.compliance_report("soc2"))
    """

    def __init__(
        self,
        agent_fn: Callable[..., Any],
        agent_name: str = "generic-agent",
        agent_model: str = "",
        agent_framework: str = "generic",
        permission_tier: PermissionTier = PermissionTier.WORKSPACE,
        policy: RuleSet | None = None,
        auto_block: bool = True,
    ):
        self._agent_fn = agent_fn
        self._aegis = Aegis(
            agent_name=agent_name,
            agent_model=agent_model,
            agent_framework=agent_framework,
            permission_tier=permission_tier,
            policy=policy,
            auto_block=auto_block,
        )
        self._call_count: int = 0
        self._total_duration_ms: float = 0.0
        self._last_result: Any = None
        self._last_error: str | None = None

    @property
    def aegis(self) -> Aegis:
        """Access the underlying Aegis instance for advanced configuration."""
        return self._aegis

    @property
    def call_count(self) -> int:
        return self._call_count

    def run(self, session_name: str = "generic-session", **kwargs: Any) -> Any:
        """Execute the wrapped agent function with full Aegis protection.

        All keyword arguments are forwarded to the wrapped function.
        The execution is traced, security-scanned, and policy-checked.

        Returns:
            Whatever the wrapped function returns.

        Raises:
            Any exception the wrapped function raises (after recording it).
        """
        self._call_count += 1
        self._last_error = None

        with self._aegis.session(session_name) as ctx:
            # Record the tool call (the agent invocation itself)
            prompt_content = kwargs.get("prompt", kwargs.get("input", str(kwargs)))
            ctx.llm_request(
                prompt=str(prompt_content)[:500],
                model=self._aegis.agent.identity.model,
            )

            # Record each kwarg as metadata for observability
            ctx.tool_call(
                tool_name=f"agent.{self._aegis.agent.name}",
                **{k: str(v)[:200] for k, v in kwargs.items()},
            )

            start = time.monotonic()
            try:
                result = self._agent_fn(**kwargs)
                duration_ms = (time.monotonic() - start) * 1000
                self._total_duration_ms += duration_ms

                # Record the response
                ctx.llm_response(
                    content=str(result)[:500],
                    model=self._aegis.agent.identity.model,
                )
                ctx.tool_result(output=str(result)[:500])

                self._last_result = result
                return result

            except Exception as exc:
                duration_ms = (time.monotonic() - start) * 1000
                self._total_duration_ms += duration_ms
                self._last_error = str(exc)

                ctx.tool_result(error=str(exc))
                raise

    def run_with_tools(
        self,
        session_name: str = "tool-session",
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Execute the agent with tool-use tracking.

        If the agent returns tool calls, each one is individually
        recorded and security-scanned.
        """
        self._call_count += 1

        with self._aegis.session(session_name) as ctx:
            prompt = kwargs.get("prompt", str(kwargs))
            ctx.llm_request(prompt=str(prompt)[:500], model=self._aegis.agent.identity.model)

            if tools:
                for tool in tools:
                    tool_name = tool.get("name", tool.get("function", {}).get("name", "unknown"))
                    ctx.tool_call(tool_name=tool_name, **tool)

            start = time.monotonic()
            try:
                result = self._agent_fn(**kwargs)
                duration_ms = (time.monotonic() - start) * 1000
                self._total_duration_ms += duration_ms

                # If result contains tool_calls, record each one
                if hasattr(result, "tool_calls") and result.tool_calls:
                    for tc in result.tool_calls:
                        name = getattr(tc, "name", getattr(tc.function, "name", "unknown"))
                        args = getattr(tc, "arguments", getattr(tc.function, "arguments", {}))
                        if isinstance(args, str):
                            args = {"raw": args}
                        ctx.tool_call(tool_name=name, **args)

                ctx.llm_response(content=str(result)[:500], model=self._aegis.agent.identity.model)
                self._last_result = result
                return result

            except Exception as exc:
                ctx.tool_result(error=str(exc))
                raise

    def summary(self) -> dict[str, Any]:
        """Get a full summary including wrapper-level stats."""
        base = self._aegis.summary()
        base["wrapper"] = {
            "call_count": self._call_count,
            "total_duration_ms": round(self._total_duration_ms, 2),
            "avg_duration_ms": round(self._total_duration_ms / max(self._call_count, 1), 2),
            "last_error": self._last_error,
        }
        return base

    def compliance_report(self, framework: str = "soc2") -> dict[str, Any]:
        """Generate a compliance report."""
        return self._aegis.compliance_report(framework=framework)


def aegis_protected(
    agent_name: str = "unnamed",
    model: str = "",
    framework: str = "generic",
    permission_tier: PermissionTier = PermissionTier.WORKSPACE,
    policy: RuleSet | None = None,
    auto_block: bool = True,
) -> Callable[[F], F]:
    """Decorator that wraps any function with Aegis protection.

    Usage:
        @aegis_protected("my-agent", model="claude-sonnet-4-20250514")
        def my_agent(prompt: str) -> str:
            return llm.complete(prompt)

        result = my_agent(prompt="hello")

        # Access Aegis data via the attached attributes:
        print(my_agent.aegis_summary())
        print(my_agent.aegis_report("soc2"))
    """

    def decorator(fn: F) -> F:
        wrapper_instance = GenericWrapper(
            agent_fn=fn,
            agent_name=agent_name,
            agent_model=model,
            agent_framework=framework,
            permission_tier=permission_tier,
            policy=policy,
            auto_block=auto_block,
        )

        @functools.wraps(fn)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            # Convert positional args to kwargs using function signature
            import inspect

            sig = inspect.signature(fn)
            params = list(sig.parameters.keys())
            merged_kwargs = dict(kwargs)
            for i, arg in enumerate(args):
                if i < len(params):
                    merged_kwargs[params[i]] = arg

            session_name = merged_kwargs.pop("_session_name", "decorated-session")
            return wrapper_instance.run(session_name=session_name, **merged_kwargs)

        # Attach Aegis accessors to the wrapped function
        wrapped.aegis = wrapper_instance.aegis  # type: ignore[attr-defined]
        wrapped.aegis_wrapper = wrapper_instance  # type: ignore[attr-defined]
        wrapped.aegis_summary = wrapper_instance.summary  # type: ignore[attr-defined]
        wrapped.aegis_report = wrapper_instance.compliance_report  # type: ignore[attr-defined]

        return wrapped  # type: ignore[return-value]

    return decorator
