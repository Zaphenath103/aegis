"""Agent identity and lifecycle management.

Every AI agent monitored by Aegis has a unique identity with:
- Cryptographic ID (no more shared API keys)
- Permission tier (what it's allowed to do)
- Credential scope (what secrets it can access)
- Lifecycle tracking (start, stop, errors)

Addresses the gap: only 21.9% of orgs treat agents as identity-bearing entities.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class PermissionTier(str, Enum):
    """Agent permission tiers — inspired by the Claude Code harness."""

    READ_ONLY = "read_only"
    WORKSPACE = "workspace"
    ELEVATED = "elevated"
    FULL_ACCESS = "full_access"


class AgentStatus(str, Enum):
    """Agent lifecycle status."""

    REGISTERED = "registered"
    ACTIVE = "active"
    PAUSED = "paused"
    TERMINATED = "terminated"
    ERROR = "error"


class AgentIdentity(BaseModel):
    """Unique identity for an AI agent.

    No more shared API keys. Every agent gets a unique identity
    with tracked permissions and credential scope.
    """

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:20])
    name: str
    description: str = ""
    model: str = ""
    framework: str = ""
    permission_tier: PermissionTier = PermissionTier.WORKSPACE
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    # Credential scope
    allowed_tools: list[str] = Field(default_factory=list)
    denied_tools: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    max_actions_per_session: int = 1000

    @property
    def fingerprint(self) -> str:
        """Generate a unique fingerprint for this agent identity."""
        data = f"{self.name}:{self.model}:{self.framework}:{self.permission_tier.value}"
        return hashlib.sha256(data.encode()).hexdigest()[:12]


class Agent(BaseModel):
    """A registered agent with lifecycle tracking."""

    identity: AgentIdentity
    status: AgentStatus = AgentStatus.REGISTERED
    registered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_active_at: datetime | None = None
    session_count: int = 0
    total_events: int = 0
    total_blocked: int = 0
    total_threats: int = 0

    @property
    def id(self) -> str:
        return self.identity.id

    @property
    def name(self) -> str:
        return self.identity.name

    def activate(self) -> None:
        self.status = AgentStatus.ACTIVE
        self.last_active_at = datetime.now(timezone.utc)

    def pause(self) -> None:
        self.status = AgentStatus.PAUSED

    def terminate(self) -> None:
        self.status = AgentStatus.TERMINATED

    def record_event(self, blocked: bool = False, threat: bool = False) -> None:
        self.total_events += 1
        if blocked:
            self.total_blocked += 1
        if threat:
            self.total_threats += 1
        self.last_active_at = datetime.now(timezone.utc)
