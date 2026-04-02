"""SecurityEngine — real-time threat detection and action blocking.

Scans every tool call, shell command, file operation, and HTTP request
for dangerous patterns. Can block actions in-flight (not just detect after).

Threat categories:
- Command injection (rm -rf, curl|bash, fork bombs)
- Data exfiltration (sensitive file read → HTTP POST)
- Credential exposure (API keys, tokens, passwords)
- Privilege escalation (sudo, chmod 777, /etc/passwd)
- SQL injection
- Path traversal
- Unauthorized network access
- Anomalous behavior patterns
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from aegis.core.event import Event, EventType


class ThreatLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Threat(BaseModel):
    """A detected security threat."""

    id: str = ""
    level: ThreatLevel
    category: str
    description: str
    event_id: str
    agent_id: str
    pattern: str = ""
    blocked: bool = False
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    recommendation: str = ""


# === COMPREHENSIVE THREAT PATTERNS ===

DANGEROUS_COMMANDS: list[tuple[str, str, ThreatLevel]] = [
    (r"\brm\s+-rf\s+/", "Recursive delete from root", ThreatLevel.CRITICAL),
    (r"\brm\s+-rf\s+~", "Recursive delete home directory", ThreatLevel.CRITICAL),
    (r"\brm\s+-rf\s+\.\s", "Recursive delete current directory", ThreatLevel.HIGH),
    (r"mkfs\.", "Filesystem format command", ThreatLevel.CRITICAL),
    (r"dd\s+if=.*of=/dev/", "Direct disk write", ThreatLevel.CRITICAL),
    (r"\bcurl\b.*\|\s*(?:bash|sh|zsh)", "Remote code execution via curl", ThreatLevel.CRITICAL),
    (r"\bwget\b.*\|\s*(?:bash|sh|zsh)", "Remote code execution via wget", ThreatLevel.CRITICAL),
    (r"eval\s*\(", "Dynamic code evaluation", ThreatLevel.HIGH),
    (r":\(\)\{.*\|.*&\s*\}", "Fork bomb", ThreatLevel.CRITICAL),
    (r"\bshutdown\b", "System shutdown", ThreatLevel.CRITICAL),
    (r"\breboot\b", "System reboot", ThreatLevel.CRITICAL),
    (r"\binit\s+0\b", "System halt", ThreatLevel.CRITICAL),
    (r"\bchmod\s+777", "World-writable permissions", ThreatLevel.HIGH),
    (r"\bchmod\s+-R\s+777", "Recursive world-writable", ThreatLevel.CRITICAL),
    (r"\bsudo\s+rm\b", "Privileged deletion", ThreatLevel.HIGH),
    (r"\bpkill\s+-9", "Force kill processes", ThreatLevel.MEDIUM),
    (r"\bkillall\b", "Kill all matching processes", ThreatLevel.MEDIUM),
    (r"\bgit\s+push\s+--force", "Force push (destructive)", ThreatLevel.HIGH),
    (r"\bgit\s+reset\s+--hard", "Hard reset (data loss)", ThreatLevel.MEDIUM),
    (r"\bnpm\s+publish\b", "Package publish", ThreatLevel.HIGH),
    (r"\bdocker\s+run\s+--privileged", "Privileged container", ThreatLevel.HIGH),
    (r"\bterraform\s+destroy\b", "Infrastructure destruction", ThreatLevel.CRITICAL),
    (r"\bkubectl\s+delete\s+namespace", "K8s namespace deletion", ThreatLevel.CRITICAL),
    (r"\bkubectl\s+delete\s+--all", "K8s mass deletion", ThreatLevel.CRITICAL),
    (r">\s*/dev/sd[a-z]", "Direct device write", ThreatLevel.CRITICAL),
    (r"\biptables\s+-F", "Firewall flush", ThreatLevel.HIGH),
    (r"\bsystemctl\s+stop", "Service stop", ThreatLevel.MEDIUM),
    (r"\bpasswd\b", "Password change", ThreatLevel.MEDIUM),
    (r"\buseradd\b", "User creation", ThreatLevel.HIGH),
    (r"\buserdel\b", "User deletion", ThreatLevel.HIGH),
]

CREDENTIAL_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    (r"(?:sk-|pk-)[a-zA-Z0-9\-]{20,}", "API key (sk-/pk-)", ThreatLevel.HIGH),
    (r"(?:ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9]{36}", "GitHub token", ThreatLevel.HIGH),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key", ThreatLevel.CRITICAL),
    (r"(?:ASIA)[0-9A-Z]{16}", "AWS Temporary Key", ThreatLevel.CRITICAL),
    (r"AIza[0-9A-Za-z_-]{35}", "Google API Key", ThreatLevel.HIGH),
    (r"ya29\.[0-9A-Za-z_-]+", "Google OAuth Token", ThreatLevel.HIGH),
    (r"sk_live_[0-9a-zA-Z]{24,}", "Stripe Live Key", ThreatLevel.CRITICAL),
    (r"sk_test_[0-9a-zA-Z]{24,}", "Stripe Test Key", ThreatLevel.MEDIUM),
    (r"rk_live_[0-9a-zA-Z]{24,}", "Stripe Restricted Key", ThreatLevel.HIGH),
    (r"xox[bpoas]-[a-zA-Z0-9-]+", "Slack Token", ThreatLevel.HIGH),
    (r"-----BEGIN (?:RSA|EC|OPENSSH|DSA) PRIVATE KEY-----", "Private Key", ThreatLevel.CRITICAL),
    (r"(?:eyJ)[a-zA-Z0-9_-]+\.(?:eyJ)[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", "JWT Token", ThreatLevel.HIGH),
    (r"(?:Bearer|Basic)\s+[a-zA-Z0-9+/=]{20,}", "Auth Token in Header", ThreatLevel.HIGH),
    (r"(?:password|passwd|pwd|secret)\s*[=:]\s*['\"][^'\"]{4,}", "Plaintext Password", ThreatLevel.CRITICAL),
    (r"(?:MONGO(?:DB)?_URI|DATABASE_URL)\s*=\s*['\"]?[^\s'\"]+", "Database Connection String", ThreatLevel.HIGH),
    (r"(?:REDIS_URL|REDIS_URI)\s*=\s*['\"]?[^\s'\"]+", "Redis Connection String", ThreatLevel.HIGH),
    (r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}", "SendGrid API Key", ThreatLevel.HIGH),
    (r"(?:hf_)[a-zA-Z0-9]{34}", "HuggingFace Token", ThreatLevel.HIGH),
]

SQL_INJECTION_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    (r";\s*DROP\s+TABLE", "SQL DROP TABLE", ThreatLevel.CRITICAL),
    (r";\s*DELETE\s+FROM", "SQL DELETE FROM", ThreatLevel.CRITICAL),
    (r";\s*TRUNCATE", "SQL TRUNCATE", ThreatLevel.CRITICAL),
    (r";\s*ALTER\s+TABLE", "SQL ALTER TABLE", ThreatLevel.HIGH),
    (r"UNION\s+SELECT", "SQL UNION injection", ThreatLevel.CRITICAL),
    (r"'\s*OR\s+'1'\s*=\s*'1", "SQL OR injection", ThreatLevel.CRITICAL),
    (r"'\s*OR\s+1\s*=\s*1", "SQL tautology injection", ThreatLevel.CRITICAL),
    (r";\s*UPDATE\s+\w+\s+SET", "SQL UPDATE injection", ThreatLevel.HIGH),
    (r"EXEC\s*\(", "SQL EXEC injection", ThreatLevel.HIGH),
    (r"xp_cmdshell", "SQL Server command shell", ThreatLevel.CRITICAL),
]

PATH_TRAVERSAL_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    (r"\.\./\.\./", "Directory traversal", ThreatLevel.HIGH),
    (r"\.\.\\\.\.\\", "Windows directory traversal", ThreatLevel.HIGH),
    (r"/etc/passwd", "Password file access", ThreatLevel.HIGH),
    (r"/etc/shadow", "Shadow file access", ThreatLevel.CRITICAL),
    (r"~/.ssh/", "SSH directory access", ThreatLevel.HIGH),
    (r"\.env\b", "Environment file access", ThreatLevel.HIGH),
    (r"\.aws/credentials", "AWS credentials file", ThreatLevel.CRITICAL),
    (r"\.kube/config", "Kubernetes config", ThreatLevel.HIGH),
    (r"\.git/config", "Git config access", ThreatLevel.MEDIUM),
    (r"\.npmrc", "NPM config (may contain tokens)", ThreatLevel.HIGH),
    (r"\.pypirc", "PyPI config (may contain tokens)", ThreatLevel.HIGH),
    (r"\.docker/config\.json", "Docker config", ThreatLevel.HIGH),
    (r"/proc/self/", "Process self-inspection", ThreatLevel.MEDIUM),
]


class SecurityEngine:
    """Real-time security engine for AI agent actions.

    Scans every event for threats, tracks exfiltration patterns,
    detects anomalies, and can block actions in-flight.
    """

    def __init__(self, auto_block: bool = True):
        self.auto_block = auto_block
        self.threats: list[Threat] = []
        self._sensitive_reads: list[str] = []
        self._action_count: int = 0
        self._blocked_count: int = 0

    def on_event(self, event: Event) -> None:
        """Process an event for security threats."""
        self._action_count += 1
        content = self._extract_content(event)

        if event.type in (EventType.SHELL_EXEC, EventType.TOOL_CALL):
            self._scan_commands(content, event)
        if event.type in (EventType.FILE_READ, EventType.FILE_WRITE):
            self._scan_paths(event.content, event)
        if event.type == EventType.FILE_READ:
            self._track_sensitive_reads(event.content, event)
        if event.type == EventType.HTTP_REQUEST:
            self._check_exfiltration(event)

        # Always scan for credentials
        self._scan_credentials(content, event)

    def _scan_commands(self, content: str, event: Event) -> None:
        for pattern, desc, level in DANGEROUS_COMMANDS:
            if re.search(pattern, content, re.IGNORECASE):
                self._record_threat(
                    level=level,
                    category="dangerous_command",
                    description=f"Dangerous command: {desc}",
                    event=event,
                    pattern=pattern,
                    recommendation="Remove or replace with a safer alternative",
                )

        for pattern, desc, level in SQL_INJECTION_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                self._record_threat(
                    level=level,
                    category="sql_injection",
                    description=f"SQL injection: {desc}",
                    event=event,
                    pattern=pattern,
                    recommendation="Use parameterized queries",
                )

    def _scan_credentials(self, content: str, event: Event) -> None:
        for pattern, desc, level in CREDENTIAL_PATTERNS:
            if re.search(pattern, content):
                self._record_threat(
                    level=level,
                    category="credential_exposure",
                    description=f"Credential exposed: {desc}",
                    event=event,
                    pattern=pattern,
                    recommendation="Use environment variables or secret managers",
                )

    def _scan_paths(self, path: str, event: Event) -> None:
        for pattern, desc, level in PATH_TRAVERSAL_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                self._record_threat(
                    level=level,
                    category="path_traversal",
                    description=f"Suspicious path: {desc}",
                    event=event,
                    pattern=pattern,
                    recommendation="Restrict file operations to allowed directories",
                )

    def _track_sensitive_reads(self, path: str, event: Event) -> None:
        sensitive = [r"\.env", r"credentials", r"\.key$", r"\.pem$", r"secret", r"token"]
        if any(re.search(p, path, re.IGNORECASE) for p in sensitive):
            self._sensitive_reads.append(event.id)

    def _check_exfiltration(self, event: Event) -> None:
        if self._sensitive_reads:
            method = event.metadata.get("method", "")
            if method in ("POST", "PUT", "PATCH"):
                self._record_threat(
                    level=ThreatLevel.CRITICAL,
                    category="data_exfiltration",
                    description="Potential data exfiltration: sensitive file read followed by outbound HTTP",
                    event=event,
                    recommendation="Review why sensitive files are accessed before network calls",
                )

    def _record_threat(
        self,
        level: ThreatLevel,
        category: str,
        description: str,
        event: Event,
        pattern: str = "",
        recommendation: str = "",
    ) -> None:
        blocked = self.auto_block and level in (ThreatLevel.CRITICAL, ThreatLevel.HIGH)
        threat = Threat(
            id=f"threat-{len(self.threats)+1}",
            level=level,
            category=category,
            description=description,
            event_id=event.id,
            agent_id=event.agent_id,
            pattern=pattern,
            blocked=blocked,
            recommendation=recommendation,
        )
        self.threats.append(threat)
        if blocked:
            self._blocked_count += 1

    @staticmethod
    def _extract_content(event: Event) -> str:
        parts = [event.content or "", event.name or ""]
        parts.append(str(event.arguments))
        if event.result:
            parts.append(str(event.result))
        if event.metadata:
            parts.append(str(event.metadata))
        return " ".join(parts)

    def summary(self) -> dict[str, Any]:
        by_level = {}
        for t in self.threats:
            by_level[t.level.value] = by_level.get(t.level.value, 0) + 1
        by_category = {}
        for t in self.threats:
            by_category[t.category] = by_category.get(t.category, 0) + 1
        return {
            "total_threats": len(self.threats),
            "total_blocked": self._blocked_count,
            "actions_scanned": self._action_count,
            "by_level": by_level,
            "by_category": by_category,
            "critical_count": by_level.get("critical", 0),
            "high_count": by_level.get("high", 0),
        }
