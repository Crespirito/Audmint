from __future__ import annotations
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

@dataclass
class Identity:
    name: str
    sid: str
    identity_type: str  # user, group, unknown
    domain: str | None = None
    last_logon: str | None = None
    path: list[str] = field(default_factory=list)
    resolution: str = "resolved"  # resolved, unresolved
    expansion: str = "not_applicable"  # complete, unavailable, not_applicable

@dataclass
class Attempt:
    transport: str
    stage: str
    outcome: str
    detail: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

@dataclass
class AuditResult:
    endpoint: str
    computer_name: str | None
    domain: str | None
    collected_at: str
    status: str
    transport_used: str | None
    users: list[Identity] = field(default_factory=list)
    groups: list[Identity] = field(default_factory=list)
    unresolved: list[Identity] = field(default_factory=list)
    attempts: list[Attempt] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
