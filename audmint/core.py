from __future__ import annotations
from datetime import datetime, timezone
from .models import AuditResult, Identity

ADMINISTRATORS_SID = "S-1-5-32-544"

class AuditAccumulator:
    """Acumula identidades y calcula el estado sin confundir vacío con éxito."""
    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.users: dict[tuple[str, tuple[str, ...]], Identity] = {}
        self.groups: dict[tuple[str, tuple[str, ...]], Identity] = {}
        self.unresolved: dict[tuple[str, tuple[str, ...]], Identity] = {}
        self.errors: list[str] = []
        self.limitations: list[str] = []
        self.any_data = False
        self.root_read = False

    def add_identity(self, item: Identity) -> None:
        self.any_data = True
        if item.identity_type == "user":
            self.users[(item.sid, tuple(item.path))] = item
        elif item.identity_type == "group":
            self.groups[(item.sid, tuple(item.path))] = item
        else:
            # No clasificamos un SID desconocido como grupo: se conserva aparte.
            self.unresolved[(item.sid, tuple(item.path))] = item

    def status(self) -> str:
        if not self.root_read:
            return "failed"
        if self.errors or self.limitations:
            return "partial"
        return "complete"

    def result(self, computer_name=None, domain=None, transport_used=None, attempts=None) -> AuditResult:
        return AuditResult(
            endpoint=self.endpoint,
            computer_name=computer_name,
            domain=domain,
            collected_at=datetime.now(timezone.utc).isoformat(),
            status=self.status(),
            transport_used=transport_used,
            users=list(self.users.values()),
            groups=list(self.groups.values()),
            unresolved=list(self.unresolved.values()),
            attempts=attempts or [],
            errors=self.errors,
            limitations=self.limitations,
        )
