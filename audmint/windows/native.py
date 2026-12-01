from __future__ import annotations

from datetime import datetime, timezone

from ..core import ADMINISTRATORS_SID, AuditAccumulator
from ..models import Attempt, Identity
from .native_api import NativeWindowsApi, WindowsApiError


class WindowsCollectionError(RuntimeError):
    pass


class WindowsNativeCollector:
    """Consulta Administrators usando las APIs nativas de Windows, solo lectura."""

    def __init__(self, target: str, username: str, password: str, domain: str = "", api=None):
        self.target = target
        self.username = username
        self.password = password
        self.domain = domain
        self.api = api
        self.acc = AuditAccumulator(target)
        self.attempts: list[Attempt] = []
        self._local_account_domain_sid: str | None = None
        self._connected = False
        self._domain_controller: str | None = None

    def _record(self, stage: str, outcome: str, detail: str = "") -> None:
        self.attempts.append(Attempt("Windows API", stage, outcome, detail))

    @staticmethod
    def _kind_from_sid_use(sid_use: int) -> str:
        if sid_use == 1:
            return "user"
        if sid_use == 4:
            return "alias"
        if sid_use in (2, 5):
            return "group"
        return "unknown"

    def _api_instance(self):
        if self.api is None:
            self.api = NativeWindowsApi()
        return self.api

    def _resolve(self, sid: str, fallback: dict | None = None) -> dict:
        lookup_errors = []
        servers = list(dict.fromkeys(server for server in (self.target, self._domain_controller) if server))
        for server in servers:
            try:
                info = self.api.lookup_sid(sid, server)
                if info and info.get("name"):
                    return info
            except Exception as exc:
                lookup_errors.append(str(exc))
        if lookup_errors:
            self.acc.limitations.append(f"No se pudo resolver el SID {sid}: {'; '.join(lookup_errors)}")
        if fallback:
            sid_use = int(fallback.get("sid_use", 0) or 0)
            kind = self._kind_from_sid_use(sid_use)
            name = fallback.get("name") or "No resuelto"
            return {
                "name": name,
                "domain": fallback.get("domain"),
                "type": kind,
            }
        return {"name": "No resuelto", "domain": None, "type": "unknown"}

    def _last_logon(self, sid: str, name: str) -> str | None:
        if not self._local_account_domain_sid or not sid.startswith(self._local_account_domain_sid + "-"):
            return None
        try:
            seconds = self.api.get_user_last_logon(self.target, name)
            if not seconds:
                return None
            return datetime.fromtimestamp(int(seconds), timezone.utc).isoformat()
        except Exception as exc:
            self.acc.limitations.append(f"No se pudo obtener LastLogon para {sid}: {exc}")
            return None

    def _walk(self, sid: str, path: list[str], depth: int = 0, stack: frozenset[str] = frozenset(), fallback: dict | None = None) -> None:
        if sid in stack:
            self.acc.limitations.append(f"Se detectó un ciclo de pertenencia al recorrer {sid}")
            return
        if depth > 32:
            self.acc.limitations.append(f"Se alcanzó el límite de profundidad al recorrer {sid}")
            return

        resolved = self._resolve(sid, fallback)
        name = resolved.get("name") or "No resuelto"
        domain = resolved.get("domain")
        kind = resolved.get("type", "unknown")
        full_name = f"{domain}\\{name}" if domain else name
        current_path = path + [full_name]
        next_stack = stack | {sid}

        if kind in ("group", "alias"):
            # Solo los alias locales (SidTypeAlias) pueden expandirse mediante
            # NetLocalGroupGetMembers. Los grupos globales requieren consultar el DC.
            sid_use = int((fallback or {}).get("sid_use", 0) or 0)
            is_local_alias = kind == "alias" or sid_use == 4

            item = Identity(
                name=name, sid=sid, identity_type="group", domain=domain,
                path=current_path, resolution="resolved" if name != "No resuelto" else "unresolved",
            )
            try:
                if is_local_alias:
                    group_server = self._domain_controller if domain and self._domain_controller else self.target
                    members = self.api.get_local_group_members(group_server, name)
                elif domain and self._domain_controller:
                    members = self.api.get_domain_group_members(self._domain_controller, domain, name)
                else:
                    raise RuntimeError("No hay controlador de dominio localizado para expandir el grupo")
                item.expansion = "complete"
                self.acc.add_identity(item)
            except Exception as exc:
                item.expansion = "unavailable"
                self.acc.add_identity(item)
                self.acc.limitations.append(
                    f"No se pudo desplegar el grupo {full_name}. Puede ser un grupo de ámbito no compatible o existir un problema de consulta/permisos: {exc}"
                )
                return

            resolutions: dict[str, dict] = {}
            for member in members:
                member_sid = str(member["sid"])
                member_info = self._resolve(member_sid, member)
                member_kind = member_info.get("type", "unknown")
                if member_kind in ("group", "alias"):
                    # El dato SID_NAME_USE del propio resultado identifica alias local.
                    self._walk(member_sid, current_path, depth + 1, next_stack, member)
                else:
                    member_name = member_info.get("name") or "No resuelto"
                    member_domain = member_info.get("domain")
                    member_path = current_path + [f"{member_domain}\\{member_name}" if member_domain else member_name]
                    identity_type = "user" if member_kind == "user" else "unknown"
                    identity = Identity(
                        name=member_name, sid=member_sid, identity_type=identity_type,
                        domain=member_domain,
                        last_logon=self._last_logon(member_sid, member_name) if identity_type == "user" else None,
                        path=member_path,
                        resolution="resolved" if member_name != "No resuelto" else "unresolved",
                    )
                    self.acc.add_identity(identity)
                    if identity_type == "unknown":
                        self.acc.limitations.append(f"No se pudo determinar el tipo o resolver el SID {member_sid}")
            return

        identity_type = "user" if kind == "user" else "unknown"
        self.acc.add_identity(Identity(
            name=name, sid=sid, identity_type=identity_type, domain=domain,
            last_logon=self._last_logon(sid, name) if identity_type == "user" else None,
            path=current_path,
            resolution="resolved" if name != "No resuelto" else "unresolved",
        ))
        if identity_type == "unknown":
            self.acc.limitations.append(f"No se pudo determinar el tipo o resolver el SID {sid}")

    def collect(self):
        try:
            self.api = self._api_instance()
            self.api.connect(self.target, self.username, self.password, self.domain)
            self._connected = True
            self._record("authentication", "success", "Conexión IPC$ autenticada con credenciales explícitas de Windows")

            if self.domain:
                try:
                    self._domain_controller = self.api.locate_domain_controller(self.domain)
                    self._record("domain_controller", "success", f"Controlador localizado: {self._domain_controller}")
                except Exception as exc:
                    self.acc.limitations.append(f"No se pudo localizar un controlador del dominio {self.domain}: {exc}")
                    self._record("domain_controller", "partial", str(exc))
            try:
                self._local_account_domain_sid = self.api.get_local_account_domain_sid(self.target)
                self._record("local_account_domain", "success", "SID de la SAM local consultado")
            except Exception as exc:
                self.acc.limitations.append(f"No se pudo identificar el SID de la SAM local: {exc}")
                self._record("local_account_domain", "partial", str(exc))

            root = self._resolve(ADMINISTRATORS_SID)
            root_name = root.get("name") or "Administrators"
            if root_name == "No resuelto":
                root_name = "Administrators"
                self.acc.limitations.append("No se pudo resolver el nombre localizado del grupo Administrators; se utilizó el nombre predeterminado")

            members = self.api.get_local_group_members(self.target, root_name)
            self.acc.root_read = True
            self._record("administrators_members", "success", f"Miembros directos: {len(members)}")
            for member in members:
                self._walk(str(member["sid"]), [root_name], fallback=member)

        except Exception as exc:
            message = str(exc)
            self.acc.errors.append(message)
            self._record("collection", "failed", message)
        finally:
            if self._connected:
                try:
                    self.api.disconnect()
                    self._record("disconnect", "success", "Conexión IPC$ cerrada")
                except Exception as exc:
                    self.acc.limitations.append(f"No se pudo cerrar la conexión IPC$: {exc}")
                    self._record("disconnect", "partial", str(exc))

        return self.acc.result(
            computer_name=self.target,
            domain=self.domain or None,
            transport_used="Windows Native API",
            attempts=self.attempts,
        )


# Nombre anterior conservado como alias temporal para evitar romper importaciones externas.
SamrSmbCollector = WindowsNativeCollector
