from audmint.core import AuditAccumulator
from audmint.models import AuditResult, Identity


def test_no_successful_root_query_is_failed_even_when_empty():
    acc = AuditAccumulator("PC-01")
    assert acc.status() == "failed"


def test_successful_empty_query_is_complete():
    acc = AuditAccumulator("PC-01")
    acc.root_read = True
    assert acc.status() == "complete"


def test_any_limitation_makes_result_partial():
    acc = AuditAccumulator("PC-01")
    acc.root_read = True
    acc.limitations.append("group not expanded")
    assert acc.status() == "partial"


def test_user_and_group_are_preserved_separately():
    acc = AuditAccumulator("PC-01")
    acc.root_read = True
    acc.add_identity(Identity("alice", "S-1-5-21-1-2-3-1001", "user", path=["Administrators", "alice"]))
    acc.add_identity(Identity("Support", "S-1-5-21-1-2-3-2001", "group", path=["Administrators", "Support"]))
    assert len(acc.users) == 1
    assert len(acc.groups) == 1
    assert len(acc.unresolved) == 0


def test_unresolved_sid_is_not_misclassified_as_group():
    acc = AuditAccumulator("PC-01")
    acc.root_read = True
    acc.add_identity(Identity("No resuelto", "S-1-5-21-1-2-3-9999", "unknown", resolution="unresolved"))
    assert len(acc.groups) == 0
    assert len(acc.unresolved) == 1
    assert next(iter(acc.unresolved.values())).sid == "S-1-5-21-1-2-3-9999"


def test_same_group_can_be_preserved_through_two_distinct_paths():
    acc = AuditAccumulator("PC-01")
    group_sid = "S-1-5-21-1-2-3-2001"
    acc.add_identity(Identity("Support", group_sid, "group", path=["Administrators", "Tier1", "Support"]))
    acc.add_identity(Identity("Support", group_sid, "group", path=["Administrators", "Tier2", "Support"]))
    assert len(acc.groups) == 2


def test_exporters_create_files_and_include_unresolved(tmp_path):
    from audmint.export import export_csv, export_json
    result = AuditResult(
        endpoint="PC-01", computer_name="PC-01", domain=None,
        collected_at="2026-11-24T00:00:00+00:00", status="partial", transport_used="Windows Native API",
        unresolved=[Identity("No resuelto", "S-1-5-21-1-2-3-9999", "unknown", resolution="unresolved")],
    )
    json_path = tmp_path / "out.json"
    csv_path = tmp_path / "out.csv"
    export_json(result, str(json_path))
    export_csv(result, str(csv_path))
    assert '"unresolved"' in json_path.read_text(encoding="utf-8")
    assert "S-1-5-21-1-2-3-9999" in csv_path.read_text(encoding="utf-8-sig")


class FakeWindowsApi:
    def __init__(self, groups=None, resolutions=None, local_sid="S-1-5-21-1-2-3"):
        self.groups = groups or {}
        self.resolutions = resolutions or {}
        self.local_sid = local_sid
        self.connected = False
        self.disconnected = False

    def connect(self, target, username, password, domain=""):
        self.connected = True

    def disconnect(self):
        self.disconnected = True

    def get_local_account_domain_sid(self, target):
        return self.local_sid

    def lookup_sid(self, sid, system_name=None):
        if sid not in self.resolutions:
            raise OSError("SID no encontrado")
        return self.resolutions[sid]

    def get_local_group_members(self, target, group_name):
        return self.groups.get(group_name, [])

    def get_user_last_logon(self, target, username):
        return 1_700_000_000


def test_native_collector_walks_local_aliases_and_preserves_paths():
    from audmint.windows.native import WindowsNativeCollector

    alias = "S-1-5-21-1-2-3-2001"
    user = "S-1-5-21-1-2-3-1001"
    resolutions = {
        "S-1-5-32-544": {"name": "Administrators", "domain": "BUILTIN", "type": "alias"},
        alias: {"name": "Soporte", "domain": "PC-01", "type": "alias"},
        user: {"name": "alice", "domain": "PC-01", "type": "user"},
    }
    groups = {
        "Administrators": [{"sid": alias, "name": "Soporte", "domain": "PC-01", "sid_use": 4}],
        "Soporte": [{"sid": user, "name": "alice", "domain": "PC-01", "sid_use": 1}],
    }
    api = FakeWindowsApi(groups, resolutions)
    result = WindowsNativeCollector("PC-01", "auditor", "secret", api=api).collect()

    assert result.status == "complete"
    assert len(result.groups) == 1
    assert len(result.users) == 1
    assert result.users[0].path == ["Administrators", "PC-01\\Soporte", "PC-01\\alice"]
    assert result.users[0].last_logon is not None
    assert api.connected and api.disconnected


def test_native_collector_marks_domain_group_as_not_expanded():
    from audmint.windows.native import WindowsNativeCollector

    group_sid = "S-1-5-21-9-8-7-2100"
    resolutions = {
        "S-1-5-32-544": {"name": "Administrators", "domain": "BUILTIN", "type": "alias"},
        group_sid: {"name": "Domain Admins", "domain": "CORP", "type": "group"},
    }
    api = FakeWindowsApi(
        {"Administrators": [{"sid": group_sid, "name": "Domain Admins", "domain": "CORP", "sid_use": 2}]},
        resolutions,
    )
    result = WindowsNativeCollector("PC-01", "auditor", "secret", api=api).collect()
    assert result.status == "partial"
    assert len(result.groups) == 1
    assert result.groups[0].expansion == "unavailable"
    assert any("controlador de dominio" in item for item in result.limitations)


def test_native_collector_keeps_unresolved_sid():
    from audmint.windows.native import WindowsNativeCollector

    unknown = "S-1-5-21-1-2-3-9999"
    resolutions = {"S-1-5-32-544": {"name": "Administrators", "domain": "BUILTIN", "type": "alias"}}
    api = FakeWindowsApi(
        {"Administrators": [{"sid": unknown, "name": "No resuelto", "domain": None, "sid_use": 8}]},
        resolutions,
    )
    result = WindowsNativeCollector("PC-01", "auditor", "secret", api=api).collect()
    assert result.status == "partial"
    assert len(result.unresolved) == 1
    assert result.unresolved[0].sid == unknown


def test_native_collector_detects_cycles():
    from audmint.windows.native import WindowsNativeCollector

    sid_a = "S-1-5-21-1-2-3-2001"
    sid_b = "S-1-5-21-1-2-3-2002"
    resolutions = {
        "S-1-5-32-544": {"name": "Administrators", "domain": "BUILTIN", "type": "alias"},
        sid_a: {"name": "A", "domain": "PC-01", "type": "alias"},
        sid_b: {"name": "B", "domain": "PC-01", "type": "alias"},
    }
    groups = {
        "Administrators": [{"sid": sid_a, "name": "A", "domain": "PC-01", "sid_use": 4}],
        "A": [{"sid": sid_b, "name": "B", "domain": "PC-01", "sid_use": 4}],
        "B": [{"sid": sid_a, "name": "A", "domain": "PC-01", "sid_use": 4}],
    }
    result = WindowsNativeCollector("PC-01", "auditor", "secret", api=FakeWindowsApi(groups, resolutions)).collect()
    assert result.status == "partial"
    assert len(result.groups) == 2
    assert any("ciclo" in item.lower() for item in result.limitations)


def test_native_collector_classifies_connection_failure_as_failed():
    from audmint.windows.native import WindowsNativeCollector

    class FailedApi(FakeWindowsApi):
        def connect(self, *args, **kwargs):
            raise OSError("credenciales incorrectas")

    result = WindowsNativeCollector("PC-01", "auditor", "bad", api=FailedApi()).collect()
    assert result.status == "failed"
    assert result.errors
    assert not result.attempts == []


def test_native_api_import_does_not_load_windows_dlls_on_non_windows():
    from audmint.windows.native_api import NativeWindowsApi
    import os
    import pytest

    if os.name != "nt":
        with pytest.raises(OSError, match="solo puede ejecutarse en Windows"):
            NativeWindowsApi()


def test_native_collector_expands_domain_group_through_domain_controller():
    from audmint.windows.native import WindowsNativeCollector

    domain_group = "S-1-5-21-9-8-7-2100"
    domain_user = "S-1-5-21-9-8-7-1100"
    resolutions = {
        "S-1-5-32-544": {"name": "Administrators", "domain": "BUILTIN", "type": "alias"},
        domain_group: {"name": "IT-Admins", "domain": "CORP", "type": "group"},
        domain_user: {"name": "alice", "domain": "CORP", "type": "user"},
    }

    class DomainApi(FakeWindowsApi):
        def locate_domain_controller(self, domain):
            assert domain == "CORP"
            return "DC01.corp.example"

        def get_domain_group_members(self, dc, domain, group_name):
            assert dc == "DC01.corp.example"
            assert domain == "CORP"
            assert group_name == "IT-Admins"
            return [{"sid": domain_user, "name": "alice", "domain": "CORP", "sid_use": 1}]

    api = DomainApi(
        {"Administrators": [{"sid": domain_group, "name": "IT-Admins", "domain": "CORP", "sid_use": 2}]},
        resolutions,
    )
    result = WindowsNativeCollector("PC-01", "auditor", "secret", "CORP", api=api).collect()

    assert result.status == "complete"
    assert len(result.groups) == 1
    assert len(result.users) == 1
    assert result.users[0].name == "alice"
    assert result.users[0].path == ["Administrators", "CORP\\IT-Admins", "CORP\\alice"]
    assert any(a.stage == "domain_controller" and a.outcome == "success" for a in result.attempts)
