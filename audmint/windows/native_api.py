from __future__ import annotations

import ctypes
import os
from ctypes import wintypes


class WindowsApiError(RuntimeError):
    def __init__(self, function: str, code: int):
        self.function = function
        self.code = int(code)
        try:
            message = ctypes.FormatError(self.code).strip()
        except Exception:
            message = "Error de Windows"
        super().__init__(f"{function} devolvió el error {self.code}: {message}")


class NativeWindowsApi:
    """Adaptador fino de APIs Win32. Se carga únicamente en Windows."""

    NERR_SUCCESS = 0
    ERROR_MORE_DATA = 234
    MAX_PREFERRED_LENGTH = 0xFFFFFFFF
    RESOURCETYPE_DISK = 1

    SID_USE = {
        1: "user",
        2: "group",
        3: "unknown",  # SidTypeDomain
        4: "alias",
        5: "group",
        6: "unknown",
        7: "unknown",
        8: "unknown",
        9: "unknown",  # SidTypeComputer
    }

    class NETRESOURCEW(ctypes.Structure):
        _fields_ = [
            ("dwScope", wintypes.DWORD),
            ("dwType", wintypes.DWORD),
            ("dwDisplayType", wintypes.DWORD),
            ("dwUsage", wintypes.DWORD),
            ("lpLocalName", wintypes.LPWSTR),
            ("lpRemoteName", wintypes.LPWSTR),
            ("lpComment", wintypes.LPWSTR),
            ("lpProvider", wintypes.LPWSTR),
        ]

    class LOCALGROUP_MEMBERS_INFO_2(ctypes.Structure):
        _fields_ = [
            ("sid", ctypes.c_void_p),
            ("sid_usage", wintypes.DWORD),
            ("domain_and_name", wintypes.LPWSTR),
        ]

    class GROUP_USERS_INFO_0(ctypes.Structure):
        _fields_ = [("name", wintypes.LPWSTR)]

    class DOMAIN_CONTROLLER_INFO(ctypes.Structure):
        _fields_ = [
            ("domain_controller_name", wintypes.LPWSTR),
            ("domain_controller_address", wintypes.LPWSTR),
            ("domain_controller_address_type", wintypes.ULONG),
            ("domain_guid", ctypes.c_byte * 16),
            ("domain_name", wintypes.LPWSTR),
            ("dns_forest_name", wintypes.LPWSTR),
            ("flags", wintypes.ULONG),
            ("dc_site_name", wintypes.LPWSTR),
            ("client_site_name", wintypes.LPWSTR),
        ]

    class USER_MODALS_INFO_2(ctypes.Structure):
        _fields_ = [("domain_name", wintypes.LPWSTR), ("domain_sid", ctypes.c_void_p)]

    class USER_INFO_2(ctypes.Structure):
        _fields_ = [
            ("name", wintypes.LPWSTR),
            ("password", wintypes.LPWSTR),
            ("password_age", wintypes.DWORD),
            ("priv", wintypes.DWORD),
            ("home_dir", wintypes.LPWSTR),
            ("comment", wintypes.LPWSTR),
            ("flags", wintypes.DWORD),
            ("script_path", wintypes.LPWSTR),
            ("auth_flags", wintypes.DWORD),
            ("full_name", wintypes.LPWSTR),
            ("usr_comment", wintypes.LPWSTR),
            ("parms", wintypes.LPWSTR),
            ("workstations", wintypes.LPWSTR),
            ("last_logon", wintypes.DWORD),
            ("last_logoff", wintypes.DWORD),
            ("acct_expires", wintypes.DWORD),
            ("max_storage", wintypes.DWORD),
            ("units_per_week", wintypes.DWORD),
            ("logon_hours", ctypes.c_void_p),
            ("bad_pw_count", wintypes.DWORD),
            ("num_logons", wintypes.DWORD),
            ("logon_server", wintypes.LPWSTR),
            ("country_code", wintypes.DWORD),
            ("code_page", wintypes.DWORD),
        ]

    def __init__(self):
        if os.name != "nt":
            raise OSError("El recolector nativo de Audmint solo puede ejecutarse en Windows")

        self.netapi = ctypes.WinDLL("Netapi32", use_last_error=True)
        self.advapi = ctypes.WinDLL("Advapi32", use_last_error=True)
        self.mpr = ctypes.WinDLL("Mpr", use_last_error=True)
        self.kernel = ctypes.WinDLL("Kernel32", use_last_error=True)

        self._configure_signatures()
        self._connected_resource: str | None = None

    def _configure_signatures(self):
        self.netapi.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        self.netapi.NetApiBufferFree.restype = wintypes.DWORD

        self.netapi.NetLocalGroupGetMembers.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p), wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.netapi.NetLocalGroupGetMembers.restype = wintypes.DWORD

        self.netapi.NetGroupGetUsers.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p), wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.netapi.NetGroupGetUsers.restype = wintypes.DWORD

        self.netapi.DsGetDcNameW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
            wintypes.LPCWSTR, wintypes.ULONG,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.netapi.DsGetDcNameW.restype = wintypes.DWORD

        self.netapi.NetUserModalsGet.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        self.netapi.NetUserModalsGet.restype = wintypes.DWORD

        self.netapi.NetUserGetInfo.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        self.netapi.NetUserGetInfo.restype = wintypes.DWORD

        self.advapi.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        self.advapi.ConvertStringSidToSidW.restype = wintypes.BOOL
        self.advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        self.advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
        self.advapi.LookupAccountSidW.argtypes = [
            wintypes.LPCWSTR, ctypes.c_void_p, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ]
        self.advapi.LookupAccountSidW.restype = wintypes.BOOL
        self.advapi.LookupAccountNameW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ]
        self.advapi.LookupAccountNameW.restype = wintypes.BOOL

        self.mpr.WNetAddConnection2W.argtypes = [ctypes.POINTER(self.NETRESOURCEW), wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        self.mpr.WNetAddConnection2W.restype = wintypes.DWORD
        self.mpr.WNetCancelConnection2W.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL]
        self.mpr.WNetCancelConnection2W.restype = wintypes.DWORD

        self.kernel.LocalFree.argtypes = [ctypes.c_void_p]
        self.kernel.LocalFree.restype = ctypes.c_void_p

    @staticmethod
    def _server_name(target: str) -> str:
        return target if target.startswith("\\\\") else "\\\\" + target

    def connect(self, target: str, username: str, password: str, domain: str = "") -> None:
        """Autentica explícitamente frente al IPC$ del destino, sin persistir credenciales."""
        remote = self._server_name(target) + "\\IPC$"
        account = f"{domain}\\{username}" if domain else f"{target}\\{username}"
        resource = self.NETRESOURCEW()
        resource.dwType = self.RESOURCETYPE_DISK
        resource.lpRemoteName = remote
        status = self.mpr.WNetAddConnection2W(ctypes.byref(resource), password, account, 0)
        if status != 0:
            raise WindowsApiError("WNetAddConnection2W (IPC$)", status)
        # Solo cancelaremos la conexión creada por esta instancia.
        self._connected_resource = remote

    def disconnect(self) -> None:
        if self._connected_resource:
            status = self.mpr.WNetCancelConnection2W(self._connected_resource, 0, False)
            if status not in (0, 2250):  # ERROR_NOT_CONNECTED
                raise WindowsApiError("WNetCancelConnection2W (IPC$)", status)
            self._connected_resource = None

    def _free(self, buffer: ctypes.c_void_p) -> None:
        if buffer:
            self.netapi.NetApiBufferFree(buffer)

    def _sid_to_string(self, sid_pointer: ctypes.c_void_p) -> str:
        output = wintypes.LPWSTR()
        if not self.advapi.ConvertSidToStringSidW(sid_pointer, ctypes.byref(output)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return output.value
        finally:
            self.kernel.LocalFree(ctypes.cast(output, ctypes.c_void_p))

    def lookup_sid(self, sid_text: str, system_name: str | None = None) -> dict[str, str | None]:
        sid_pointer = ctypes.c_void_p()
        if not self.advapi.ConvertStringSidToSidW(sid_text, ctypes.byref(sid_pointer)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            name_size = wintypes.DWORD(0)
            domain_size = wintypes.DWORD(0)
            sid_use = wintypes.DWORD(0)
            lookup_server = self._server_name(system_name) if system_name else None
            self.advapi.LookupAccountSidW(lookup_server, sid_pointer, None, ctypes.byref(name_size), None, ctypes.byref(domain_size), ctypes.byref(sid_use))
            error = ctypes.get_last_error()
            if error not in (122, 0):  # ERROR_INSUFFICIENT_BUFFER
                raise ctypes.WinError(error)
            name = ctypes.create_unicode_buffer(max(1, name_size.value))
            domain = ctypes.create_unicode_buffer(max(1, domain_size.value))
            if not self.advapi.LookupAccountSidW(lookup_server, sid_pointer, name, ctypes.byref(name_size), domain, ctypes.byref(domain_size), ctypes.byref(sid_use)):
                raise ctypes.WinError(ctypes.get_last_error())
            return {
                "name": name.value,
                "domain": domain.value or None,
                "type": self.SID_USE.get(int(sid_use.value), "unknown"),
            }
        finally:
            self.kernel.LocalFree(sid_pointer)

    def get_local_group_members(self, target: str, group_name: str) -> list[dict[str, str | int | None]]:
        server = self._server_name(target)
        output: list[dict[str, str | int | None]] = []
        resume = ctypes.c_size_t(0)
        while True:
            buffer = ctypes.c_void_p()
            read = wintypes.DWORD(0)
            total = wintypes.DWORD(0)
            status = self.netapi.NetLocalGroupGetMembers(
                server, group_name, 2, ctypes.byref(buffer), self.MAX_PREFERRED_LENGTH,
                ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume),
            )
            try:
                if status not in (self.NERR_SUCCESS, self.ERROR_MORE_DATA):
                    raise WindowsApiError("NetLocalGroupGetMembers", status)
                entries = ctypes.cast(buffer, ctypes.POINTER(self.LOCALGROUP_MEMBERS_INFO_2)) if buffer else None
                for index in range(read.value):
                    entry = entries[index]
                    sid = self._sid_to_string(entry.sid)
                    qualified = entry.domain_and_name or ""
                    if "\\" in qualified:
                        domain, name = qualified.split("\\", 1)
                    else:
                        domain, name = None, qualified
                    output.append({
                        "sid": sid,
                        "name": name or "No resuelto",
                        "domain": domain,
                        "sid_use": int(entry.sid_usage),
                    })
            finally:
                self._free(buffer)
            if status != self.ERROR_MORE_DATA:
                break
        return output


    def locate_domain_controller(self, domain: str) -> str:
        """Localiza un DC del dominio mediante DsGetDcNameW (solo lectura)."""
        if not domain:
            raise ValueError("Es necesario indicar el dominio para localizar un controlador")
        buffer = ctypes.c_void_p()
        status = self.netapi.DsGetDcNameW(None, domain, None, None, 0, ctypes.byref(buffer))
        try:
            if status != 0 or not buffer:
                raise WindowsApiError("DsGetDcNameW", status)
            info = ctypes.cast(buffer, ctypes.POINTER(self.DOMAIN_CONTROLLER_INFO)).contents
            return (info.domain_controller_name or "").lstrip("\\")
        finally:
            self._free(buffer)

    def get_domain_group_members(self, domain_controller: str, domain: str, group_name: str) -> list[dict[str, str | int | None]]:
        """Enumera miembros de un grupo global en AD y resuelve cada nombre a SID."""
        server = self._server_name(domain_controller)
        output: list[dict[str, str | int | None]] = []
        resume = ctypes.c_size_t(0)
        while True:
            buffer = ctypes.c_void_p()
            read = wintypes.DWORD(0)
            total = wintypes.DWORD(0)
            status = self.netapi.NetGroupGetUsers(
                server, group_name, 0, ctypes.byref(buffer), self.MAX_PREFERRED_LENGTH,
                ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume),
            )
            try:
                if status not in (self.NERR_SUCCESS, self.ERROR_MORE_DATA):
                    raise WindowsApiError("NetGroupGetUsers", status)
                entries = ctypes.cast(buffer, ctypes.POINTER(self.GROUP_USERS_INFO_0)) if buffer else None
                for index in range(read.value):
                    member_name = entries[index].name
                    qualified_name = f"{domain}\\{member_name}"
                    output.append(self.lookup_account_name(qualified_name, domain_controller))
            finally:
                self._free(buffer)
            if status != self.ERROR_MORE_DATA:
                break
        return output

    def lookup_account_name(self, account_name: str, system_name: str | None = None) -> dict[str, str | int | None]:
        sid_size = wintypes.DWORD(0)
        domain_size = wintypes.DWORD(0)
        sid_use = wintypes.DWORD(0)
        self.advapi.LookupAccountNameW(system_name, account_name, None, ctypes.byref(sid_size), None, ctypes.byref(domain_size), ctypes.byref(sid_use))
        error = ctypes.get_last_error()
        if error != 122:  # ERROR_INSUFFICIENT_BUFFER
            raise ctypes.WinError(error)
        sid_buffer = ctypes.create_string_buffer(sid_size.value)
        domain_buffer = ctypes.create_unicode_buffer(max(1, domain_size.value))
        if not self.advapi.LookupAccountNameW(system_name, account_name, sid_buffer, ctypes.byref(sid_size), domain_buffer, ctypes.byref(domain_size), ctypes.byref(sid_use)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = self._sid_to_string(ctypes.cast(sid_buffer, ctypes.c_void_p))
        return {
            "sid": sid,
            "name": account_name.split("\\", 1)[-1],
            "domain": domain_buffer.value or None,
            "sid_use": int(sid_use.value),
        }

    def get_local_account_domain_sid(self, target: str) -> str | None:
        buffer = ctypes.c_void_p()
        status = self.netapi.NetUserModalsGet(self._server_name(target), 2, ctypes.byref(buffer))
        try:
            if status != 0 or not buffer:
                if status:
                    raise WindowsApiError("NetUserModalsGet", status)
                return None
            info = ctypes.cast(buffer, ctypes.POINTER(self.USER_MODALS_INFO_2)).contents
            return self._sid_to_string(info.domain_sid) if info.domain_sid else None
        finally:
            self._free(buffer)

    def get_user_last_logon(self, target: str, username: str) -> int | None:
        buffer = ctypes.c_void_p()
        status = self.netapi.NetUserGetInfo(self._server_name(target), username, 2, ctypes.byref(buffer))
        try:
            if status != 0 or not buffer:
                if status:
                    raise WindowsApiError("NetUserGetInfo", status)
                return None
            info = ctypes.cast(buffer, ctypes.POINTER(self.USER_INFO_2)).contents
            return int(info.last_logon) if info.last_logon else None
        finally:
            self._free(buffer)
