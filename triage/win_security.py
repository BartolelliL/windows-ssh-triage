"""Section 4a: Antivirus / EDR services, SecurityCenter2, Windows Defender exclusions & threat history."""

from __future__ import annotations

import ctypes
import re
from typing import Any

from .models import TriageReport
from .utils import IS_WINDOWS, is_suspicious_path, run_powershell_json

AV_SVC_RE = re.compile(
    r"(bd|ep|bitdef|defend|windefend|sense|securityhealth|wscsvc|mpssvc|"
    r"kasper|avp|eset|ekrn|mbam|malwarebytes|crowdstrike|csagent|sentinel|"
    r"sophos|norton|symantec|mcafee|avast|avg|cylance|carbonblack|eset)",
    re.IGNORECASE,
)

BROAD_EXCLUSION_RE = re.compile(
    r"^([a-z]:\\?$|c:\\users\\?$|c:\\windows\\?$|c:\\programdata\\?$|%temp%|%appdata%|%localappdata%)",
    re.IGNORECASE,
)


def decode_security_center_state(state: int) -> dict[str, Any]:
    """Decode Windows SecurityCenter2 AntiVirusProduct.productState bitmask."""
    enabled_nibble = (state >> 12) & 0xF
    defs_nibble = (state >> 4) & 0xF
    enabled = enabled_nibble in (1, 2)
    up_to_date = defs_nibble == 0
    return {
        "raw_hex": f"0x{state:06X}",
        "enabled": enabled,
        "up_to_date": up_to_date,
    }


def _collect_av_services(report: TriageReport) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not IS_WINDOWS:
        return results

    from ctypes import wintypes

    SC_MANAGER_ENUMERATE_SERVICE = 0x0004
    SERVICE_WIN32 = 0x00000030
    SERVICE_STATE_ALL = 0x00000003
    SC_ENUM_PROCESS_INFO = 0
    SERVICE_QUERY_CONFIG = 0x0001
    STATE_NAMES = {
        1: "Stopped",
        2: "StartPending",
        3: "StopPending",
        4: "Running",
        5: "ContinuePending",
        6: "PausePending",
        7: "Paused",
    }
    START_NAMES = {0: "Boot", 1: "System", 2: "Auto", 3: "Manual", 4: "Disabled"}

    class SERVICE_STATUS_PROCESS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
            ("dwProcessId", wintypes.DWORD),
            ("dwServiceFlags", wintypes.DWORD),
        ]

    class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
        _fields_ = [
            ("lpServiceName", wintypes.LPWSTR),
            ("lpDisplayName", wintypes.LPWSTR),
            ("ServiceStatusProcess", SERVICE_STATUS_PROCESS),
        ]

    class QUERY_SERVICE_CONFIGW(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwStartType", wintypes.DWORD),
            ("dwErrorControl", wintypes.DWORD),
            ("lpBinaryPathName", wintypes.LPWSTR),
            ("lpLoadOrderGroup", wintypes.LPWSTR),
            ("dwTagId", wintypes.DWORD),
            ("lpDependencies", wintypes.LPWSTR),
            ("lpServiceStartName", wintypes.LPWSTR),
            ("lpDisplayName", wintypes.LPWSTR),
        ]

    advapi32 = ctypes.windll.advapi32
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE
    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.EnumServicesStatusExW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPCWSTR,
    ]
    advapi32.EnumServicesStatusExW.restype = wintypes.BOOL
    advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = wintypes.HANDLE
    advapi32.QueryServiceConfigW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceConfigW.restype = wintypes.BOOL

    h_scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE)
    if not h_scm:
        return results

    try:
        needed = wintypes.DWORD(0)
        count = wintypes.DWORD(0)
        resume = wintypes.DWORD(0)
        advapi32.EnumServicesStatusExW(
            h_scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            0,
            ctypes.byref(needed),
            ctypes.byref(count),
            ctypes.byref(resume),
            None,
        )
        if needed.value == 0:
            return results
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.EnumServicesStatusExW(
            h_scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf,
            needed.value,
            ctypes.byref(needed),
            ctypes.byref(count),
            ctypes.byref(resume),
            None,
        ):
            return results

        arr = (ENUM_SERVICE_STATUS_PROCESSW * count.value).from_buffer(buf)
        for svc in arr:
            sname = svc.lpServiceName or ""
            dname = svc.lpDisplayName or ""
            if not (AV_SVC_RE.search(sname) or AV_SVC_RE.search(dname)):
                continue
            status_str = STATE_NAMES.get(int(svc.ServiceStatusProcess.dwCurrentState), "Unknown")
            start_str = ""
            h_svc = advapi32.OpenServiceW(h_scm, sname, SERVICE_QUERY_CONFIG)
            if h_svc:
                try:
                    c_needed = wintypes.DWORD(0)
                    advapi32.QueryServiceConfigW(h_svc, None, 0, ctypes.byref(c_needed))
                    if c_needed.value > 0:
                        c_buf = ctypes.create_string_buffer(c_needed.value)
                        if advapi32.QueryServiceConfigW(
                            h_svc, c_buf, c_needed.value, ctypes.byref(c_needed)
                        ):
                            cfg = QUERY_SERVICE_CONFIGW.from_buffer(c_buf)
                            start_str = START_NAMES.get(int(cfg.dwStartType), str(cfg.dwStartType))
                finally:
                    advapi32.CloseServiceHandle(h_svc)
            results.append(
                {
                    "name": sname,
                    "display_name": dname,
                    "status": status_str,
                    "start_type": start_str,
                }
            )
    finally:
        advapi32.CloseServiceHandle(h_scm)

    return sorted(results, key=lambda x: x["name"].lower())


def _collect_security_center_av(report: TriageReport) -> list[dict[str, Any]]:
    products: list[dict[str, Any]] = []
    if not IS_WINDOWS:
        return products

    try:
        import win32com.client  # type: ignore

        wmi = win32com.client.GetObject(r"winmgmts:root\SecurityCenter2")
        for item in wmi.ExecQuery("SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct"):
            state_val = int(item.productState or 0)
            decoded = decode_security_center_state(state_val)
            products.append(
                {
                    "name": str(item.displayName or ""),
                    "exe": str(item.pathToSignedProductExe or ""),
                    **decoded,
                }
            )
        return products
    except Exception:
        pass

    data, err = run_powershell_json(
        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | "
        "Select-Object displayName,productState,pathToSignedProductExe | ConvertTo-Json -Compress"
    )
    if err:
        report.add_error("security.security_center", err)
    elif data:
        items = data if isinstance(data, list) else [data]
        for item in items:
            state_val = int(item.get("productState") or 0)
            decoded = decode_security_center_state(state_val)
            products.append(
                {
                    "name": str(item.get("displayName") or ""),
                    "exe": str(item.get("pathToSignedProductExe") or ""),
                    **decoded,
                }
            )
    return products


def _collect_defender_details(report: TriageReport) -> dict[str, Any]:
    defender: dict[str, Any] = {
        "exclusion_paths": [],
        "exclusion_processes": [],
        "exclusion_extensions": [],
        "exclusion_ips": [],
        "realtime_disabled": None,
        "tamper_protection": None,
        "antivirus_enabled": None,
        "recent_threats": [],
        "policy_overrides": {},
        "source": "",
    }
    if not IS_WINDOWS:
        return defender

    # 1) Try WMI root\Microsoft\Windows\Defender (native COM)
    got_wmi = False
    try:
        import win32com.client  # type: ignore

        wmi = win32com.client.GetObject(r"winmgmts:root\Microsoft\Windows\Defender")
        for pref in wmi.ExecQuery("SELECT * FROM MSFT_MpPreference"):
            defender["exclusion_paths"] = list(pref.ExclusionPath or [])
            defender["exclusion_processes"] = list(pref.ExclusionProcess or [])
            defender["exclusion_extensions"] = list(pref.ExclusionExtension or [])
            defender["exclusion_ips"] = list(getattr(pref, "ExclusionIpAddress", None) or [])
            defender["realtime_disabled"] = bool(pref.DisableRealtimeMonitoring)
            defender["source"] = "WMI:MSFT_MpPreference"
            got_wmi = True
            break

        for st in wmi.ExecQuery("SELECT * FROM MSFT_MpComputerStatus"):
            defender["antivirus_enabled"] = bool(getattr(st, "AntivirusEnabled", None))
            defender["tamper_protection"] = getattr(st, "IsTamperProtected", None)
            break

        for thr in wmi.ExecQuery("SELECT * FROM MSFT_MpThreatDetection"):
            defender["recent_threats"].append(
                {
                    "threat_id": str(getattr(thr, "ThreatID", "")),
                    "process": str(getattr(thr, "ProcessName", "") or ""),
                    "resources": list(getattr(thr, "Resources", None) or []),
                    "initial_detection": str(getattr(thr, "InitialDetectionTime", "") or ""),
                    "action_success": getattr(thr, "ActionSuccess", None),
                }
            )
    except Exception:
        pass

    # 2) Fallback: PowerShell Get-MpPreference (handles Defender ACLs cleanly when elevated)
    if not got_wmi:
        ps = (
            "$p = Get-MpPreference -ErrorAction SilentlyContinue; "
            "$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
            "if ($p) { @{ "
            "paths = @($p.ExclusionPath); procs = @($p.ExclusionProcess); "
            "exts = @($p.ExclusionExtension); ips = @($p.ExclusionIpAddress); "
            "rtp_off = $p.DisableRealtimeMonitoring; "
            "av_on = if($s){$s.AntivirusEnabled}else{$null}; "
            "tamper = if($s){$s.IsTamperProtected}else{$null} "
            "} | ConvertTo-Json -Compress }"
        )
        data, err = run_powershell_json(ps)
        if err:
            report.add_error("security.defender_wmi", err)
        elif isinstance(data, dict):
            defender["exclusion_paths"] = [x for x in (data.get("paths") or []) if x]
            defender["exclusion_processes"] = [x for x in (data.get("procs") or []) if x]
            defender["exclusion_extensions"] = [x for x in (data.get("exts") or []) if x]
            defender["exclusion_ips"] = [x for x in (data.get("ips") or []) if x]
            defender["realtime_disabled"] = data.get("rtp_off")
            defender["antivirus_enabled"] = data.get("av_on")
            defender["tamper_protection"] = data.get("tamper")
            defender["source"] = "PowerShell:Get-MpPreference"

    # 3) Always also inspect Registry Defender Policies & Exclusions (catches GPO/malware registry tampering)
    import winreg

    reg_excl_map = [
        ("Paths", "exclusion_paths"),
        ("Processes", "exclusion_processes"),
        ("Extensions", "exclusion_extensions"),
        ("IpAddresses", "exclusion_ips"),
    ]
    for sub, field_name in reg_excl_map:
        for base_path in (
            rf"SOFTWARE\Microsoft\Windows Defender\Exclusions\{sub}",
            rf"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\{sub}",
        ):
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    base_path,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as key:
                    idx = 0
                    while True:
                        try:
                            name, _val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            if name and name not in defender[field_name]:
                                defender[field_name].append(name)
                        except OSError:
                            break
            except OSError:
                pass

    # Check Defender Policy overrides (malware often sets DisableAntiSpyware / DisableRealtimeMonitoring here)
    for pol_path in (
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
    ):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                pol_path,
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        defender["policy_overrides"][f"{pol_path}\\{name}"] = val
                    except OSError:
                        break
        except OSError:
            pass

    return defender


def collect_security(report: TriageReport) -> dict[str, Any]:
    av_services = _collect_av_services(report)
    av_products = _collect_security_center_av(report)
    defender = _collect_defender_details(report)

    # Evaluate alerts
    any_av_enabled = any(p.get("enabled") for p in av_products)
    if av_products and not any_av_enabled:
        report.add_alert(
            "CRITICAL",
            "Sicurezza / Antivirus",
            "Nessun Antivirus risulta ATTIVO in SecurityCenter2!",
            f"Prodotti registrati: {[p['name'] + '(' + str(p['enabled']) + ')' for p in av_products]}",
            {"products": av_products},
        )

    for excl in defender["exclusion_paths"]:
        sev = (
            "CRITICAL"
            if (is_suspicious_path(excl) or BROAD_EXCLUSION_RE.search(excl))
            else "HIGH"
        )
        report.add_alert(
            sev,
            "Sicurezza / Esclusioni Defender",
            f"Esclusione percorso Windows Defender rilevata: {excl}",
            f"ExclusionPath={excl} (tecnica comune usata da malware per nascondersi)",
            {"exclusion_path": excl},
        )

    for proc_ex in defender["exclusion_processes"]:
        report.add_alert(
            "HIGH",
            "Sicurezza / Esclusioni Defender",
            f"Esclusione processo Windows Defender: {proc_ex}",
            f"ExclusionProcess={proc_ex}",
            {"exclusion_process": proc_ex},
        )

    for ext_ex in defender["exclusion_extensions"]:
        sev = (
            "CRITICAL"
            if ext_ex.lower().lstrip(".") in ("exe", "dll", "ps1", "bat", "vbs", "js", "hta", "msi")
            else "HIGH"
        )
        report.add_alert(
            sev,
            "Sicurezza / Esclusioni Defender",
            f"Esclusione estensione Windows Defender: {ext_ex}",
            f"ExclusionExtension={ext_ex}",
            {"exclusion_extension": ext_ex},
        )

    if defender["policy_overrides"]:
        for k, v in defender["policy_overrides"].items():
            if any(
                bad in k.lower()
                for bad in ("disableantispyware", "disablerealtimemonitoring", "disablebehaviormonitoring")
            ) and str(v) == "1":
                report.add_alert(
                    "CRITICAL",
                    "Sicurezza / Defender Tampering",
                    f"Policy disabilita Windows Defender: {k} = {v}",
                    f"Chiave registro policy: {k} = {v}",
                    {"key": k, "value": v},
                )

    if defender["recent_threats"]:
        report.add_alert(
            "HIGH",
            "Sicurezza / Rilevamenti Defender",
            f"Windows Defender ha registrato {len(defender['recent_threats'])} rilevamenti minacce",
            f"Primo rilevamento: {defender['recent_threats'][0]}",
            {"count": len(defender["recent_threats"])},
        )

    return {
        "av_services": av_services,
        "security_center_products": av_products,
        "defender": defender,
    }
