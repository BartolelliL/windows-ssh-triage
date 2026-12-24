"""Section 1: Process enumeration, Chrome/Edge command-line audit, LOLBins, and signature checks."""

from __future__ import annotations

import ctypes
import datetime
import os
import re
from typing import Any

from .models import ProcessInfo, TriageReport
from .utils import (
    IS_WINDOWS,
    is_suspicious_path,
    run_powershell_json,
    safe_truncate,
    sha256_file,
)
from .win_signature import verify_signature

BROWSER_EXE_RE = re.compile(r"^(chrome|msedge|brave|opera|firefox)\.exe$", re.IGNORECASE)
CHROME_EDGE_RE = re.compile(r"^(chrome|msedge)\.exe$", re.IGNORECASE)
VALID_CHROME_EDGE_PATH_RE = re.compile(
    r"^C:\\Program Files( \(x86\))?\\(Google\\Chrome|Microsoft\\Edge)\\",
    re.IGNORECASE,
)
SUSPICIOUS_BROWSER_FLAG_RE = re.compile(
    r"(--load-extension|--proxy-server|--proxy-pac-url|--proxy\b|--remote-debug|"
    r"--disable-web-security|--user-data-dir|--disable-extensions-except|"
    r"--ignore-certificate-errors|--headless)",
    re.IGNORECASE,
)

LOLBIN_RE = re.compile(
    r"^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|"
    r"bitsadmin|msiexec|msbuild|installutil|regasm|regsvcs|wmic|schtasks|"
    r"forfiles|pcalua|cmstp|hh)\.exe$",
    re.IGNORECASE,
)

SUSPICIOUS_CMDLINE_RE = re.compile(
    r"(-enc\b|-encodedcommand|-e\s+[A-Za-z0-9+/=]{20,}|frombase64string|"
    r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b|\biex\b|"
    r"invoke-expression|bypass|-w\s+hidden|-windowstyle\s+hidden|-nop\b|"
    r"add-mppreference|exclusionpath|http://|https://|javascript:|vbscript:)",
    re.IGNORECASE,
)

SYSTEM32_ONLY_EXES = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "smss.exe",
    "taskhostw.exe",
    "dwm.exe",
    "runtimebroker.exe",
    "conhost.exe",
}


def _filetime_to_iso(low: int, high: int) -> str:
    ft = (high << 32) | low
    if ft <= 116444736000000000:
        return ""
    unix_ts = (ft - 116444736000000000) / 10_000_000.0
    try:
        dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc).astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def _enumerate_processes_win32() -> list[ProcessInfo]:
    """Enumerate running processes using native Win32/NT APIs."""
    if not IS_WINDOWS:
        return []

    from ctypes import wintypes

    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    TOKEN_QUERY = 0x0008
    TOKEN_USER = 1
    PROCESS_COMMAND_LINE_INFO = 60

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class UNICODE_STRING(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("MaximumLength", wintypes.USHORT),
            ("Buffer", ctypes.c_void_p),
        ]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    kernel32 = ctypes.windll.kernel32
    ntdll = ctypes.windll.ntdll
    advapi32 = ctypes.windll.advapi32

    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    ntdll.NtQueryInformationProcess.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE or not snap:
        return []

    procs: list[ProcessInfo] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            return []

        while True:
            pid = int(entry.th32ProcessID)
            ppid = int(entry.th32ParentProcessID)
            name = entry.szExeFile
            exe_path = ""
            cmdline = ""
            created_at = ""
            username = ""

            if pid not in (0, 4):
                h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h_proc:
                    try:
                        # Executable path
                        buf_len = wintypes.DWORD(32768)
                        path_buf = ctypes.create_unicode_buffer(buf_len.value)
                        if kernel32.QueryFullProcessImageNameW(
                            h_proc, 0, path_buf, ctypes.byref(buf_len)
                        ):
                            exe_path = path_buf.value

                        # Creation time
                        ft_c, ft_e, ft_k, ft_u = FILETIME(), FILETIME(), FILETIME(), FILETIME()
                        if kernel32.GetProcessTimes(
                            h_proc,
                            ctypes.byref(ft_c),
                            ctypes.byref(ft_e),
                            ctypes.byref(ft_k),
                            ctypes.byref(ft_u),
                        ):
                            created_at = _filetime_to_iso(ft_c.dwLowDateTime, ft_c.dwHighDateTime)

                        # Command line via NtQueryInformationProcess(ProcessCommandLineInformation=60)
                        ret_len = wintypes.ULONG(0)
                        cmd_buf_size = 4096
                        cmd_buf = ctypes.create_string_buffer(cmd_buf_size)
                        status = ntdll.NtQueryInformationProcess(
                            h_proc,
                            PROCESS_COMMAND_LINE_INFO,
                            cmd_buf,
                            cmd_buf_size,
                            ctypes.byref(ret_len),
                        )
                        u_status = status & 0xFFFFFFFF
                        if (
                            u_status in (0xC0000004, 0xC0000023, 0x80000005)
                            and 0 < ret_len.value <= 2 * 1024 * 1024
                        ):
                            cmd_buf = ctypes.create_string_buffer(ret_len.value)
                            status = ntdll.NtQueryInformationProcess(
                                h_proc,
                                PROCESS_COMMAND_LINE_INFO,
                                cmd_buf,
                                ret_len.value,
                                ctypes.byref(ret_len),
                            )
                        if status == 0:
                            us = UNICODE_STRING.from_buffer(cmd_buf)
                            if us.Buffer and us.Length > 0:
                                cmdline = ctypes.wstring_at(us.Buffer, us.Length // 2)

                        # Process Owner
                        h_tok = wintypes.HANDLE()
                        if advapi32.OpenProcessToken(h_proc, TOKEN_QUERY, ctypes.byref(h_tok)):
                            try:
                                tok_len = wintypes.DWORD(0)
                                advapi32.GetTokenInformation(
                                    h_tok, TOKEN_USER, None, 0, ctypes.byref(tok_len)
                                )
                                if tok_len.value > 0:
                                    tok_buf = ctypes.create_string_buffer(tok_len.value)
                                    if advapi32.GetTokenInformation(
                                        h_tok,
                                        TOKEN_USER,
                                        tok_buf,
                                        tok_len.value,
                                        ctypes.byref(tok_len),
                                    ):
                                        tu = SID_AND_ATTRIBUTES.from_buffer(tok_buf)
                                        n_len = wintypes.DWORD(256)
                                        d_len = wintypes.DWORD(256)
                                        n_buf = ctypes.create_unicode_buffer(256)
                                        d_buf = ctypes.create_unicode_buffer(256)
                                        sid_type = wintypes.DWORD(0)
                                        if advapi32.LookupAccountSidW(
                                            None,
                                            tu.Sid,
                                            n_buf,
                                            ctypes.byref(n_len),
                                            d_buf,
                                            ctypes.byref(d_len),
                                            ctypes.byref(sid_type),
                                        ):
                                            username = (
                                                f"{d_buf.value}\\{n_buf.value}"
                                                if d_buf.value
                                                else n_buf.value
                                            )
                            finally:
                                kernel32.CloseHandle(h_tok)
                    finally:
                        kernel32.CloseHandle(h_proc)

            procs.append(
                ProcessInfo(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    executable_path=exe_path,
                    command_line=cmdline,
                    username=username,
                    created_at=created_at,
                )
            )
            if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snap)

    return procs


def _enrich_from_wmi(procs: list[ProcessInfo], report: TriageReport) -> list[ProcessInfo]:
    """Enrich missing paths/command lines using WMI Win32_Process (COM or PowerShell fallback)."""
    if not IS_WINDOWS:
        return procs

    wmi_map: dict[int, dict[str, Any]] = {}
    try:
        import win32com.client  # type: ignore

        wmi = win32com.client.GetObject("winmgmts:root\\cimv2")
        for item in wmi.ExecQuery(
            "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"
        ):
            pid = int(item.ProcessId)
            wmi_map[pid] = {
                "ppid": int(item.ParentProcessId or 0),
                "name": str(item.Name or ""),
                "path": str(item.ExecutablePath or ""),
                "cmd": str(item.CommandLine or ""),
            }
    except Exception:
        # Only fall back to PowerShell if Win32 enumeration failed completely
        if not procs:
            data, err = run_powershell_json(
                "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Depth 2 -Compress"
            )
            if err:
                report.add_error("processes.wmi", err)
            elif isinstance(data, list):
                for item in data:
                    pid = int(item.get("ProcessId", 0))
                    wmi_map[pid] = {
                        "ppid": int(item.get("ParentProcessId") or 0),
                        "name": str(item.get("Name") or ""),
                        "path": str(item.get("ExecutablePath") or ""),
                        "cmd": str(item.get("CommandLine") or ""),
                    }
            elif isinstance(data, dict):
                pid = int(data.get("ProcessId", 0))
                wmi_map[pid] = {
                    "ppid": int(data.get("ParentProcessId") or 0),
                    "name": str(data.get("Name") or ""),
                    "path": str(data.get("ExecutablePath") or ""),
                    "cmd": str(data.get("CommandLine") or ""),
                }

    if not procs and wmi_map:
        for pid, info in wmi_map.items():
            procs.append(
                ProcessInfo(
                    pid=pid,
                    ppid=info["ppid"],
                    name=info["name"],
                    executable_path=info["path"],
                    command_line=info["cmd"],
                )
            )
        return procs

    for p in procs:
        w = wmi_map.get(p.pid)
        if not w:
            continue
        if not p.executable_path and w["path"]:
            p.executable_path = w["path"]
        if not p.command_line and w["cmd"]:
            p.command_line = w["cmd"]

    return procs


def _is_benign_chrome_crashpad(p: ProcessInfo) -> bool:
    """Detect standard Chrome/Edge crashpad-handler which legitimately passes --user-data-dir."""
    cmd = p.command_line or ""
    if "--type=crashpad-handler" not in cmd.lower():
        return False
    # If other dangerous flags exist, NOT benign
    other_flags = re.search(
        r"(--load-extension|--proxy|--remote-debug|--disable-web-security|"
        r"--disable-extensions-except|--ignore-certificate-errors)",
        cmd,
        re.IGNORECASE,
    )
    if other_flags:
        return False
    return bool(
        re.search(
            r"\\AppData\\Local\\(Google\\Chrome|Microsoft\\Edge)\\User Data",
            cmd,
            re.IGNORECASE,
        )
    )


def analyze_processes(
    procs: list[ProcessInfo], report: TriageReport, self_pid: int | None = None
) -> dict[str, Any]:
    """Analyze collected processes, verify signatures of unique binaries, and emit alerts."""
    if self_pid is None:
        self_pid = os.getpid()

    pid_to_name = {p.pid: p.name for p in procs}
    for p in procs:
        p.parent_name = pid_to_name.get(p.ppid, "")

    # Verify signatures once per unique executable path
    unique_paths = sorted({p.executable_path for p in procs if p.executable_path}, key=str.lower)
    sig_by_path = {}
    for path in unique_paths:
        sig_by_path[path.lower()] = verify_signature(path)

    for p in procs:
        if p.executable_path:
            p.signature = sig_by_path.get(p.executable_path.lower())

    browser_alerts: list[dict[str, Any]] = []
    chrome_paths: set[str] = set()
    edge_paths: set[str] = set()
    suspicious_procs: list[dict[str, Any]] = []
    unsigned_binaries: list[dict[str, Any]] = []
    seen_unsigned_paths: set[str] = set()

    self_path_lower = ""
    for p in procs:
        if p.pid == self_pid and p.executable_path:
            self_path_lower = p.executable_path.lower()
            break

    for p in procs:
        name_l = (p.name or "").lower()
        path_l = (p.executable_path or "").lower()
        cmd = p.command_line or ""
        is_self = p.pid == self_pid

        if name_l == "chrome.exe" and p.executable_path:
            chrome_paths.add(p.executable_path)
        elif name_l == "msedge.exe" and p.executable_path:
            edge_paths.add(p.executable_path)

        # 1a. Chrome / Edge anomalous paths or hijack flags
        if CHROME_EDGE_RE.match(p.name or ""):
            bad_path = bool(p.executable_path) and not VALID_CHROME_EDGE_PATH_RE.match(
                p.executable_path
            )
            flag_matches = SUSPICIOUS_BROWSER_FLAG_RE.findall(cmd)
            bad_flag = bool(flag_matches)
            benign_crashpad = _is_benign_chrome_crashpad(p)

            if bad_path or bad_flag:
                entry = {
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "parent_name": p.parent_name,
                    "name": p.name,
                    "executable_path": p.executable_path,
                    "command_line": safe_truncate(cmd, 4096),
                    "username": p.username,
                    "bad_path": bad_path,
                    "flags_matched": sorted({f.lower() for f in flag_matches}),
                    "benign_crashpad": benign_crashpad,
                    "signature": p.signature.short_label() if p.signature else "",
                }
                browser_alerts.append(entry)

                if bad_path:
                    p.sha256 = sha256_file(p.executable_path)
                    entry["sha256"] = p.sha256
                    report.add_alert(
                        "CRITICAL",
                        "Processi / Browser",
                        f"{p.name} in percorso anomalo (PID {p.pid})",
                        f"Path={p.executable_path} | Parent={p.parent_name}({p.ppid}) | Sig={entry['signature']} | SHA256={p.sha256}",
                        entry,
                    )
                elif bad_flag and not benign_crashpad:
                    sev = (
                        "CRITICAL"
                        if any(
                            f in ("--load-extension", "--disable-web-security", "--disable-extensions-except", "--remote-debug")
                            for f in entry["flags_matched"]
                        )
                        else "HIGH"
                    )
                    report.add_alert(
                        sev,
                        "Processi / Browser",
                        f"Flag sospetto su {p.name} (PID {p.pid}): {', '.join(entry['flags_matched'])}",
                        f"Parent={p.parent_name}({p.ppid}) | CMD={safe_truncate(cmd, 500)}",
                        entry,
                    )

        # 1b. Masqueraded system processes, active LOLBins, or user-writable path processes
        reasons: list[str] = []
        if name_l in SYSTEM32_ONLY_EXES and path_l:
            expected = f"c:\\windows\\system32\\{name_l}"
            if path_l != expected:
                reasons.append(f"MASQUERADED_SYSTEM_BIN(expected {expected})")
        elif name_l == "explorer.exe" and path_l:
            if path_l not in ("c:\\windows\\explorer.exe", "c:\\windows\\syswow64\\explorer.exe"):
                reasons.append("MASQUERADED_EXPLORER")

        is_lolbin = bool(LOLBIN_RE.match(p.name or ""))
        if is_lolbin:
            reasons.append("LOLBIN_INTERPRETER")
            if SUSPICIOUS_CMDLINE_RE.search(cmd):
                reasons.append("SUSPICIOUS_CMDLINE")

        if is_suspicious_path(p.executable_path):
            reasons.append("USER_WRITABLE_PATH")

        if reasons:
            if is_self:
                reasons.append("SELF_TRIAGE_TOOL")
            if p.executable_path and not is_self:
                if (p.signature and not p.signature.is_valid) or "MASQUERADED" in " ".join(reasons):
                    p.sha256 = sha256_file(p.executable_path)

            item = {
                "pid": p.pid,
                "ppid": p.ppid,
                "parent_name": p.parent_name,
                "name": p.name,
                "executable_path": p.executable_path,
                "command_line": safe_truncate(cmd, 4096),
                "username": p.username,
                "created_at": p.created_at,
                "signature": p.signature.short_label() if p.signature else "",
                "sha256": p.sha256,
                "reasons": reasons,
            }
            suspicious_procs.append(item)

            if not is_self:
                if any(r.startswith("MASQUERADED") for r in reasons):
                    report.add_alert(
                        "CRITICAL",
                        "Processi",
                        f"Processo di sistema mascherato: {p.name} (PID {p.pid})",
                        f"Path={p.executable_path} | Parent={p.parent_name}({p.ppid}) | SHA256={p.sha256}",
                        item,
                    )
                elif "SUSPICIOUS_CMDLINE" in reasons:
                    report.add_alert(
                        "HIGH",
                        "Processi",
                        f"Interprete con command-line sospetta: {p.name} (PID {p.pid})",
                        f"Parent={p.parent_name}({p.ppid}) | CMD={safe_truncate(cmd, 500)}",
                        item,
                    )
                elif "USER_WRITABLE_PATH" in reasons and p.signature and not p.signature.is_valid:
                    report.add_alert(
                        "HIGH",
                        "Processi",
                        f"Binario NON firmato in esecuzione da percorso utente/temp: {p.name} (PID {p.pid})",
                        f"Path={p.executable_path} | Status={p.signature.status} | SHA256={p.sha256}",
                        item,
                    )

        # 1c. Unsigned running binaries (unique by path)
        if p.executable_path and p.signature and not p.signature.is_valid:
            if path_l not in seen_unsigned_paths:
                seen_unsigned_paths.add(path_l)
                digest = sha256_file(p.executable_path)
                is_self_bin = path_l == self_path_lower
                pids_using = [x.pid for x in procs if (x.executable_path or "").lower() == path_l]
                entry = {
                    "path": p.executable_path,
                    "status": p.signature.status,
                    "signer": p.signature.signer,
                    "pids": pids_using,
                    "sha256": digest,
                    "is_self": is_self_bin,
                }
                unsigned_binaries.append(entry)

                if not is_self_bin:
                    if p.signature.status in ("HashMismatch", "Revoked", "Distrusted"):
                        report.add_alert(
                            "CRITICAL",
                            "Firme Digitali",
                            f"Binario in esecuzione con firma COMPROMESSA ({p.signature.status}): {p.name}",
                            f"Path={p.executable_path} | PIDs={pids_using} | SHA256={digest}",
                            entry,
                        )
                    elif not is_suspicious_path(p.executable_path):
                        # (User-writable unsigned binaries already alerted above as HIGH)
                        report.add_alert(
                            "MEDIUM",
                            "Firme Digitali",
                            f"Binario in esecuzione non firmato ({p.signature.status}): {p.name}",
                            f"Path={p.executable_path} | PIDs={pids_using} | SHA256={digest}",
                            entry,
                        )

    pid_map = {
        p.pid: {
            "name": p.name,
            "path": p.executable_path,
            "signature": p.signature.short_label() if p.signature else "",
            "is_valid_sig": p.signature.is_valid if p.signature else None,
        }
        for p in procs
    }

    return {
        "total_count": len(procs),
        "chrome_unique_paths": sorted(chrome_paths),
        "edge_unique_paths": sorted(edge_paths),
        "browser_alerts": browser_alerts,
        "suspicious_processes": suspicious_procs,
        "unsigned_binaries": unsigned_binaries,
        "pid_map": pid_map,
    }


def collect_processes(report: TriageReport) -> dict[str, Any]:
    procs = _enumerate_processes_win32()
    procs = _enrich_from_wmi(procs, report)
    if IS_WINDOWS and not procs:
        report.add_error("processes", "Nessun processo enumerato")
    return analyze_processes(procs, report)
