"""Section 3: Persistence audit (Run, Startup, Winlogon, IFEO, AppInit, WMI Fileless, Tasks, Services)."""

from __future__ import annotations

import ctypes
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .models import TriageReport
from .utils import (
    IS_WINDOWS,
    expand_win_env,
    extract_executable_from_command,
    is_suspicious_path,
    run_powershell_json,
    safe_truncate,
    sha256_file,
)
from .win_lnk import parse_lnk_file
from .win_signature import verify_signature

BENIGN_WMI_CONSUMERS = {"scm event log consumer", "bvtconsumer"}
SUSPICIOUS_EXEC_RE = re.compile(
    r"(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)",
    re.IGNORECASE,
)
MS_FOLDER_HIGH_RISK_RE = re.compile(
    r"(powershell|pwsh|wscript|cscript|mshta|certutil|bitsadmin|-enc\b|-encodedcommand|"
    r"frombase64|downloadstring|invoke-webrequest|\biex\b|http://|https://|bypass)",
    re.IGNORECASE,
)
LEGIT_DEFENDER_PLATFORM_RE = re.compile(
    r"^C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\",
    re.IGNORECASE,
)


def _inspect_command_target(cmd: str) -> dict[str, Any]:
    exe = extract_executable_from_command(cmd)
    info = {"executable": exe, "exists": False, "signature": "", "is_valid_sig": None, "sha256": ""}
    if exe and os.path.isfile(exe):
        info["exists"] = True
        sig = verify_signature(exe)
        info["signature"] = sig.short_label()
        info["is_valid_sig"] = sig.is_valid
        if not sig.is_valid:
            info["sha256"] = sha256_file(exe)
    return info


def _collect_run_keys(report: TriageReport) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if not IS_WINDOWS:
        return entries
    import winreg

    targets = [
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", False),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", False),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", True),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", True),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", False),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", False),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", False),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", False),
    ]
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}

    for hive_name, subkey, is_wow32 in targets:
        access = winreg.KEY_READ | (winreg.KEY_WOW64_32KEY if is_wow32 else winreg.KEY_WOW64_64KEY)
        try:
            key = winreg.OpenKey(hives[hive_name], subkey, 0, access)
        except OSError:
            continue
        wow_prefix = "WOW6432Node\\" if is_wow32 else ""
        reg_label = f"{hive_name}:\\{wow_prefix}{subkey}"
        with key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                except OSError:
                    break
                val_str = str(val)
                target = _inspect_command_target(val_str)
                entry = {
                    "registry": reg_label,
                    "name": name,
                    "value": val_str,
                    **target,
                }
                entries.append(entry)

                if SUSPICIOUS_EXEC_RE.search(val_str):
                    report.add_alert(
                        "HIGH",
                        "Persistenza / Run",
                        f"Chiave Run lancia interprete/script: {name}",
                        f"{reg_label} -> {val_str}",
                        entry,
                    )
                elif target["exists"] and target["is_valid_sig"] is False:
                    sev = "HIGH" if is_suspicious_path(target["executable"]) else "MEDIUM"
                    report.add_alert(
                        sev,
                        "Persistenza / Run",
                        f"Avvio automatico NON firmato: {name}",
                        f"{reg_label} -> {val_str} | Sig={target['signature']} | SHA256={target['sha256']}",
                        entry,
                    )
    return entries


def _collect_startup_folders(report: TriageReport) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    folders = [
        os.path.join(
            os.environ.get("APPDATA", ""),
            r"Microsoft\Windows\Start Menu\Programs\Startup",
        ),
        os.path.join(
            os.environ.get("ProgramData", r"C:\ProgramData"),
            r"Microsoft\Windows\Start Menu\Programs\Startup",
        ),
    ]
    for folder in folders:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for fname in names:
            if fname.lower() == "desktop.ini":
                continue
            full = os.path.join(folder, fname)
            entry: dict[str, Any] = {
                "path": full,
                "name": fname,
                "target_path": "",
                "arguments": "",
                "signature": "",
                "sha256": "",
            }
            if fname.lower().endswith(".lnk"):
                lnk = parse_lnk_file(full, inspect_target=True)
                entry["target_path"] = expand_win_env(lnk.target_path)
                entry["arguments"] = lnk.arguments
                if lnk.target_signature:
                    entry["signature"] = lnk.target_signature.short_label()
                entry["sha256"] = lnk.target_sha256
                if SUSPICIOUS_EXEC_RE.search(f"{entry['target_path']} {entry['arguments']}") or (
                    lnk.target_signature and not lnk.target_signature.is_valid
                ):
                    report.add_alert(
                        "HIGH",
                        "Persistenza / Startup",
                        f"Collegamento Startup sospetto o non firmato: {fname}",
                        f"LNK={full} -> {entry['target_path']} {entry['arguments']} | Sig={entry['signature']}",
                        entry,
                    )
            elif os.path.isfile(full):
                sig = verify_signature(full)
                entry["signature"] = sig.short_label()
                if not sig.is_valid:
                    entry["sha256"] = sha256_file(full)
                    report.add_alert(
                        "HIGH",
                        "Persistenza / Startup",
                        f"File non firmato/script in Startup: {fname}",
                        f"Path={full} | Sig={entry['signature']} | SHA256={entry['sha256']}",
                        entry,
                    )
            items.append(entry)
    return items


def _collect_winlogon_ifeo_appinit(report: TriageReport) -> dict[str, Any]:
    winlogon: dict[str, dict[str, str]] = {}
    ifeo_debuggers: list[dict[str, str]] = []
    silent_exit: list[dict[str, str]] = []
    appinit: list[dict[str, Any]] = []

    if not IS_WINDOWS:
        return {
            "winlogon": winlogon,
            "ifeo_debuggers": ifeo_debuggers,
            "silent_process_exit": silent_exit,
            "appinit_dlls": appinit,
        }
    import winreg

    # Winlogon HKLM & HKCU
    for hive_name, hive in (
        ("HKLM", winreg.HKEY_LOCAL_MACHINE),
        ("HKCU", winreg.HKEY_CURRENT_USER),
    ):
        subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                vals: dict[str, str] = {}
                for vname in ("Shell", "Userinit", "Taskman", "AppSetup", "VMApplet"):
                    try:
                        val, _ = winreg.QueryValueEx(key, vname)
                        vals[vname] = str(val)
                    except OSError:
                        pass
                if vals:
                    winlogon[f"{hive_name}:\\{subkey}"] = vals
                    if hive_name == "HKLM":
                        shell_v = vals.get("Shell", "").strip().lower()
                        if shell_v and shell_v != "explorer.exe":
                            report.add_alert(
                                "CRITICAL",
                                "Persistenza / Winlogon",
                                "Winlogon Shell modificato!",
                                f"HKLM Winlogon Shell = {vals.get('Shell')} (atteso: explorer.exe)",
                                vals,
                            )
                        ui_v = vals.get("Userinit", "").strip().lower()
                        if ui_v and ui_v not in (
                            r"c:\windows\system32\userinit.exe,",
                            r"c:\windows\system32\userinit.exe",
                        ):
                            report.add_alert(
                                "CRITICAL",
                                "Persistenza / Winlogon",
                                "Winlogon Userinit modificato!",
                                f"HKLM Winlogon Userinit = {vals.get('Userinit')}",
                                vals,
                            )
                    else:
                        if vals.get("Shell") or vals.get("Userinit"):
                            report.add_alert(
                                "CRITICAL",
                                "Persistenza / Winlogon",
                                "Chiave Winlogon utente (HKCU) impostata!",
                                f"HKCU Winlogon = {vals}",
                                vals,
                            )
        except OSError:
            pass

    # IFEO Debuggers
    ifeo_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, ifeo_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as root:
            idx = 0
            while True:
                try:
                    target_exe = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, target_exe) as sk:
                        try:
                            dbg, _ = winreg.QueryValueEx(sk, "Debugger")
                            if dbg:
                                entry = {"target": target_exe, "debugger": str(dbg)}
                                ifeo_debuggers.append(entry)
                                report.add_alert(
                                    "CRITICAL",
                                    "Persistenza / IFEO",
                                    f"IFEO Debugger hijack su {target_exe}",
                                    f"{target_exe} -> Debugger={dbg}",
                                    entry,
                                )
                        except OSError:
                            pass
                except OSError:
                    pass
    except OSError:
        pass

    # SilentProcessExit
    spe_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, spe_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as root:
            idx = 0
            while True:
                try:
                    target_exe = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, target_exe) as sk:
                        mp, _ = winreg.QueryValueEx(sk, "MonitorProcess")
                        if mp:
                            entry = {"target": target_exe, "monitor_process": str(mp)}
                            silent_exit.append(entry)
                            report.add_alert(
                                "CRITICAL",
                                "Persistenza / SilentProcessExit",
                                f"SilentProcessExit MonitorProcess su {target_exe}",
                                f"{target_exe} -> MonitorProcess={mp}",
                                entry,
                            )
                except OSError:
                    pass
    except OSError:
        pass

    # AppInit_DLLs (64 & 32-bit)
    for is_wow32 in (False, True):
        access = winreg.KEY_READ | (winreg.KEY_WOW64_32KEY if is_wow32 else winreg.KEY_WOW64_64KEY)
        subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, access) as key:
                dlls = ""
                load_flag = 0
                try:
                    dlls = str(winreg.QueryValueEx(key, "AppInit_DLLs")[0] or "").strip()
                except OSError:
                    pass
                try:
                    load_flag = int(winreg.QueryValueEx(key, "LoadAppInit_DLLs")[0] or 0)
                except OSError:
                    pass
                if dlls:
                    entry = {
                        "view": "32-bit" if is_wow32 else "64-bit",
                        "AppInit_DLLs": dlls,
                        "LoadAppInit_DLLs": load_flag,
                    }
                    appinit.append(entry)
                    report.add_alert(
                        "CRITICAL" if load_flag else "HIGH",
                        "Persistenza / AppInit_DLLs",
                        f"AppInit_DLLs valorizzato ({entry['view']})",
                        f"DLLs={dlls} | LoadAppInit_DLLs={load_flag}",
                        entry,
                    )
        except OSError:
            pass

    return {
        "winlogon": winlogon,
        "ifeo_debuggers": ifeo_debuggers,
        "silent_process_exit": silent_exit,
        "appinit_dlls": appinit,
    }


def _collect_wmi_subscriptions(report: TriageReport) -> dict[str, Any]:
    filters: list[dict[str, str]] = []
    consumers: list[dict[str, str]] = []
    bindings: list[dict[str, str]] = []

    if not IS_WINDOWS:
        return {"filters": filters, "consumers": consumers, "bindings": bindings}

    collected_via_com = False
    try:
        import win32com.client  # type: ignore

        wmi = win32com.client.GetObject(r"winmgmts:root\subscription")
        for f in wmi.ExecQuery("SELECT Name, Query, EventNamespace FROM __EventFilter"):
            filters.append(
                {
                    "name": str(f.Name or ""),
                    "namespace": str(getattr(f, "EventNamespace", "") or ""),
                    "query": str(f.Query or ""),
                }
            )
        for c in wmi.ExecQuery("SELECT * FROM __EventConsumer"):
            cname = str(getattr(c, "Name", "") or "")
            cmd = str(getattr(c, "CommandLineTemplate", "") or "")
            exe = str(getattr(c, "ExecutablePath", "") or "")
            script = str(getattr(c, "ScriptText", "") or "")
            script_file = str(getattr(c, "ScriptFileName", "") or "")
            payload = " | ".join(x for x in (exe, cmd, script_file, script) if x)
            consumers.append(
                {
                    "name": cname,
                    "class": str(c.Path_.Class),
                    "payload": safe_truncate(payload, 2048),
                }
            )
        for b in wmi.ExecQuery("SELECT Filter, Consumer FROM __FilterToConsumerBinding"):
            bindings.append({"filter": str(b.Filter or ""), "consumer": str(b.Consumer or "")})
        collected_via_com = True
    except Exception:
        pass

    if not collected_via_com:
        ps = (
            "$res = @{ "
            "filters = @(Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select-Object Name,EventNamespace,Query); "
            "consumers = @(Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object { @{ name=$_.Name; class=$_.CimClass.CimClassName; payload=($_.ExecutablePath + ' ' + $_.CommandLineTemplate + ' ' + $_.ScriptFileName + ' ' + $_.ScriptText).Trim() } }); "
            "bindings = @(Get-CimInstance -Namespace root\\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object { @{ filter=[string]$_.Filter; consumer=[string]$_.Consumer } }) "
            "}; $res | ConvertTo-Json -Depth 4 -Compress"
        )
        data, err = run_powershell_json(ps)
        if err:
            report.add_error("persistence.wmi", err)
        elif isinstance(data, dict):
            for f in data.get("filters") or []:
                if isinstance(f, dict):
                    filters.append(
                        {
                            "name": str(f.get("Name") or ""),
                            "namespace": str(f.get("EventNamespace") or ""),
                            "query": str(f.get("Query") or ""),
                        }
                    )
            for c in data.get("consumers") or []:
                if isinstance(c, dict):
                    consumers.append(
                        {
                            "name": str(c.get("name") or ""),
                            "class": str(c.get("class") or ""),
                            "payload": safe_truncate(str(c.get("payload") or ""), 2048),
                        }
                    )
            for b in data.get("bindings") or []:
                if isinstance(b, dict):
                    bindings.append(
                        {
                            "filter": str(b.get("filter") or ""),
                            "consumer": str(b.get("consumer") or ""),
                        }
                    )

    for c in consumers:
        if c["name"].strip().lower() not in BENIGN_WMI_CONSUMERS:
            report.add_alert(
                "CRITICAL",
                "Persistenza / WMI Fileless",
                f"WMI EventConsumer sospetto: {c['name']} ({c['class']})",
                f"Payload={c['payload']}",
                c,
            )

    return {"filters": filters, "consumers": consumers, "bindings": bindings}


def _parse_task_xml(xml_text: str) -> dict[str, Any]:
    """Parse Windows Task Scheduler XML (author, hidden, runLevel, actions Exec + ComHandler)."""
    res: dict[str, Any] = {
        "author": "",
        "hidden": False,
        "enabled": True,
        "user_id": "",
        "run_level": "",
        "actions": [],
    }
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return res

    def _strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "Author" and elem.text:
            res["author"] = elem.text.strip()
        elif tag == "Hidden" and elem.text:
            res["hidden"] = elem.text.strip().lower() == "true"
        elif tag == "Enabled" and elem.text and elem.text.strip().lower() == "false":
            # Note: Settings/Enabled controls task-level enablement
            pass
        elif tag == "UserId" and elem.text:
            res["user_id"] = elem.text.strip()
        elif tag == "RunLevel" and elem.text:
            res["run_level"] = elem.text.strip()
        elif tag == "Settings":
            for ch in elem:
                if _strip_ns(ch.tag) == "Enabled" and ch.text:
                    res["enabled"] = ch.text.strip().lower() != "false"
        elif tag == "Exec":
            cmd = ""
            args = ""
            for ch in elem:
                ctag = _strip_ns(ch.tag)
                if ctag == "Command" and ch.text:
                    cmd = ch.text.strip()
                elif ctag == "Arguments" and ch.text:
                    args = ch.text.strip()
            res["actions"].append({"type": "Exec", "execute": cmd, "arguments": args})
        elif tag == "ComHandler":
            clsid = ""
            data = ""
            for ch in elem:
                ctag = _strip_ns(ch.tag)
                if ctag == "ClassId" and ch.text:
                    clsid = ch.text.strip()
                elif ctag == "Data" and ch.text:
                    data = ch.text.strip()
            res["actions"].append({"type": "ComHandler", "clsid": clsid, "data": data})
    return res


def _collect_scheduled_tasks(report: TriageReport) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if not IS_WINDOWS:
        return tasks

    state_labels = {0: "Unknown", 1: "Disabled", 2: "Queued", 3: "Ready", 4: "Running"}
    collected_com = False

    try:
        import win32com.client  # type: ignore

        service = win32com.client.Dispatch("Schedule.Service")
        service.Connect()

        def _walk_folder(folder: Any) -> None:
            try:
                for t in folder.GetTasks(1):  # TASK_ENUM_HIDDEN = 1
                    state_num = int(t.State)
                    if state_num == 1 or not bool(t.Enabled):
                        continue
                    tpath = str(t.Path)
                    is_ms_win = tpath.lower().startswith("\\microsoft\\windows\\")
                    parsed = _parse_task_xml(str(t.Xml))
                    actions_text = " | ".join(
                        (
                            f"{a.get('execute', '')} {a.get('arguments', '')}".strip()
                            if a["type"] == "Exec"
                            else f"COM:{a.get('clsid', '')}"
                        )
                        for a in parsed["actions"]
                    )

                    # Include all non-\Microsoft\Windows\ tasks PLUS genuinely suspicious MS-folder tasks
                    exec_targets = [
                        _inspect_command_target(a.get("execute", ""))
                        for a in parsed["actions"]
                        if a["type"] == "Exec" and a.get("execute")
                    ]
                    has_unsigned_target = any(
                        tg["exists"] and tg["is_valid_sig"] is False for tg in exec_targets
                    )
                    ms_suspicious = is_ms_win and (
                        is_suspicious_path(actions_text)
                        or bool(MS_FOLDER_HIGH_RISK_RE.search(actions_text))
                        or has_unsigned_target
                    )
                    if is_ms_win and not ms_suspicious:
                        continue
                    entry = {
                        "path": tpath,
                        "name": str(t.Name),
                        "state": state_labels.get(state_num, str(state_num)),
                        "hidden": parsed["hidden"],
                        "author": parsed["author"],
                        "user_id": parsed["user_id"],
                        "run_level": parsed["run_level"],
                        "actions_summary": safe_truncate(actions_text, 1024),
                        "actions": parsed["actions"],
                        "targets": exec_targets,
                        "in_ms_windows_folder": is_ms_win,
                    }
                    tasks.append(entry)
                    _evaluate_task_alerts(entry, report)
            except Exception:
                pass

            try:
                for sub in folder.GetFolders(0):
                    _walk_folder(sub)
            except Exception:
                pass

        _walk_folder(service.GetFolder("\\"))
        collected_com = True
    except Exception as exc:
        report.add_error("persistence.tasks.com", f"Schedule.Service fallback: {exc}")

    # Fallback: read XML task files directly from C:\Windows\System32\Tasks
    if not collected_com:
        tasks_root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"
        if tasks_root.is_dir():
            for root_dir, _dirs, files in os.walk(tasks_root):
                for fname in files:
                    fpath = Path(root_dir) / fname
                    rel = "\\" + str(fpath.relative_to(tasks_root)).replace("/", "\\")
                    is_ms_win = rel.lower().startswith("\\microsoft\\windows\\")
                    try:
                        raw = fpath.read_bytes()
                        xml_text = (
                            raw.decode("utf-16")
                            if raw.startswith((b"\xff\xfe", b"\xfe\xff"))
                            else raw.decode("utf-8", errors="replace")
                        )
                    except OSError:
                        continue
                    parsed = _parse_task_xml(xml_text)
                    if not parsed["enabled"]:
                        continue
                    actions_text = " | ".join(
                        (
                            f"{a.get('execute', '')} {a.get('arguments', '')}".strip()
                            if a["type"] == "Exec"
                            else f"COM:{a.get('clsid', '')}"
                        )
                        for a in parsed["actions"]
                    )
                    exec_targets = [
                        _inspect_command_target(a.get("execute", ""))
                        for a in parsed["actions"]
                        if a["type"] == "Exec" and a.get("execute")
                    ]
                    has_unsigned_target = any(
                        tg["exists"] and tg["is_valid_sig"] is False for tg in exec_targets
                    )
                    ms_suspicious = is_ms_win and (
                        is_suspicious_path(actions_text)
                        or bool(MS_FOLDER_HIGH_RISK_RE.search(actions_text))
                        or has_unsigned_target
                    )
                    if is_ms_win and not ms_suspicious:
                        continue
                    entry = {
                        "path": rel,
                        "name": fname,
                        "state": "Enabled(XML)",
                        "hidden": parsed["hidden"],
                        "author": parsed["author"],
                        "user_id": parsed["user_id"],
                        "run_level": parsed["run_level"],
                        "actions_summary": safe_truncate(actions_text, 1024),
                        "actions": parsed["actions"],
                        "targets": exec_targets,
                        "in_ms_windows_folder": is_ms_win,
                    }
                    tasks.append(entry)
                    _evaluate_task_alerts(entry, report)

    return tasks


def _evaluate_task_alerts(entry: dict[str, Any], report: TriageReport) -> None:
    act = entry["actions_summary"]
    has_unsigned = any(t["exists"] and t["is_valid_sig"] is False for t in entry["targets"])
    has_susp_path = is_suspicious_path(act) or any(
        is_suspicious_path(t["executable"]) for t in entry["targets"]
    )
    has_lolbin = bool(SUSPICIOUS_EXEC_RE.search(act))

    if has_lolbin and (has_susp_path or entry["hidden"] or entry["in_ms_windows_folder"]):
        report.add_alert(
            "CRITICAL",
            "Persistenza / Scheduled Tasks",
            f"Task pianificato altamente sospetto: {entry['path']}",
            f"Hidden={entry['hidden']} | User={entry['user_id']} | Action={act}",
            entry,
        )
    elif has_lolbin or (has_unsigned and has_susp_path):
        report.add_alert(
            "HIGH",
            "Persistenza / Scheduled Tasks",
            f"Task pianificato sospetto o non firmato: {entry['path']}",
            f"User={entry['user_id']} | Action={act}",
            entry,
        )


def _collect_services(report: TriageReport) -> list[dict[str, Any]]:
    """Collect Auto/Running services outside System32/SysWOW64 + suspicious svchost ServiceDlls."""
    services: list[dict[str, Any]] = []
    if not IS_WINDOWS:
        return services

    from ctypes import wintypes
    import winreg

    SC_MANAGER_ENUMERATE_SERVICE = 0x0004
    SERVICE_WIN32 = 0x00000030
    SERVICE_STATE_ALL = 0x00000003
    SC_ENUM_PROCESS_INFO = 0
    SERVICE_QUERY_CONFIG = 0x0001
    ERROR_MORE_DATA = 234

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
        report.add_error("persistence.services", "OpenSCManagerW fallito")
        return services

    sys32_re = re.compile(r"C:\\Windows\\(system32|SysWOW64)", re.IGNORECASE)

    try:
        bytes_needed = wintypes.DWORD(0)
        svc_returned = wintypes.DWORD(0)
        resume = wintypes.DWORD(0)
        advapi32.EnumServicesStatusExW(
            h_scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            0,
            ctypes.byref(bytes_needed),
            ctypes.byref(svc_returned),
            ctypes.byref(resume),
            None,
        )
        if bytes_needed.value == 0:
            return services

        buf = ctypes.create_string_buffer(bytes_needed.value)
        if not advapi32.EnumServicesStatusExW(
            h_scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf,
            bytes_needed.value,
            ctypes.byref(bytes_needed),
            ctypes.byref(svc_returned),
            ctypes.byref(resume),
            None,
        ):
            return services

        arr_type = ENUM_SERVICE_STATUS_PROCESSW * svc_returned.value
        items = arr_type.from_buffer(buf)

        for svc in items:
            sname = svc.lpServiceName or ""
            dname = svc.lpDisplayName or ""
            state_code = int(svc.ServiceStatusProcess.dwCurrentState)
            state_str = STATE_NAMES.get(state_code, str(state_code))
            pid = int(svc.ServiceStatusProcess.dwProcessId)

            start_str = ""
            bin_path = ""
            run_as = ""
            h_svc = advapi32.OpenServiceW(h_scm, sname, SERVICE_QUERY_CONFIG)
            if h_svc:
                try:
                    needed = wintypes.DWORD(0)
                    advapi32.QueryServiceConfigW(h_svc, None, 0, ctypes.byref(needed))
                    if needed.value > 0:
                        cfg_buf = ctypes.create_string_buffer(needed.value)
                        if advapi32.QueryServiceConfigW(
                            h_svc, cfg_buf, needed.value, ctypes.byref(needed)
                        ):
                            cfg = QUERY_SERVICE_CONFIGW.from_buffer(cfg_buf)
                            start_str = START_NAMES.get(int(cfg.dwStartType), str(cfg.dwStartType))
                            bin_path = cfg.lpBinaryPathName or ""
                            run_as = cfg.lpServiceStartName or ""
                finally:
                    advapi32.CloseServiceHandle(h_svc)

            if state_str != "Running" and start_str != "Auto":
                continue

            # Check ServiceDll for svchost-hosted services
            service_dll = ""
            if "svchost.exe" in bin_path.lower():
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        f"SYSTEM\\CurrentControlSet\\Services\\{sname}\\Parameters",
                    ) as pkey:
                        service_dll = expand_win_env(str(winreg.QueryValueEx(pkey, "ServiceDll")[0]))
                except OSError:
                    pass

            is_non_sys32 = not bool(sys32_re.search(bin_path))
            dll_non_sys32 = bool(service_dll) and not bool(sys32_re.search(service_dll))

            if not is_non_sys32 and not dll_non_sys32:
                continue

            inspect_target = service_dll if dll_non_sys32 else bin_path
            target = _inspect_command_target(inspect_target)

            entry = {
                "name": sname,
                "display_name": dname,
                "state": state_str,
                "start_mode": start_str,
                "pid": pid,
                "path_name": bin_path,
                "service_dll": service_dll,
                "run_as": run_as,
                **target,
            }
            services.append(entry)

            is_legit_defender_platform = (
                bool(LEGIT_DEFENDER_PLATFORM_RE.match(target["executable"] or ""))
                and target["is_valid_sig"] is True
                and "microsoft" in (target["signature"] or "").lower()
            )
            if not is_legit_defender_platform and (
                SUSPICIOUS_EXEC_RE.search(bin_path) or is_suspicious_path(target["executable"])
            ):
                report.add_alert(
                    "CRITICAL" if target["is_valid_sig"] is False else "HIGH",
                    "Persistenza / Servizi",
                    f"Servizio in percorso sospetto o tramite interprete: {sname}",
                    f"State={state_str}/{start_str} | Path={bin_path} | Dll={service_dll} | Sig={target['signature']}",
                    entry,
                )
            elif target["exists"] and target["is_valid_sig"] is False:
                report.add_alert(
                    "HIGH",
                    "Persistenza / Servizi",
                    f"Servizio Auto/Running NON firmato: {sname}",
                    f"State={state_str}/{start_str} | Path={bin_path} | Sig={target['signature']} | SHA256={target['sha256']}",
                    entry,
                )
    finally:
        advapi32.CloseServiceHandle(h_scm)

    return services


def collect_persistence(report: TriageReport) -> dict[str, Any]:
    run_keys = _collect_run_keys(report)
    startup_files = _collect_startup_folders(report)
    special_keys = _collect_winlogon_ifeo_appinit(report)
    wmi_subs = _collect_wmi_subscriptions(report)
    tasks = _collect_scheduled_tasks(report)
    services = _collect_services(report)

    return {
        "run_keys": run_keys,
        "startup_files": startup_files,
        **special_keys,
        "wmi_subscriptions": wmi_subs,
        "scheduled_tasks": tasks,
        "non_system32_services": services,
    }
