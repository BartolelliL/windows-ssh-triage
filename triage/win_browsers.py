"""Section 2: Chrome / Edge / Brave / Firefox hijack audit (policies, extensions, NativeMessaging, LNKs)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .models import TriageReport
from .utils import IS_WINDOWS, expand_win_env, is_suspicious_path, sha256_file
from .win_lnk import parse_lnk_file
from .win_signature import verify_signature

HIGH_RISK_POLICIES = {
    "extensioninstallforcelist",
    "extensionsettings",
    "proxyserver",
    "proxypacurl",
    "proxymode",
    "defaultsearchproviderenabled",
    "defaultsearchprovidersearchurl",
    "homepagelocation",
    "restoreonstartupurls",
    "safebrowsingenabled",
    "safebrowsingprotectionlevel",
    "developertoolsavailability",
    "commandlineflagsecuritywarningsenabled",
    "dnsoversslmode",
    "dnsoverhttpsmode",
    "dnsoverhttpstemplates",
}

RISKY_PERMISSIONS = {
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "webrequest",
    "webrequestblocking",
    "declarativenetrequest",
    "proxy",
    "cookies",
    "nativemessaging",
    "debugger",
    "clipboardread",
    "management",
    "scripting",
    "privacy",
}

EXT_LOCATION_LABELS = {
    1: "Internal (WebStore/User)",
    2: "ExternalPref",
    3: "ExternalPrefDownload",
    4: "UNPACKED_LOAD (Developer Mode)",
    5: "COMPONENT",
    6: "EXTERNAL_PREF_DOWNLOAD",
    7: "EXTERNAL_POLICY_DOWNLOAD",
    8: "COMMAND_LINE",
    9: "EXTERNAL_POLICY",
    10: "EXTERNAL_COMPONENT",
}

VALID_BROWSER_LNK_TARGETS_RE = re.compile(
    r"^C:\\Program Files( \(x86\))?\\(Google\\Chrome|Microsoft\\Edge|BraveSoftware\\Brave-Browser|Mozilla Firefox|Opera)\\",
    re.IGNORECASE,
)

SUSPICIOUS_LNK_ARG_RE = re.compile(
    r"(--load-extension|--proxy|--remote-debug|--disable-web-security|"
    r"--user-data-dir|--disable-extensions-except|http://|https://|"
    r"powershell|cmd\.exe|mshta|wscript|cscript|\.vbs|\.bat|\.ps1)",
    re.IGNORECASE,
)


def _read_registry_tree(hive_name: str, subkey: str, wow64_32: bool = False) -> dict[str, Any] | None:
    if not IS_WINDOWS:
        return None
    import winreg

    hives = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
    }
    hive = hives[hive_name]
    access = winreg.KEY_READ | (winreg.KEY_WOW64_32KEY if wow64_32 else winreg.KEY_WOW64_64KEY)

    def _walk(path: str) -> dict[str, Any] | None:
        try:
            key = winreg.OpenKey(hive, path, 0, access)
        except OSError:
            return None

        node: dict[str, Any] = {"values": {}, "subkeys": {}}
        with key:
            idx = 0
            while True:
                try:
                    name, val, _vtype = winreg.EnumValue(key, idx)
                    if isinstance(val, bytes):
                        val = val.hex()
                    node["values"][name or "(Default)"] = val
                    idx += 1
                except OSError:
                    break

            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, idx)
                    sub_data = _walk(f"{path}\\{sub_name}")
                    if sub_data is not None:
                        node["subkeys"][sub_name] = sub_data
                    idx += 1
                except OSError:
                    break
        return node

    return _walk(subkey)


def _flatten_policy_values(tree: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    for k, v in tree.get("values", {}).items():
        items.append((f"{prefix}\\{k}" if prefix else k, v))
    for sub_name, sub_tree in tree.get("subkeys", {}).items():
        next_prefix = f"{prefix}\\{sub_name}" if prefix else sub_name
        items.extend(_flatten_policy_values(sub_tree, next_prefix))
    return items


def resolve_extension_i18n(ext_version_dir: Path, raw_name: str, default_locale: str = "") -> str:
    """Resolve Chrome __MSG_key__ localized extension names using _locales/*/messages.json."""
    if not raw_name or not raw_name.startswith("__MSG_") or not raw_name.endswith("__"):
        return raw_name

    msg_key = raw_name[len("__MSG_") : -2].lower()
    locales_dir = ext_version_dir / "_locales"
    if not locales_dir.is_dir():
        return raw_name

    candidates: list[str] = []
    if default_locale:
        candidates.append(default_locale)
    candidates.extend(["en", "en_US", "en_GB", "it", "it_IT"])
    try:
        for child in sorted(locales_dir.iterdir()):
            if child.is_dir() and child.name not in candidates:
                candidates.append(child.name)
    except OSError:
        return raw_name

    for loc in candidates:
        msg_file = locales_dir / loc / "messages.json"
        if not msg_file.is_file():
            continue
        try:
            data = json.loads(msg_file.read_text(encoding="utf-8-sig", errors="replace"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if k.lower() == msg_key and isinstance(v, dict) and v.get("message"):
                        return str(v["message"])
        except (OSError, json.JSONDecodeError):
            continue
    return raw_name


def _parse_manifest_dir(ext_dir: Path, fallback_id: str) -> dict[str, Any]:
    manifest_file = ext_dir / "manifest.json"
    info: dict[str, Any] = {
        "name": fallback_id,
        "version": "",
        "manifest_version": None,
        "permissions": [],
        "host_permissions": [],
        "content_script_matches": [],
        "update_url": "",
        "background": "",
    }
    if not manifest_file.is_file():
        return info

    try:
        j = json.loads(manifest_file.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return info

    if not isinstance(j, dict):
        return info

    raw_name = str(j.get("name") or fallback_id)
    default_locale = str(j.get("default_locale") or "")
    info["name"] = resolve_extension_i18n(ext_dir, raw_name, default_locale)
    info["version"] = str(j.get("version") or "")
    info["manifest_version"] = j.get("manifest_version")
    info["update_url"] = str(j.get("update_url") or "")

    perms = j.get("permissions") or []
    if isinstance(perms, list):
        info["permissions"] = [str(p) for p in perms]

    host_perms = j.get("host_permissions") or []
    if isinstance(host_perms, list):
        info["host_permissions"] = [str(p) for p in host_perms]

    cs_matches: list[str] = []
    for cs in j.get("content_scripts") or []:
        if isinstance(cs, dict) and isinstance(cs.get("matches"), list):
            cs_matches.extend(str(m) for m in cs["matches"])
    info["content_script_matches"] = sorted(set(cs_matches))

    bg = j.get("background")
    if isinstance(bg, dict):
        info["background"] = str(
            bg.get("service_worker") or ",".join(bg.get("scripts", [])) or bg.get("page") or ""
        )
    return info


def scan_browser_profiles(
    browser_name: str, user_data_dir: Path, report: TriageReport
) -> list[dict[str, Any]]:
    """Inspect all profiles in a Chromium User Data directory (Extensions + Preferences)."""
    results: list[dict[str, Any]] = []
    if not user_data_dir.is_dir():
        return results

    try:
        profiles = sorted(
            [
                d
                for d in user_data_dir.iterdir()
                if d.is_dir() and (d.name == "Default" or d.name.startswith("Profile "))
            ],
            key=lambda p: p.name,
        )
    except OSError:
        return results

    for prof_dir in profiles:
        prof_name = prof_dir.name
        pref_ext_settings: dict[str, Any] = {}

        # Read Preferences and Secure Preferences to catch unpacked/sideloaded extensions
        for pref_filename in ("Preferences", "Secure Preferences"):
            pref_file = prof_dir / pref_filename
            if not pref_file.is_file():
                continue
            try:
                pdata = json.loads(pref_file.read_text(encoding="utf-8-sig", errors="replace"))
                ext_settings = (pdata.get("extensions") or {}).get("settings") or {}
                if isinstance(ext_settings, dict):
                    for eid, cfg in ext_settings.items():
                        if isinstance(cfg, dict):
                            pref_ext_settings[eid] = cfg
            except (OSError, json.JSONDecodeError):
                continue

        seen_eids: set[str] = set()
        ext_root = prof_dir / "Extensions"
        if ext_root.is_dir():
            try:
                ext_dirs = sorted([d for d in ext_root.iterdir() if d.is_dir()], key=lambda p: p.name)
            except OSError:
                ext_dirs = []

            for eid_dir in ext_dirs:
                eid = eid_dir.name
                if eid == "Temp":
                    continue
                seen_eids.add(eid)
                try:
                    versions = sorted(
                        [v for v in eid_dir.iterdir() if v.is_dir()],
                        key=lambda p: p.name,
                        reverse=True,
                    )
                except OSError:
                    versions = []

                ver_dir = versions[0] if versions else eid_dir
                m_info = _parse_manifest_dir(ver_dir, eid)
                pref = pref_ext_settings.get(eid, {})
                loc_code = pref.get("location")
                from_webstore = pref.get("from_webstore")
                state = pref.get("state")  # 1=enabled, 0=disabled

                ext_entry = {
                    "browser": browser_name,
                    "profile": prof_name,
                    "id": eid,
                    "name": m_info["name"],
                    "version": m_info["version"] or (ver_dir.name if versions else ""),
                    "permissions": m_info["permissions"],
                    "host_permissions": m_info["host_permissions"],
                    "content_script_matches": m_info["content_script_matches"],
                    "update_url": m_info["update_url"],
                    "location": EXT_LOCATION_LABELS.get(loc_code, str(loc_code)) if loc_code is not None else "",
                    "location_code": loc_code,
                    "from_webstore": from_webstore,
                    "enabled": state != 0,
                    "path": str(ver_dir),
                    "sideloaded_unpacked": False,
                }
                results.append(ext_entry)
                _evaluate_extension_alerts(ext_entry, report)

        # Also catch UNPACKED / EXTERNAL extensions listed ONLY in Preferences (not in Extensions/)
        for eid, pref in pref_ext_settings.items():
            if eid in seen_eids or not isinstance(pref, dict):
                continue
            loc_code = pref.get("location")
            raw_path = str(pref.get("path") or "")
            # Location 4 = Unpacked developer extension, 8 = CommandLine, 2/9 = External
            if loc_code in (4, 8) or (raw_path and os.path.isabs(raw_path)):
                p_obj = Path(raw_path) if raw_path else None
                m_info = (
                    _parse_manifest_dir(p_obj, eid)
                    if p_obj and p_obj.is_dir()
                    else {"name": str((pref.get("manifest") or {}).get("name") or eid), "version": "", "permissions": [], "host_permissions": [], "content_script_matches": [], "update_url": ""}
                )
                ext_entry = {
                    "browser": browser_name,
                    "profile": prof_name,
                    "id": eid,
                    "name": m_info["name"],
                    "version": m_info["version"],
                    "permissions": m_info["permissions"],
                    "host_permissions": m_info["host_permissions"],
                    "content_script_matches": m_info["content_script_matches"],
                    "update_url": m_info["update_url"],
                    "location": EXT_LOCATION_LABELS.get(loc_code, str(loc_code)),
                    "location_code": loc_code,
                    "from_webstore": pref.get("from_webstore"),
                    "enabled": pref.get("state") != 0,
                    "path": raw_path,
                    "sideloaded_unpacked": True,
                }
                results.append(ext_entry)
                _evaluate_extension_alerts(ext_entry, report)

    return results


def _evaluate_extension_alerts(ext: dict[str, Any], report: TriageReport) -> None:
    if not ext.get("enabled", True):
        return
    # Skip built-in component extensions (e.g. Chrome PDF viewer, Google Docs offline if component)
    if ext.get("location_code") in (5, 10):
        return

    all_perms = {
        p.lower()
        for p in (
            ext.get("permissions", [])
            + ext.get("host_permissions", [])
            + ext.get("content_script_matches", [])
        )
    }
    risky_found = sorted(p for p in all_perms if p in RISKY_PERMISSIONS)
    update_url = (ext.get("update_url") or "").lower()
    non_official_update = bool(update_url) and not any(
        d in update_url
        for d in (
            "clients2.google.com/service/update2/crx",
            "edge.microsoft.com/extensionwebstorebase",
        )
    )

    if ext.get("sideloaded_unpacked") or ext.get("location_code") in (4, 8):
        report.add_alert(
            "CRITICAL",
            "Browser / Estensioni",
            f"Estensione UNPACKED/Sideloaded in {ext['browser']} [{ext['profile']}]: {ext['name']} ({ext['id']})",
            f"Location={ext['location']} | Path={ext['path']} | RiskyPerms={','.join(risky_found)}",
            ext,
        )
    elif ext.get("location_code") in (7, 9) or non_official_update:
        report.add_alert(
            "HIGH",
            "Browser / Estensioni",
            f"Estensione forzata da policy o con update_url non ufficiale: {ext['name']} ({ext['id']})",
            f"Browser={ext['browser']} [{ext['profile']}] | Location={ext['location']} | UpdateURL={ext['update_url']} | RiskyPerms={','.join(risky_found)}",
            ext,
        )
    elif ext.get("from_webstore") is False and risky_found:
        report.add_alert(
            "HIGH",
            "Browser / Estensioni",
            f"Estensione NON da Web Store con permessi elevati: {ext['name']} ({ext['id']})",
            f"Browser={ext['browser']} [{ext['profile']}] | RiskyPerms={','.join(risky_found)}",
            ext,
        )


def collect_browsers(report: TriageReport) -> dict[str, Any]:
    policies_found: dict[str, Any] = {}
    native_messaging: list[dict[str, Any]] = []
    registry_extensions: list[dict[str, Any]] = []
    extensions: list[dict[str, Any]] = []
    shortcuts: list[dict[str, Any]] = []

    # 2a. Browser Policies
    policy_targets = [
        ("HKLM", r"SOFTWARE\Policies\Google\Chrome", False),
        ("HKCU", r"SOFTWARE\Policies\Google\Chrome", False),
        ("HKLM", r"SOFTWARE\Policies\Google\Chrome", True),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Edge", False),
        ("HKCU", r"SOFTWARE\Policies\Microsoft\Edge", False),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Edge", True),
        ("HKLM", r"SOFTWARE\Policies\BraveSoftware\Brave", False),
        ("HKCU", r"SOFTWARE\Policies\BraveSoftware\Brave", False),
        ("HKLM", r"SOFTWARE\Policies\Mozilla\Firefox", False),
        ("HKCU", r"SOFTWARE\Policies\Mozilla\Firefox", False),
    ]
    for hive, subkey, is_wow32 in policy_targets:
        tree = _read_registry_tree(hive, subkey, wow64_32=is_wow32)
        if not tree:
            continue
        flat = _flatten_policy_values(tree)
        if not flat:
            continue
        wow_prefix = "WOW6432Node\\" if is_wow32 else ""
        label = f"{hive}:\\{wow_prefix}{subkey}"
        policies_found[label] = [{"name": k, "value": v} for k, v in flat]

        for k, v in flat:
            leaf = k.split("\\")[-1].lower()
            parent = k.split("\\")[0].lower()
            if leaf in HIGH_RISK_POLICIES or parent in HIGH_RISK_POLICIES:
                sev = (
                    "CRITICAL"
                    if parent in ("extensioninstallforcelist", "extensionsettings")
                    or leaf in ("proxyserver", "proxypacurl", "safebrowsingenabled", "safebrowsingprotectionlevel")
                    else "HIGH"
                )
                report.add_alert(
                    sev,
                    "Browser / Policy",
                    f"Policy browser sensibile rilevata: {k}",
                    f"Key={label} | Value={v}",
                    {"key": label, "name": k, "value": v},
                )

    # 2b. NativeMessagingHosts (Chrome & Edge)
    if IS_WINDOWS:
        import winreg

        nm_targets = [
            ("HKCU", r"SOFTWARE\Google\Chrome\NativeMessagingHosts", False),
            ("HKLM", r"SOFTWARE\Google\Chrome\NativeMessagingHosts", False),
            ("HKLM", r"SOFTWARE\Google\Chrome\NativeMessagingHosts", True),
            ("HKCU", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", False),
            ("HKLM", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", False),
            ("HKLM", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", True),
        ]
        hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
        for hive_name, subkey, is_wow32 in nm_targets:
            access = winreg.KEY_READ | (
                winreg.KEY_WOW64_32KEY if is_wow32 else winreg.KEY_WOW64_64KEY
            )
            try:
                root = winreg.OpenKey(hives[hive_name], subkey, 0, access)
            except OSError:
                continue
            with root:
                idx = 0
                while True:
                    try:
                        host_name = winreg.EnumKey(root, idx)
                        idx += 1
                    except OSError:
                        break
                    manifest_path = ""
                    try:
                        with winreg.OpenKey(root, host_name, 0, access) as hkey:
                            val, _ = winreg.QueryValueEx(hkey, "")
                            manifest_path = expand_win_env(str(val))
                    except OSError:
                        pass

                    body_data: dict[str, Any] = {}
                    raw_body = "MISSING"
                    target_exe = ""
                    target_sig = ""
                    target_sha256 = ""
                    target_exists = False

                    if manifest_path and os.path.isfile(manifest_path):
                        try:
                            raw_text = Path(manifest_path).read_text(
                                encoding="utf-8-sig", errors="replace"
                            )
                            raw_body = re.sub(r"\s+", " ", raw_text).strip()
                            parsed = json.loads(raw_text)
                            if isinstance(parsed, dict):
                                body_data = parsed
                                raw_target = str(parsed.get("path") or "")
                                if raw_target:
                                    if not os.path.isabs(raw_target):
                                        target_exe = os.path.normpath(
                                            os.path.join(os.path.dirname(manifest_path), raw_target)
                                        )
                                    else:
                                        target_exe = expand_win_env(raw_target)
                                    if os.path.isfile(target_exe):
                                        target_exists = True
                                        sig = verify_signature(target_exe)
                                        target_sig = sig.short_label()
                                        if not sig.is_valid:
                                            target_sha256 = sha256_file(target_exe)
                        except (OSError, json.JSONDecodeError) as exc:
                            raw_body = f"ERROR: {exc}"

                    wow_prefix = "WOW6432Node\\" if is_wow32 else ""
                    nm_entry = {
                        "registry": f"{hive_name}:\\{wow_prefix}{subkey}\\{host_name}",
                        "name": host_name,
                        "manifest_path": manifest_path,
                        "target_exe": target_exe,
                        "target_exists": target_exists,
                        "target_signature": target_sig,
                        "target_sha256": target_sha256,
                        "allowed_origins": body_data.get("allowed_origins", []),
                        "raw_body": raw_body,
                    }
                    native_messaging.append(nm_entry)

                    if target_exists and target_sig and not target_sig.startswith("Valid"):
                        report.add_alert(
                            "HIGH",
                            "Browser / NativeMessaging",
                            f"NativeMessagingHost punta a eseguibile NON firmato: {host_name}",
                            f"Exe={target_exe} | Sig={target_sig} | SHA256={target_sha256}",
                            nm_entry,
                        )
                    elif target_exe and is_suspicious_path(target_exe):
                        report.add_alert(
                            "MEDIUM",
                            "Browser / NativeMessaging",
                            f"NativeMessagingHost in percorso utente/temp: {host_name}",
                            f"Exe={target_exe} | Sig={target_sig}",
                            nm_entry,
                        )

        # 2c. Registry External Extensions (sideloading vector)
        ext_reg_targets = [
            ("HKLM", r"SOFTWARE\Google\Chrome\Extensions", False),
            ("HKLM", r"SOFTWARE\Google\Chrome\Extensions", True),
            ("HKCU", r"SOFTWARE\Google\Chrome\Extensions", False),
            ("HKLM", r"SOFTWARE\Microsoft\Edge\Extensions", False),
            ("HKLM", r"SOFTWARE\Microsoft\Edge\Extensions", True),
            ("HKCU", r"SOFTWARE\Microsoft\Edge\Extensions", False),
        ]
        for hive_name, subkey, is_wow32 in ext_reg_targets:
            tree = _read_registry_tree(hive_name, subkey, wow64_32=is_wow32)
            if not tree:
                continue
            for eid, sub in tree.get("subkeys", {}).items():
                vals = sub.get("values", {})
                wow_prefix = "WOW6432Node\\" if is_wow32 else ""
                entry = {
                    "registry": f"{hive_name}:\\{wow_prefix}{subkey}\\{eid}",
                    "id": eid,
                    "values": vals,
                }
                registry_extensions.append(entry)
                report.add_alert(
                    "HIGH",
                    "Browser / Estensioni Registro",
                    f"Estensione esterna registrata via Registry: {eid}",
                    f"Key={entry['registry']} | Values={vals}",
                    entry,
                )

    # 2d. Installed Browser Extensions across profiles
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        browser_dirs = [
            ("Chrome", Path(local_app) / "Google" / "Chrome" / "User Data"),
            ("Edge", Path(local_app) / "Microsoft" / "Edge" / "User Data"),
            ("Brave", Path(local_app) / "BraveSoftware" / "Brave-Browser" / "User Data"),
        ]
        for bname, bdir in browser_dirs:
            if bdir.is_dir():
                extensions.extend(scan_browser_profiles(bname, bdir, report))

    # 2e. Browser Shortcuts (.lnk) audit
    lnk_search_dirs = [
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
        os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop"),
        os.path.join(
            os.environ.get("APPDATA", ""),
            r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar",
        ),
        os.path.join(
            os.environ.get("APPDATA", ""),
            r"Microsoft\Windows\Start Menu\Programs",
        ),
        os.path.join(
            os.environ.get("ProgramData", r"C:\ProgramData"),
            r"Microsoft\Windows\Start Menu\Programs",
        ),
    ]
    browser_lnk_re = re.compile(r"(chrome|edge|brave|firefox|opera).*\.lnk$", re.IGNORECASE)
    seen_lnks: set[str] = set()

    for base in lnk_search_dirs:
        if not base or not os.path.isdir(base):
            continue
        for root_dir, _dirs, files in os.walk(base):
            for fname in files:
                if not browser_lnk_re.search(fname):
                    continue
                full_path = os.path.join(root_dir, fname)
                if full_path.lower() in seen_lnks:
                    continue
                seen_lnks.add(full_path.lower())

                lnk = parse_lnk_file(full_path, inspect_target=True)
                target_norm = expand_win_env(lnk.target_path)
                bad_target = bool(target_norm) and not VALID_BROWSER_LNK_TARGETS_RE.match(
                    target_norm
                )
                bad_args = bool(lnk.arguments) and bool(SUSPICIOUS_LNK_ARG_RE.search(lnk.arguments))

                lnk_entry = {
                    "lnk_path": full_path,
                    "target_path": target_norm,
                    "arguments": lnk.arguments,
                    "working_dir": lnk.working_dir,
                    "target_signature": lnk.target_signature.short_label()
                    if lnk.target_signature
                    else "",
                    "target_sha256": lnk.target_sha256,
                    "suspicious_target": bad_target,
                    "suspicious_args": bad_args,
                    "error": lnk.error,
                }
                shortcuts.append(lnk_entry)

                if bad_target or bad_args:
                    report.add_alert(
                        "CRITICAL",
                        "Browser / Scorciatoie",
                        f"Scorciatoia browser dirottata/anomala: {fname}",
                        f"LNK={full_path} -> Target={target_norm} | Args={lnk.arguments} | Sig={lnk_entry['target_signature']}",
                        lnk_entry,
                    )

    return {
        "policies": policies_found,
        "native_messaging_hosts": native_messaging,
        "registry_external_extensions": registry_extensions,
        "extensions": extensions,
        "shortcuts": shortcuts,
    }
