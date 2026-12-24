"""Cross-platform unit tests for Win10 Malware Triage Toolkit."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from triage.models import ProcessInfo, SignatureInfo, TriageReport
from triage.report import render_text_report, save_reports
from triage.utils import extract_executable_from_command, is_suspicious_path
from triage.win_browsers import resolve_extension_i18n, scan_browser_profiles
from triage.win_lnk import (
    HAS_ARGUMENTS,
    HAS_LINK_INFO,
    HAS_WORKING_DIR,
    IS_UNICODE,
    _LNK_CLSID,
    parse_lnk_bytes,
)
from triage.win_persistence import (
    LEGIT_DEFENDER_PLATFORM_RE,
    MS_FOLDER_HIGH_RISK_RE,
    _parse_task_xml,
)
from triage.win_processes import analyze_processes
from triage.win_recent_files import scan_directory_recent
from triage.win_security import decode_security_center_state


def _build_synthetic_lnk(target: str, args: str, workdir: str) -> bytes:
    """Build a valid MS-SHLLINK binary blob for testing."""
    flags = HAS_LINK_INFO | HAS_WORKING_DIR | HAS_ARGUMENTS | IS_UNICODE
    header = struct.pack("<I", 0x4C) + _LNK_CLSID + struct.pack("<I", flags) + (b"\x00" * 52)
    assert len(header) == 76

    # LinkInfo (VolumeIDAndLocalBasePath = 1, minimal header size 0x1C = 28)
    vol_id = struct.pack("<IIIIB", 17, 3, 0, 16, 0)  # 17 bytes
    local_base_b = target.encode("cp1252") + b"\x00"
    common_suffix_b = b"\x00"
    vol_off = 28
    local_off = vol_off + len(vol_id)
    suffix_off = local_off + len(local_base_b)
    li_size = suffix_off + len(common_suffix_b)
    link_info = (
        struct.pack("<IIIIIII", li_size, 28, 1, vol_off, local_off, 0, suffix_off)
        + vol_id
        + local_base_b
        + common_suffix_b
    )

    def _str_data(s: str) -> bytes:
        return struct.pack("<H", len(s)) + s.encode("utf-16-le")

    # StringData order: WorkingDir, Arguments
    strings = _str_data(workdir) + _str_data(args)
    terminal = struct.pack("<I", 0)
    return header + link_info + strings + terminal


class TestTriageSuite(unittest.TestCase):
    def test_extract_executable_from_command(self) -> None:
        self.assertEqual(
            extract_executable_from_command(r'"C:\Program Files\My App\agent.exe" --silent'),
            r"C:\Program Files\My App\agent.exe",
        )
        self.assertEqual(
            extract_executable_from_command(r"C:\Users\Public\dropper.exe -run"),
            r"C:\Users\Public\dropper.exe",
        )
        self.assertEqual(
            extract_executable_from_command(r"C:\ProgramData\My Helper\svc.exe -k netsvcs"),
            r"C:\ProgramData\My Helper\svc.exe",
        )
        self.assertTrue(is_suspicious_path(r"C:\Users\Mario\AppData\Local\Temp\evil.exe"))
        self.assertFalse(is_suspicious_path(r"C:\Windows\System32\svchost.exe"))

    def test_parse_lnk_bytes(self) -> None:
        blob = _build_synthetic_lnk(
            target=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            args=r'--load-extension="C:\Users\Public\ext" https://evil.example',
            workdir=r"C:\Program Files\Google\Chrome\Application",
        )
        info = parse_lnk_bytes(blob, lnk_path=r"C:\Users\Test\Desktop\Chrome.lnk")
        self.assertEqual(info.error, "")
        self.assertEqual(info.target_path, r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        self.assertIn("--load-extension", info.arguments)
        self.assertEqual(info.working_dir, r"C:\Program Files\Google\Chrome\Application")

    def test_security_center_state_decode(self) -> None:
        # Windows Defender enabled & up-to-date
        s1 = decode_security_center_state(0x061100)
        self.assertTrue(s1["enabled"])
        self.assertTrue(s1["up_to_date"])
        # Disabled & up-to-date
        s2 = decode_security_center_state(0x060100)
        self.assertFalse(s2["enabled"])
        self.assertTrue(s2["up_to_date"])
        # Enabled & out-of-date
        s3 = decode_security_center_state(0x061010)
        self.assertTrue(s3["enabled"])
        self.assertFalse(s3["up_to_date"])

    def test_parse_task_xml(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo><Author>Updater</Author></RegistrationInfo>
          <Principals><Principal><UserId>SYSTEM</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
          <Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>
          <Actions>
            <Exec><Command>powershell.exe</Command><Arguments>-w hidden -enc AAAA</Arguments></Exec>
            <ComHandler><ClassId>{11111111-2222-3333-4444-555555555555}</ClassId></ComHandler>
          </Actions>
        </Task>"""
        parsed = _parse_task_xml(xml)
        self.assertTrue(parsed["hidden"])
        self.assertTrue(parsed["enabled"])
        self.assertEqual(parsed["author"], "Updater")
        self.assertEqual(parsed["user_id"], "SYSTEM")
        self.assertEqual(len(parsed["actions"]), 2)
        self.assertEqual(parsed["actions"][0]["execute"], "powershell.exe")
        self.assertEqual(parsed["actions"][1]["type"], "ComHandler")
        # Inbox Windows rundll32 system32 task must NOT match MS_FOLDER_HIGH_RISK_RE
        self.assertIsNone(
            MS_FOLDER_HIGH_RISK_RE.search(r"%windir%\system32\rundll32.exe bfe.dll,BfeOnServiceStartTypeChange")
        )
        # Encoded PowerShell task hidden in \Microsoft\Windows\ MUST match
        self.assertIsNotNone(
            MS_FOLDER_HIGH_RISK_RE.search(r"powershell.exe -w hidden -enc AAAA")
        )
        # Signed Defender platform service path must be recognized as legitimate Defender dir
        self.assertIsNotNone(
            LEGIT_DEFENDER_PLATFORM_RE.match(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe"
            )
        )

    def test_process_analysis_and_alerts(self) -> None:
        def fake_verify(path: str) -> SignatureInfo:
            p_l = path.lower()
            if "chrome.exe" in p_l and "program files" in p_l:
                return SignatureInfo(path=path, status="Valid", signature_type="Embedded", signer="Google LLC")
            if "tampered.exe" in p_l:
                return SignatureInfo(path=path, status="HashMismatch", signature_type="Embedded")
            if "svchost.exe" in p_l and "public" in p_l:
                return SignatureInfo(path=path, status="NotSigned")
            if "powershell.exe" in p_l:
                return SignatureInfo(path=path, status="Valid", signature_type="Catalog", signer="Microsoft Windows")
            return SignatureInfo(path=path, status="NotSigned")

        procs = [
            ProcessInfo(pid=100, ppid=4, name="explorer.exe", executable_path=r"C:\Windows\explorer.exe"),
            # Benign crashpad handler should NOT raise CRITICAL/HIGH alert
            ProcessInfo(
                pid=200,
                ppid=100,
                name="chrome.exe",
                executable_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                command_line=r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --type=crashpad-handler "--user-data-dir=C:\Users\hp\AppData\Local\Google\Chrome\User Data"',
            ),
            # Hijacked Chrome with --load-extension
            ProcessInfo(
                pid=201,
                ppid=100,
                name="chrome.exe",
                executable_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                command_line=r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --load-extension=C:\Users\Public\badext',
            ),
            # Masqueraded svchost in Public
            ProcessInfo(
                pid=300,
                ppid=100,
                name="svchost.exe",
                executable_path=r"C:\Users\Public\svchost.exe",
                command_line=r"C:\Users\Public\svchost.exe",
            ),
            # Suspicious encoded powershell
            ProcessInfo(
                pid=400,
                ppid=201,
                name="powershell.exe",
                executable_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                command_line=r"powershell.exe -nop -w hidden -enc JABhAD0AMQA=",
            ),
            # Tampered running binary
            ProcessInfo(
                pid=500,
                ppid=100,
                name="tampered.exe",
                executable_path=r"C:\Program Files\App\tampered.exe",
            ),
            # Self process (must not trigger malware alert)
            ProcessInfo(
                pid=999,
                ppid=100,
                name="triage_malware_win10.exe",
                executable_path=r"C:\Users\hp\Desktop\triage_malware_win10.exe",
            ),
        ]

        report = TriageReport()
        with patch("triage.win_processes.verify_signature", side_effect=fake_verify):
            res = analyze_processes(procs, report, self_pid=999)

        self.assertEqual(res["total_count"], 7)
        titles = [a.title for a in report.alerts]
        # Crashpad benign flag must not create an alert
        self.assertFalse(any("PID 200" in t for t in titles))
        # Hijacked chrome, masqueraded svchost, encoded powershell, tampered binary MUST alert
        self.assertTrue(any("PID 201" in t for t in titles))
        self.assertTrue(any("svchost.exe" in t for t in titles))
        self.assertTrue(any("powershell.exe" in t for t in titles))
        self.assertTrue(any("COMPROMESSA" in t for t in titles))
        # Self process must not trigger alert
        self.assertFalse(any("triage_malware_win10.exe" in t for t in titles))

    def test_browser_profiles_i18n_and_unpacked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Standard extension with __MSG_extName__
            ext_ver = root / "Default" / "Extensions" / "aaaa1111" / "1.0.0"
            (ext_ver / "_locales" / "en").mkdir(parents=True)
            (ext_ver / "manifest.json").write_text(
                json.dumps(
                    {
                        "name": "__MSG_extName__",
                        "default_locale": "en",
                        "version": "1.0.0",
                        "permissions": ["tabs"],
                        "update_url": "https://evil.invalid/update.xml",
                    }
                ),
                encoding="utf-8",
            )
            (ext_ver / "_locales" / "en" / "messages.json").write_text(
                json.dumps({"extName": {"message": "Super Helper Localized"}}),
                encoding="utf-8",
            )

            # Unpacked extension stored OUTSIDE Extensions/ folder, referenced in Preferences
            unpacked_dir = root / "evil_unpacked"
            unpacked_dir.mkdir()
            (unpacked_dir / "manifest.json").write_text(
                json.dumps(
                    {
                        "name": "Hidden Hijacker",
                        "version": "0.1",
                        "permissions": ["cookies", "webRequest", "<all_urls>"],
                    }
                ),
                encoding="utf-8",
            )
            (root / "Default" / "Preferences").write_text(
                json.dumps(
                    {
                        "extensions": {
                            "settings": {
                                "aaaa1111": {"location": 1, "from_webstore": True, "state": 1},
                                "bbbb2222": {
                                    "location": 4,
                                    "from_webstore": False,
                                    "state": 1,
                                    "path": str(unpacked_dir),
                                },
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                resolve_extension_i18n(ext_ver, "__MSG_extName__", "en"),
                "Super Helper Localized",
            )

            report = TriageReport()
            exts = scan_browser_profiles("Chrome", root, report)
            names = {e["id"]: e["name"] for e in exts}
            self.assertEqual(names["aaaa1111"], "Super Helper Localized")
            self.assertEqual(names["bbbb2222"], "Hidden Hijacker")
            severities = {(a.severity, a.category) for a in report.alerts}
            self.assertIn(("CRITICAL", "Browser / Estensioni"), severities)
            self.assertIn(("HIGH", "Browser / Estensioni"), severities)

    def test_recent_files_sorted_newest_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old_ps = root / "a_old.ps1"
            new_ps = root / "z_newest.ps1"
            cache_js = root / "Cache" / "noise.js"
            cache_js.parent.mkdir()
            old_ps.write_text("Write-Host old", encoding="utf-8")
            new_ps.write_text("Write-Host new", encoding="utf-8")
            cache_js.write_text("console.log(1)", encoding="utf-8")

            now = time.time()
            os.utime(old_ps, (now - 5000, now - 5000))
            os.utime(new_ps, (now - 10, now - 10))

            res = scan_directory_recent(
                str(root), cutoff_ts=now - 86400, max_items=1, check_signatures=False
            )
            # Cache folder must be skipped, and max_items=1 must keep the NEWEST file!
            self.assertEqual(res["total_matched"], 2)
            self.assertEqual(len(res["files"]), 1)
            self.assertTrue(res["files"][0]["path"].endswith("z_newest.ps1"))
            self.assertTrue(len(res["files"][0]["sha256"]) == 64)

    def test_report_render_and_save(self) -> None:
        report = TriageReport(
            metadata={
                "tool_version": "1.0.0",
                "timestamp": "2026-12-24 20:30:00",
                "hostname": "HP-WIN10",
                "username": "HP-WIN10\\Mario",
                "os_version": "Windows 10 (Build 10.0.19045)",
                "architecture": "AMD64",
                "is_admin": True,
                "se_debug": True,
                "duration_sec": 3.42,
            }
        )
        report.add_alert("CRITICAL", "Test", "Anomalia critica", "Dettaglio evidenza")
        report.processes = {"total_count": 10, "chrome_unique_paths": [], "edge_unique_paths": [], "pid_map": {1: {"name": "a"}}}

        txt = render_text_report(report)
        self.assertIn("=== 0. RIEPILOGO ALLERTE PRIORITIZZATE (FINDINGS) ===", txt)
        self.assertIn("[CRITICAL] (Test) Anomalia critica", txt)
        self.assertIn("=== 5. ESEGUIBILI / SCRIPT RECENTI", txt)

        with tempfile.TemporaryDirectory() as tmp:
            out_txt = Path(tmp) / "triage_test.txt"
            saved_txt, saved_json = save_reports(report, out_txt, write_json=True)
            self.assertTrue(saved_txt.is_file())
            self.assertIsNotNone(saved_json)
            assert saved_json is not None
            parsed = json.loads(saved_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["metadata"]["hostname"], "HP-WIN10")
            self.assertNotIn("pid_map", parsed["processes"])


if __name__ == "__main__":
    unittest.main()
