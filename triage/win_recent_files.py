"""Section 5: Recent executables and scripts (last N days) in AppData, Temp, Public, Downloads."""

from __future__ import annotations

import datetime
import os
import time
from typing import Any

from .models import TriageReport
from .utils import sha256_file
from .win_signature import verify_signature

TARGET_EXTENSIONS = {
    ".exe",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".scr",
    ".msi",
    ".wsf",
    ".pif",
    ".com",
}

SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf"}
BINARY_EXTENSIONS = {".exe", ".scr", ".msi", ".com", ".pif"}

# Huge benign browser/dev caches that bloat scans with thousands of .js files
SKIP_DIR_NAMES = {
    "cache",
    "code cache",
    "gpucache",
    "service worker",
    "indexeddb",
    "blob_storage",
    "webstorage",
    "node_modules",
    ".git",
    "__pycache__",
}


def scan_directory_recent(
    root_dir: str,
    cutoff_ts: float,
    max_items: int = 60,
    check_signatures: bool = True,
) -> dict[str, Any]:
    """Fast os.scandir recursive scan returning newest matching files first."""
    matches: list[tuple[float, int, str, str]] = []  # (mtime, size, path, ext)
    skipped_errors = 0

    def _walk(current: str, depth: int = 0) -> None:
        nonlocal skipped_errors
        if depth > 12:
            return
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.lower() in SKIP_DIR_NAMES:
                                continue
                            _walk(entry.path, depth + 1)
                        elif entry.is_file(follow_symlinks=False):
                            ext = os.path.splitext(entry.name)[1].lower()
                            if ext not in TARGET_EXTENSIONS:
                                continue
                            st = entry.stat(follow_symlinks=False)
                            if st.st_mtime >= cutoff_ts:
                                matches.append((st.st_mtime, st.st_size, entry.path, ext))
                    except OSError:
                        skipped_errors += 1
        except OSError:
            skipped_errors += 1

    if root_dir and os.path.isdir(root_dir):
        _walk(root_dir)

    # Sort newest first! (Critical fix over arbitrary filesystem order)
    matches.sort(key=lambda item: item[0], reverse=True)
    total_found = len(matches)
    top_matches = matches[:max_items]

    items: list[dict[str, Any]] = []
    for mtime, size, path, ext in top_matches:
        dt_str = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
        sig_label = ""
        is_valid_sig: bool | None = None
        digest = ""

        if check_signatures and ext in BINARY_EXTENSIONS:
            sig = verify_signature(path)
            sig_label = sig.short_label()
            is_valid_sig = sig.is_valid
            if not sig.is_valid:
                digest = sha256_file(path)
        elif ext in SCRIPT_EXTENSIONS:
            sig_label = "Script"
            digest = sha256_file(path)

        items.append(
            {
                "modified": dt_str,
                "mtime": mtime,
                "size_mb": round(size / (1024 * 1024), 2),
                "size_bytes": size,
                "ext": ext,
                "path": path,
                "signature": sig_label,
                "is_valid_sig": is_valid_sig,
                "sha256": digest,
            }
        )

    return {
        "directory": root_dir,
        "total_matched": total_found,
        "shown": len(items),
        "access_errors": skipped_errors,
        "files": items,
    }


def collect_recent_files(
    report: TriageReport, days: int = 90, max_per_dir: int = 60
) -> dict[str, Any]:
    cutoff_ts = time.time() - (days * 86400)
    raw_dirs = [
        ("AppData (Roaming)", os.environ.get("APPDATA", "")),
        ("LocalAppData\\Temp", os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp")),
        ("Public", os.environ.get("PUBLIC", r"C:\Users\Public")),
        ("Downloads", os.path.join(os.environ.get("USERPROFILE", ""), "Downloads")),
    ]
    # Add %TEMP% if it points somewhere else than LocalAppData\Temp
    env_temp = os.environ.get("TEMP", "")
    if env_temp and all(env_temp.lower() != d[1].lower() for d in raw_dirs if d[1]):
        raw_dirs.append(("TEMP", env_temp))

    results: list[dict[str, Any]] = []
    for label, dpath in raw_dirs:
        if not dpath or not os.path.isdir(dpath):
            continue
        scan = scan_directory_recent(dpath, cutoff_ts, max_items=max_per_dir, check_signatures=True)
        scan["label"] = label
        results.append(scan)

        # Highlight high-risk scripts/unsigned executables in Temp or Public (last 30 days)
        recent_30d = time.time() - (30 * 86400)
        if label in ("LocalAppData\\Temp", "Public", "TEMP", "AppData (Roaming)"):
            for f in scan["files"]:
                if f["mtime"] < recent_30d:
                    continue
                if f["ext"] in (".hta", ".vbs", ".vbe", ".ps1", ".jse", ".wsf", ".scr"):
                    report.add_alert(
                        "HIGH",
                        "File Recenti Sospetti",
                        f"Script/Dropper recente in {label}: {os.path.basename(f['path'])}",
                        f"Mod={f['modified']} | Path={f['path']} | SHA256={f['sha256']}",
                        f,
                    )
                elif f["ext"] in (".exe", ".msi") and f["is_valid_sig"] is False and label in ("Public", "LocalAppData\\Temp", "TEMP"):
                    report.add_alert(
                        "MEDIUM",
                        "File Recenti Sospetti",
                        f"Eseguibile NON firmato recente in {label}: {os.path.basename(f['path'])}",
                        f"Mod={f['modified']} | Path={f['path']} | Sig={f['signature']} | SHA256={f['sha256']}",
                        f,
                    )

    return {
        "days": days,
        "max_per_dir": max_per_dir,
        "directories": results,
    }
