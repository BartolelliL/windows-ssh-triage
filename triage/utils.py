"""Shared helpers: hashing, command-line executable extraction, safe PowerShell fallback."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

IS_WINDOWS = sys.platform == "win32"

_HASH_CACHE: dict[tuple[str, int, int], str] = {}

_SUSPICIOUS_PATH_RE = re.compile(
    r"(\\users\\|\\temp\\|\\tmp\\|\\programdata\\|\\public\\|\\appdata\\|\\perflogs\\|\\recycler|\\\$recycle\.bin\\)",
    re.IGNORECASE,
)

_ENV_VAR_RE = re.compile(r"%([^%]+)%")


def is_suspicious_path(path: str) -> bool:
    if not path:
        return False
    return bool(_SUSPICIOUS_PATH_RE.search(path))


def expand_win_env(path: str) -> str:
    """Expand Windows %VAR% environment variables safely."""
    if not path:
        return ""

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        val = os.environ.get(name)
        if val is None:
            for k, v in os.environ.items():
                if k.lower() == name.lower():
                    return v
            return match.group(0)
        return val

    expanded = _ENV_VAR_RE.sub(_repl, path)
    if expanded.startswith("\\SystemRoot\\") or expanded.lower().startswith("\\systemroot\\"):
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        expanded = sys_root + expanded[len("\\SystemRoot") :]
    elif expanded.startswith("\\??\\"):
        expanded = expanded[4:]
    return expanded


def normalize_win_path(path: str) -> str:
    if not path:
        return ""
    cleaned = expand_win_env(path.strip().strip('"').strip("'"))
    return cleaned


def extract_executable_from_command(cmd: str) -> str:
    """Best-effort extraction of an executable path from a Windows command line or service PathName."""
    if not cmd:
        return ""
    s = cmd.strip()
    if not s:
        return ""

    # Case 1: Quoted executable at start: "C:\Path With Spaces\app.exe" --arg
    if s.startswith('"'):
        end_quote = s.find('"', 1)
        if end_quote != -1:
            candidate = normalize_win_path(s[1:end_quote])
            return candidate

    # Case 2: Unquoted path ending in known executable extension before arguments
    ext_match = re.match(
        r"^(.+?\.(?:exe|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|hta|scr|msi|com|pif|wsf))(?:\s|$|,)",
        s,
        re.IGNORECASE,
    )
    if ext_match:
        return normalize_win_path(ext_match.group(1))

    # Case 3: First whitespace-separated token
    first_token = s.split()[0]
    candidate = normalize_win_path(first_token)

    # Resolve bare System32 binaries like "svchost.exe" or "powershell.exe"
    if IS_WINDOWS and candidate and "\\" not in candidate and "/" not in candidate:
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        for base in (os.path.join(sys_root, "System32"), sys_root):
            probe = os.path.join(base, candidate)
            if os.path.isfile(probe):
                return probe
            if not candidate.lower().endswith(".exe") and os.path.isfile(probe + ".exe"):
                return probe + ".exe"
    return candidate


def sha256_file(path: str, max_bytes: int = 150 * 1024 * 1024) -> str:
    """Compute SHA-256 of a file with caching and safety size cap."""
    if not path:
        return ""
    try:
        st = os.stat(path)
    except OSError:
        return ""
    if not os.path.isfile(path):
        return ""
    if st.st_size > max_bytes:
        return f"SKIPPED_LARGE({st.st_size // (1024 * 1024)}MB)"

    key = (path.lower(), st.st_size, st.st_mtime_ns)
    if key in _HASH_CACHE:
        return _HASH_CACHE[key]

    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        digest = h.hexdigest()
        _HASH_CACHE[key] = digest
        return digest
    except OSError:
        return ""


def safe_truncate(text: str, limit: int = 2048) -> str:
    if not text:
        return ""
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [+{len(text) - limit} chars]"


def run_powershell_json(ps_script: str, timeout: int = 25) -> tuple[Any, str]:
    """Read-only fallback helper to execute a short PowerShell query returning JSON."""
    if not IS_WINDOWS:
        return None, "Not running on Windows"

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        ps_script,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creationflags,
        )
    except FileNotFoundError:
        return None, "powershell.exe non trovato"
    except subprocess.TimeoutExpired:
        return None, f"PowerShell fallback timeout ({timeout}s)"
    except OSError as exc:
        return None, f"Errore avvio PowerShell: {exc}"

    out = (proc.stdout or "").strip()
    if not out:
        err = (proc.stderr or "").strip()
        return None, err
    try:
        return json.loads(out), ""
    except json.JSONDecodeError as exc:
        return None, f"JSON non valido da PowerShell: {exc}"


def get_desktop_dir() -> Path:
    """Resolve user's real Desktop directory on Windows (handles OneDrive redirection too)."""
    if IS_WINDOWS:
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "Desktop")
                desktop = Path(expand_win_env(str(val)))
                if desktop.exists():
                    return desktop
        except OSError:
            pass
    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    desktop = home / "Desktop"
    return desktop if desktop.exists() else home
