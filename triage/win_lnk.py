"""Pure-Python Windows Shell Link (.lnk / MS-SHLLINK) parser with optional WScript.Shell enrichment."""

from __future__ import annotations

import os
import struct

from .models import LnkInfo
from .utils import IS_WINDOWS, expand_win_env, sha256_file
from .win_signature import verify_signature

_LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"

HAS_LINK_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080


def _read_cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("cp1252", errors="replace")


def _read_utf16z(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    pos = offset
    while pos + 1 < len(data):
        if data[pos] == 0 and data[pos + 1] == 0:
            break
        pos += 2
    return data[offset:pos].decode("utf-16-le", errors="replace")


def parse_lnk_bytes(data: bytes, lnk_path: str = "") -> LnkInfo:
    """Parse MS-SHLLINK binary payload without requiring COM or Windows."""
    info = LnkInfo(lnk_path=lnk_path, parse_source="binary")
    if len(data) < 76:
        info.error = "File .lnk troppo corto (<76 byte)"
        return info

    header_size = struct.unpack_from("<I", data, 0)[0]
    clsid = data[4:20]
    if header_size != 0x4C or clsid != _LNK_CLSID:
        info.error = "Header MS-SHLLINK non valido"
        return info

    flags = struct.unpack_from("<I", data, 20)[0]
    offset = 76

    # 1) LinkTargetIDList (skip)
    if flags & HAS_LINK_TARGET_ID_LIST:
        if offset + 2 > len(data):
            info.error = "LinkTargetIDList troncato"
            return info
        id_list_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + id_list_size

    # 2) LinkInfo
    if flags & HAS_LINK_INFO and offset + 4 <= len(data):
        li_start = offset
        li_size = struct.unpack_from("<I", data, li_start)[0]
        if li_size >= 28 and li_start + li_size <= len(data):
            li_hdr_size = struct.unpack_from("<I", data, li_start + 4)[0]
            li_flags = struct.unpack_from("<I", data, li_start + 8)[0]
            local_base_off = struct.unpack_from("<I", data, li_start + 16)[0]
            common_suffix_off = struct.unpack_from("<I", data, li_start + 24)[0]

            local_base = ""
            common_suffix = ""
            if li_flags & 0x01:  # VolumeIDAndLocalBasePath
                if li_hdr_size >= 0x24:
                    local_base_u = struct.unpack_from("<I", data, li_start + 28)[0]
                    common_suffix_u = struct.unpack_from("<I", data, li_start + 32)[0]
                    if local_base_u:
                        local_base = _read_utf16z(data, li_start + local_base_u)
                    if common_suffix_u:
                        common_suffix = _read_utf16z(data, li_start + common_suffix_u)
                if not local_base and local_base_off:
                    local_base = _read_cstr(data, li_start + local_base_off)
                if not common_suffix and common_suffix_off:
                    common_suffix = _read_cstr(data, li_start + common_suffix_off)

            if local_base:
                info.target_path = local_base + common_suffix
        offset += max(li_size, 4)

    # 3) StringData (strict spec order)
    is_uni = bool(flags & IS_UNICODE)
    string_fields = [
        (HAS_NAME, "description"),
        (HAS_RELATIVE_PATH, "relative_path"),
        (HAS_WORKING_DIR, "working_dir"),
        (HAS_ARGUMENTS, "arguments"),
        (HAS_ICON_LOCATION, "icon_location"),
    ]
    for flag_bit, attr in string_fields:
        if flags & flag_bit:
            if offset + 2 > len(data):
                break
            count_chars = struct.unpack_from("<H", data, offset)[0]
            offset += 2
            byte_len = count_chars * 2 if is_uni else count_chars
            if offset + byte_len > len(data):
                break
            raw = data[offset : offset + byte_len]
            offset += byte_len
            val = (
                raw.decode("utf-16-le", errors="replace")
                if is_uni
                else raw.decode("cp1252", errors="replace")
            )
            setattr(info, attr, val)

    # 4) ExtraData blocks (EnvironmentVariableDataBlock 0xA0000001)
    while offset + 4 <= len(data):
        blk_size = struct.unpack_from("<I", data, offset)[0]
        if blk_size < 4 or offset + blk_size > len(data):
            break
        if blk_size >= 8:
            blk_sig = struct.unpack_from("<I", data, offset + 4)[0]
            if blk_sig == 0xA0000001 and blk_size >= 788:
                target_uni = _read_utf16z(data, offset + 268).strip()
                target_ansi = _read_cstr(data, offset + 8).strip()
                env_target = target_uni or target_ansi
                if env_target and not info.target_path:
                    info.target_path = env_target
        offset += blk_size

    # Resolve relative path if target_path is still empty
    if not info.target_path and info.relative_path and lnk_path:
        base_dir = os.path.dirname(lnk_path)
        info.target_path = os.path.normpath(os.path.join(base_dir, info.relative_path))

    return info


def parse_lnk_file(lnk_path: str, inspect_target: bool = True) -> LnkInfo:
    """Parse a .lnk file from disk, enriching via WScript.Shell on Windows if needed."""
    try:
        with open(lnk_path, "rb") as f:
            data = f.read()
        info = parse_lnk_bytes(data, lnk_path=lnk_path)
    except OSError as exc:
        info = LnkInfo(lnk_path=lnk_path, error=str(exc))

    # Optional COM fallback if target_path is missing (e.g. IDList-only UWP/Shell shortcuts)
    if IS_WINDOWS and (not info.target_path or info.error):
        try:
            import win32com.client  # type: ignore

            shell = win32com.client.Dispatch("WScript.Shell")
            sc = shell.CreateShortcut(lnk_path)
            if sc.TargetPath:
                info.target_path = str(sc.TargetPath)
            if sc.Arguments and not info.arguments:
                info.arguments = str(sc.Arguments)
            if sc.WorkingDirectory and not info.working_dir:
                info.working_dir = str(sc.WorkingDirectory)
            if sc.IconLocation and not info.icon_location:
                info.icon_location = str(sc.IconLocation)
            info.parse_source = "wscript_com" if not info.error else "wscript_com_fallback"
            info.error = ""
        except Exception:
            pass

    if inspect_target and info.target_path:
        resolved = expand_win_env(info.target_path)
        if os.path.isfile(resolved):
            info.target_signature = verify_signature(resolved)
            if not info.target_signature.is_valid:
                info.target_sha256 = sha256_file(resolved)

    return info
