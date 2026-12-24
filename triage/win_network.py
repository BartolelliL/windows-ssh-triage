"""Section 4b: Hosts file, Proxy settings (WinInet & WinHTTP), DNS, and TCP connections via iphlpapi."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import socket
import struct
from pathlib import Path
from typing import Any

from .models import TriageReport
from .utils import IS_WINDOWS

TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

SENSITIVE_HOST_RE = re.compile(
    r"(microsoft|windowsupdate|defender|bitdefender|kaspersky|malwarebytes|"
    r"virustotal|google|chrome|bank|banca|intesa|unicredit|poste|paypal|"
    r"amazon|facebook|instagram|apple|icloud|live\.com|office|github)",
    re.IGNORECASE,
)


def _is_loopback_or_unspecified(ip_str: str) -> bool:
    if not ip_str:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_loopback or ip.is_unspecified
    except ValueError:
        return ip_str in ("0.0.0.0", "::", "127.0.0.1", "::1")


def _ip_scope(ip_str: str) -> str:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback:
            return "LOOPBACK"
        if ip.is_private:
            return "PRIVATE_LAN"
        if ip.is_link_local:
            return "LINK_LOCAL"
        return "PUBLIC"
    except ValueError:
        return "UNKNOWN"


def _collect_hosts_file(report: TriageReport) -> list[str]:
    entries: list[str] = []
    if not IS_WINDOWS:
        return entries

    hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    if not hosts_path.is_file():
        report.add_error("network.hosts", f"File hosts non trovato: {hosts_path}")
        return entries

    try:
        for line in hosts_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.append(stripped)
            if SENSITIVE_HOST_RE.search(stripped):
                report.add_alert(
                    "CRITICAL",
                    "Rete / Hosts",
                    f"Possibile dirottamento/blocco dominio nel file hosts: {stripped}",
                    f"Riga in {hosts_path}: {stripped}",
                    {"line": stripped},
                )
    except OSError as exc:
        report.add_error("network.hosts", str(exc))

    if entries and not any(SENSITIVE_HOST_RE.search(e) for e in entries):
        report.add_alert(
            "MEDIUM",
            "Rete / Hosts",
            f"File hosts contiene {len(entries)} voci personalizzate",
            " | ".join(entries[:10]),
            {"count": len(entries)},
        )
    return entries


def _collect_proxy_and_dns(report: TriageReport) -> dict[str, Any]:
    proxy_info: dict[str, Any] = {
        "hkcu": {},
        "hklm": {},
        "dns_servers": [],
    }
    if not IS_WINDOWS:
        return proxy_info

    import winreg

    for label, hive in (("hkcu", winreg.HKEY_CURRENT_USER), ("hklm", winreg.HKEY_LOCAL_MACHINE)):
        try:
            with winreg.OpenKey(
                hive, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            ) as key:
                vals: dict[str, Any] = {}
                for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL", "ProxyOverride"):
                    try:
                        val, _ = winreg.QueryValueEx(key, name)
                        vals[name] = val
                    except OSError:
                        pass
                proxy_info[label] = vals
                if vals.get("ProxyEnable") == 1 or vals.get("ProxyServer") or vals.get("AutoConfigURL"):
                    report.add_alert(
                        "HIGH",
                        "Rete / Proxy",
                        f"Proxy di sistema configurato ({label.upper()})",
                        f"ProxyEnable={vals.get('ProxyEnable')} | ProxyServer={vals.get('ProxyServer')} | AutoConfigURL={vals.get('AutoConfigURL')}",
                        vals,
                    )
        except OSError:
            pass

    # Configured custom DNS servers (potential DNS hijacking)
    dns_list: list[dict[str, str]] = []
    iface_root = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, iface_root) as root:
            idx = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, guid) as ikey:
                        static_ns = ""
                        dhcp_ns = ""
                        try:
                            static_ns = str(winreg.QueryValueEx(ikey, "NameServer")[0] or "").strip()
                        except OSError:
                            pass
                        try:
                            dhcp_ns = str(winreg.QueryValueEx(ikey, "DhcpNameServer")[0] or "").strip()
                        except OSError:
                            pass
                        if static_ns or dhcp_ns:
                            dns_list.append(
                                {
                                    "interface": guid,
                                    "static_dns": static_ns,
                                    "dhcp_dns": dhcp_ns,
                                }
                            )
                except OSError:
                    pass
    except OSError:
        pass
    proxy_info["dns_servers"] = dns_list
    return proxy_info


def _get_tcp_table(family: int) -> list[dict[str, Any]]:
    """Query IPv4 (AF_INET=2) or IPv6 (AF_INET6=23) TCP table with owning PID via iphlpapi.dll."""
    if not IS_WINDOWS:
        return []
    from ctypes import wintypes

    TCP_TABLE_OWNER_PID_ALL = 5
    ERROR_INSUFFICIENT_BUFFER = 122

    iphlpapi = ctypes.windll.iphlpapi
    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        wintypes.DWORD,
        wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

    size = wintypes.DWORD(0)
    res = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    if res != ERROR_INSUFFICIENT_BUFFER or size.value == 0:
        return []

    buf = None
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value)
        res = iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0
        )
        if res == 0:
            break
        if res != ERROR_INSUFFICIENT_BUFFER:
            return []
    if res != 0 or buf is None:
        return []

    raw = buf.raw
    if len(raw) < 4:
        return []

    num_entries = struct.unpack_from("<I", raw, 0)[0]
    rows: list[dict[str, Any]] = []
    offset = 4

    if family == socket.AF_INET:
        row_size = 24
        for _ in range(num_entries):
            if offset + row_size > len(raw):
                break
            state, laddr, lport, raddr, rport, pid = struct.unpack_from("<IIIIII", raw, offset)
            offset += row_size
            rows.append(
                {
                    "family": "IPv4",
                    "state": TCP_STATES.get(state, str(state)),
                    "local_addr": socket.inet_ntoa(struct.pack("<I", laddr)),
                    "local_port": socket.ntohs(lport & 0xFFFF),
                    "remote_addr": socket.inet_ntoa(struct.pack("<I", raddr)),
                    "remote_port": socket.ntohs(rport & 0xFFFF),
                    "pid": pid,
                }
            )
    else:
        row_size = 56
        for _ in range(num_entries):
            if offset + row_size > len(raw):
                break
            laddr_b, _lscope, lport, raddr_b, _rscope, rport, state, pid = struct.unpack_from(
                "<16sII16sIIII", raw, offset
            )
            offset += row_size
            rows.append(
                {
                    "family": "IPv6",
                    "state": TCP_STATES.get(state, str(state)),
                    "local_addr": socket.inet_ntop(socket.AF_INET6, laddr_b),
                    "local_port": socket.ntohs(lport & 0xFFFF),
                    "remote_addr": socket.inet_ntop(socket.AF_INET6, raddr_b),
                    "remote_port": socket.ntohs(rport & 0xFFFF),
                    "pid": pid,
                }
            )
    return rows


def collect_network(report: TriageReport, pid_map: dict[int, dict[str, Any]]) -> dict[str, Any]:
    hosts = _collect_hosts_file(report)
    proxy_dns = _collect_proxy_and_dns(report)

    all_tcp = _get_tcp_table(socket.AF_INET) + _get_tcp_table(socket.AF_INET6)
    established: list[dict[str, Any]] = []
    syn_sent: list[dict[str, Any]] = []
    suspicious_listeners: list[dict[str, Any]] = []
    alerted_unsigned_net_pids: set[int] = set()

    for row in all_tcp:
        pid = row["pid"]
        pinfo = pid_map.get(pid, {})
        pname = pinfo.get("name", "Unknown")
        ppath = pinfo.get("path", "")
        psig = pinfo.get("signature", "")
        is_valid_sig = pinfo.get("is_valid_sig")

        enriched = {
            **row,
            "process_name": pname,
            "process_path": ppath,
            "signature": psig,
            "remote_scope": _ip_scope(row["remote_addr"]),
        }

        if row["state"] == "ESTABLISHED":
            if not _is_loopback_or_unspecified(row["remote_addr"]):
                established.append(enriched)
                if is_valid_sig is False and pid not in alerted_unsigned_net_pids:
                    alerted_unsigned_net_pids.add(pid)
                    report.add_alert(
                        "HIGH",
                        "Rete / Connessioni",
                        f"Processo NON firmato con connessione attiva verso l'esterno: {pname} (PID {pid})",
                        f"{pname} ({ppath}) -> {row['remote_addr']}:{row['remote_port']} [{enriched['remote_scope']}] | Sig={psig}",
                        enriched,
                    )
        elif row["state"] == "SYN_SENT":
            if not _is_loopback_or_unspecified(row["remote_addr"]):
                syn_sent.append(enriched)
        elif row["state"] == "LISTEN":
            if not _is_loopback_or_unspecified(row["local_addr"]) or row["local_addr"] in ("0.0.0.0", "::"):
                if is_valid_sig is False or (ppath and not ppath.lower().startswith(r"c:\windows\system32")):
                    suspicious_listeners.append(enriched)

    established.sort(key=lambda x: (x["process_name"].lower(), x["remote_addr"], x["remote_port"]))
    suspicious_listeners.sort(key=lambda x: (x["local_port"], x["process_name"].lower()))

    return {
        "hosts_entries": hosts,
        "proxy": {"hkcu": proxy_dns["hkcu"], "hklm": proxy_dns["hklm"]},
        "dns_servers": proxy_dns["dns_servers"],
        "established_connections": established,
        "syn_sent_connections": syn_sent,
        "non_system32_listeners": suspicious_listeners,
    }
