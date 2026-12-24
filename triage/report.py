"""Human-readable TXT and machine-readable JSON triage report renderers."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .models import TriageReport


def render_text_report(report: TriageReport) -> str:
    lines: list[str] = []
    meta = report.metadata
    alerts = report.sorted_alerts()
    sev_counts = Counter(a.severity for a in alerts)

    lines.append("=" * 80)
    lines.append("  REPORT TRIAGE MALWARE WINDOWS 10 — ANALISI FORENSE COMPLETA")
    lines.append("=" * 80)
    lines.append(f"  Data/Ora scansione : {meta.get('timestamp', '')}")
    lines.append(f"  Computer           : {meta.get('hostname', '')}")
    lines.append(f"  Utente             : {meta.get('username', '')}")
    lines.append(f"  Sistema Operativo  : {meta.get('os_version', '')}")
    lines.append(f"  Architettura       : {meta.get('architecture', '')}")
    lines.append(
        f"  Privilegi          : {'AMMINISTRATORE' if meta.get('is_admin') else 'UTENTE STANDARD (alcune chiavi/processi potrebbero risultare limitati)'}"
    )
    lines.append(f"  SeDebugPrivilege   : {'Attivo' if meta.get('se_debug') else 'Non attivo'}")
    lines.append(f"  Durata scansione   : {meta.get('duration_sec', 0):.2f}s")
    lines.append(f"  Versione tool      : {meta.get('tool_version', '')}")
    lines.append("-" * 80)
    lines.append(
        "  RIEPILOGO ALLERTE  : "
        f"CRITICAL={sev_counts.get('CRITICAL', 0)} | "
        f"HIGH={sev_counts.get('HIGH', 0)} | "
        f"MEDIUM={sev_counts.get('MEDIUM', 0)} | "
        f"LOW={sev_counts.get('LOW', 0)}"
    )
    lines.append("=" * 80)

    # SECTION 0: Executive Summary of prioritized alerts
    lines.append("")
    lines.append("=== 0. RIEPILOGO ALLERTE PRIORITIZZATE (FINDINGS) ===")
    if not alerts:
        lines.append("  [OK] Nessuna anomalia ad alta priorità rilevata automaticamente.")
        lines.append("       (Verificare comunque i dettagli delle sezioni 1-5 qui sotto.)")
    else:
        for idx, al in enumerate(alerts, start=1):
            lines.append(f"  {idx:02d}. [{al.severity}] ({al.category}) {al.title}")
            lines.append(f"      -> {al.detail}")

    # SECTION 1: Processes
    proc_sec = report.processes
    lines.append("")
    lines.append("=== 1. PROCESSI SOSPETTI, NON FIRMATI & CHROME/EDGE COMMAND LINES ===")
    lines.append(f"  Totale processi analizzati: {proc_sec.get('total_count', 0)}")
    chrome_paths = proc_sec.get("chrome_unique_paths") or []
    edge_paths = proc_sec.get("edge_unique_paths") or []
    lines.append(f"  Chrome paths unici: {' | '.join(chrome_paths) if chrome_paths else '(nessuno)'}")
    lines.append(f"  Edge paths unici  : {' | '.join(edge_paths) if edge_paths else '(nessuno)'}")

    lines.append("")
    lines.append("-- Chrome / Edge anomali o con flag sospetti --")
    b_alerts = proc_sec.get("browser_alerts") or []
    if not b_alerts:
        lines.append("  (nessuna anomalia rilevata)")
    else:
        for b in b_alerts:
            tag = "[INFO/Crashpad standard]" if b.get("benign_crashpad") and not b.get("bad_path") else "[ALERT]"
            lines.append(
                f"  {tag} PID={b['pid']} PPID={b['ppid']}({b.get('parent_name', '')}) "
                f"User={b.get('username', '')} Path={b.get('executable_path', '')}"
            )
            lines.append(f"         Flags={','.join(b.get('flags_matched') or [])} | Sig={b.get('signature', '')}")
            if b.get("sha256"):
                lines.append(f"         SHA256={b['sha256']}")
            lines.append(f"         CMD={b.get('command_line', '')}")

    lines.append("")
    lines.append("-- Processi di sistema mascherati, interpreti/LOLBin attivi o percorsi utente/temp --")
    s_procs = proc_sec.get("suspicious_processes") or []
    if not s_procs:
        lines.append("  (nessuno)")
    else:
        for sp in s_procs:
            lines.append(
                f"  PID={sp['pid']} PPID={sp['ppid']}({sp.get('parent_name', '')}) {sp['name']} "
                f"[{', '.join(sp.get('reasons') or [])}]"
            )
            lines.append(
                f"    User={sp.get('username', '')} | Start={sp.get('created_at', '')} | Sig={sp.get('signature', '')}"
            )
            lines.append(f"    Path={sp.get('executable_path', '')}")
            if sp.get("sha256"):
                lines.append(f"    SHA256={sp['sha256']}")
            if sp.get("command_line"):
                lines.append(f"    CMD={sp['command_line']}")

    lines.append("")
    lines.append("-- Binari in esecuzione NON firmati (o con firma non valida) --")
    u_bins = proc_sec.get("unsigned_binaries") or []
    if not u_bins:
        lines.append("  (tutti i binari in esecuzione accessibili hanno firma digitale valida)")
    else:
        for ub in u_bins:
            self_tag = " [QUESTO TOOL DI TRIAGE]" if ub.get("is_self") else ""
            lines.append(
                f"  UNSIGNED({ub['status']}){self_tag}: {ub['path']} | PIDs={ub['pids']}"
            )
            if ub.get("signer"):
                lines.append(f"    Signer={ub['signer']}")
            if ub.get("sha256"):
                lines.append(f"    SHA256={ub['sha256']}")

    # SECTION 2: Browsers
    b_sec = report.browsers
    lines.append("")
    lines.append("=== 2. CHROME / EDGE / BROWSER HIJACK: POLICY, ESTENSIONI, NATIVE MESSAGING & SHORTCUTS ===")

    lines.append("-- Policy Browser nel Registro --")
    policies = b_sec.get("policies") or {}
    if not policies:
        lines.append("  (nessuna policy browser configurata)")
    else:
        for key_path, vals in policies.items():
            lines.append(f"  [{key_path}]")
            for kv in vals:
                lines.append(f"    {kv['name']} = {kv['value']}")

    lines.append("")
    lines.append("-- NativeMessagingHosts (eseguibili lanciabili da Chrome/Edge) --")
    nm_hosts = b_sec.get("native_messaging_hosts") or []
    if not nm_hosts:
        lines.append("  (nessuno)")
    else:
        for nm in nm_hosts:
            lines.append(f"  [{nm['registry']}]")
            lines.append(f"    Manifest : {nm['manifest_path']}")
            lines.append(
                f"    Target   : {nm.get('target_exe', '')} | Exists={nm.get('target_exists')} | Sig={nm.get('target_signature', '')}"
            )
            if nm.get("target_sha256"):
                lines.append(f"    SHA256   : {nm['target_sha256']}")
            lines.append(f"    Origins  : {', '.join(nm.get('allowed_origins') or [])}")
            lines.append(f"    Body     : {nm.get('raw_body', '')}")

    reg_exts = b_sec.get("registry_external_extensions") or []
    if reg_exts:
        lines.append("")
        lines.append("-- Estensioni Esterne registrate via Registry (Sideloading) --")
        for rext in reg_exts:
            lines.append(f"  [{rext['registry']}] ID={rext['id']} => {rext['values']}")

    lines.append("")
    lines.append("-- Estensioni Chrome / Edge / Brave installate (inclusi profili & unpacked) --")
    exts = b_sec.get("extensions") or []
    if not exts:
        lines.append("  (nessuna estensione trovata)")
    else:
        for ex in exts:
            state_lbl = "ON" if ex.get("enabled", True) else "OFF"
            unpacked_tag = " [UNPACKED/SIDELOADED!]" if ex.get("sideloaded_unpacked") else ""
            lines.append(
                f"  [{ex['browser']} | {ex['profile']} | {state_lbl}]{unpacked_tag} "
                f"{ex['name']} ({ex['id']}) v{ex.get('version', '')}"
            )
            lines.append(
                f"    Location={ex.get('location', '')} | WebStore={ex.get('from_webstore')} | UpdateURL={ex.get('update_url', '')}"
            )
            all_p = ex.get("permissions") or []
            host_p = ex.get("host_permissions") or []
            if all_p:
                lines.append(f"    Perms     = {', '.join(all_p)}")
            if host_p:
                lines.append(f"    HostPerms = {', '.join(host_p)}")
            if ex.get("sideloaded_unpacked") or ex.get("path"):
                lines.append(f"    Path      = {ex.get('path', '')}")

    lines.append("")
    lines.append("-- Controllo scorciatoie browser (.lnk) --")
    lnks = b_sec.get("shortcuts") or []
    if not lnks:
        lines.append("  (nessuna scorciatoia browser trovata)")
    else:
        for sc in lnks:
            alert_tag = " [ALERT]" if (sc.get("suspicious_target") or sc.get("suspicious_args")) else ""
            lines.append(f"  LNK{alert_tag}: {sc['lnk_path']}")
            lines.append(
                f"    -> Target={sc.get('target_path', '')} | Args={sc.get('arguments', '')}"
            )
            if sc.get("target_signature"):
                lines.append(f"    -> Sig={sc['target_signature']}")
            if sc.get("target_sha256"):
                lines.append(f"    -> SHA256={sc['target_sha256']}")
            if sc.get("error"):
                lines.append(f"    -> ParseError={sc['error']}")

    # SECTION 3: Persistence
    p_sec = report.persistence
    lines.append("")
    lines.append("=== 3. PERSISTENZA (RUN, STARTUP, WINLOGON, IFEO, APPINIT, WMI FILELESS, TASK, SERVIZI) ===")

    lines.append("-- Chiavi Registro Run / RunOnce / Policies Run (64-bit & 32-bit) --")
    run_keys = p_sec.get("run_keys") or []
    if not run_keys:
        lines.append("  (nessuna voce trovata)")
    else:
        current_reg = None
        for rk in run_keys:
            if rk["registry"] != current_reg:
                current_reg = rk["registry"]
                lines.append(f"  [{current_reg}]")
            sig_part = f" | Sig={rk['signature']}" if rk.get("signature") else ""
            hash_part = f" | SHA256={rk['sha256']}" if rk.get("sha256") else ""
            lines.append(f"    {rk['name']} = {rk['value']}{sig_part}{hash_part}")

    lines.append("")
    lines.append("-- Startup Folders --")
    startups = p_sec.get("startup_files") or []
    if not startups:
        lines.append("  (vuote)")
    else:
        for st in startups:
            target_info = f" -> {st['target_path']} {st['arguments']}".rstrip() if st.get("target_path") else ""
            sig_part = f" | Sig={st['signature']}" if st.get("signature") else ""
            hash_part = f" | SHA256={st['sha256']}" if st.get("sha256") else ""
            lines.append(f"  {st['path']}{target_info}{sig_part}{hash_part}")

    lines.append("")
    lines.append("-- Winlogon --")
    wl = p_sec.get("winlogon") or {}
    if not wl:
        lines.append("  (non accessibile)")
    else:
        for kpath, vals in wl.items():
            lines.append(f"  [{kpath}]")
            for k, v in vals.items():
                lines.append(f"    {k} = {v}")

    lines.append("")
    lines.append("-- IFEO Debuggers & SilentProcessExit --")
    ifeo = p_sec.get("ifeo_debuggers") or []
    spe = p_sec.get("silent_process_exit") or []
    if not ifeo and not spe:
        lines.append("  (nessun debugger IFEO / SilentProcessExit rilevato)")
    else:
        for item in ifeo:
            lines.append(f"  [IFEO] {item['target']} -> Debugger={item['debugger']}")
        for item in spe:
            lines.append(f"  [SilentProcessExit] {item['target']} -> MonitorProcess={item['monitor_process']}")

    appinit = p_sec.get("appinit_dlls") or []
    if appinit:
        lines.append("")
        lines.append("-- AppInit_DLLs --")
        for ai in appinit:
            lines.append(
                f"  [{ai['view']}] AppInit_DLLs={ai['AppInit_DLLs']} | LoadAppInit_DLLs={ai['LoadAppInit_DLLs']}"
            )

    lines.append("")
    lines.append("-- WMI Event Subscriptions (Persistenza Fileless) --")
    wmi = p_sec.get("wmi_subscriptions") or {}
    if not (wmi.get("filters") or wmi.get("consumers") or wmi.get("bindings")):
        lines.append("  (nessuna sottoscrizione WMI trovata)")
    else:
        for f in wmi.get("filters") or []:
            lines.append(f"  Filter  : {f['name']} (ns={f.get('namespace', '')}) => {f['query']}")
        for c in wmi.get("consumers") or []:
            lines.append(f"  Consumer: {c['name']} ({c['class']}) => {c['payload']}")
        for b in wmi.get("bindings") or []:
            lines.append(f"  Binding : {b['filter']} -> {b['consumer']}")

    lines.append("")
    lines.append("-- Scheduled Tasks (Attivi Non-Microsoft + Task MS Sospetti) --")
    tasks = p_sec.get("scheduled_tasks") or []
    if not tasks:
        lines.append("  (nessun task rilevato)")
    else:
        for t in tasks:
            flags = []
            if t.get("hidden"):
                flags.append("HIDDEN")
            if t.get("in_ms_windows_folder"):
                flags.append("IN_MS_FOLDER")
            flag_str = f" [{','.join(flags)}]" if flags else ""
            lines.append(
                f"  {t['path']} [{t['state']}]{flag_str} (User={t.get('user_id', '')}, RunLevel={t.get('run_level', '')})"
            )
            lines.append(f"    => {t.get('actions_summary', '')}")
            for tgt in t.get("targets") or []:
                if tgt.get("signature"):
                    h = f" | SHA256={tgt['sha256']}" if tgt.get("sha256") else ""
                    lines.append(f"    TargetSig: {tgt['executable']} -> {tgt['signature']}{h}")

    lines.append("")
    lines.append("-- Servizi Non-System32 (Auto/Running) & ServiceDll Anomale --")
    svcs = p_sec.get("non_system32_services") or []
    if not svcs:
        lines.append("  (nessuno)")
    else:
        for s in svcs:
            sig_part = f" | Sig={s['signature']}" if s.get("signature") else ""
            hash_part = f" | SHA256={s['sha256']}" if s.get("sha256") else ""
            dll_part = f" | ServiceDll={s['service_dll']}" if s.get("service_dll") else ""
            lines.append(
                f"  {s['name']} ({s.get('display_name', '')}) [{s['state']}/{s['start_mode']}] "
                f"RunAs={s.get('run_as', '')}"
            )
            lines.append(f"    => {s['path_name']}{dll_part}{sig_part}{hash_part}")

    # SECTION 4: Security, AV, Hosts, Proxy, Network
    sec = report.security
    net = report.network
    lines.append("")
    lines.append("=== 4. ANTIVIRUS, ESCLUSIONI DEFENDER, HOSTS, PROXY & RETE ===")

    lines.append("-- Prodotti Antivirus registrati (SecurityCenter2) --")
    av_prods = sec.get("security_center_products") or []
    if not av_prods:
        lines.append("  (nessun dato SecurityCenter2)")
    else:
        for p in av_prods:
            lines.append(
                f"  {p['name']} | Enabled={p['enabled']} | UpToDate={p['up_to_date']} | State={p['raw_hex']} | Exe={p.get('exe', '')}"
            )

    lines.append("")
    lines.append("-- Servizi Antivirus / Sicurezza --")
    av_svcs = sec.get("av_services") or []
    if not av_svcs:
        lines.append("  (nessuno rilevato)")
    else:
        for s in av_svcs:
            lines.append(f"  Svc {s['name']} ({s['display_name']}): {s['status']}/{s['start_type']}")

    lines.append("")
    lines.append("-- Windows Defender: Stato, Esclusioni & Minacce Recenti --")
    dfn = sec.get("defender") or {}
    lines.append(
        f"  Source={dfn.get('source') or 'Registry'} | AV_Enabled={dfn.get('antivirus_enabled')} | "
        f"RTP_Disabled={dfn.get('realtime_disabled')} | TamperProtection={dfn.get('tamper_protection')}"
    )
    lines.append(
        f"  ExclusionPath      : {'; '.join(dfn.get('exclusion_paths') or []) or '(nessuna)'}"
    )
    lines.append(
        f"  ExclusionProcess   : {'; '.join(dfn.get('exclusion_processes') or []) or '(nessuna)'}"
    )
    lines.append(
        f"  ExclusionExtension : {'; '.join(dfn.get('exclusion_extensions') or []) or '(nessuna)'}"
    )
    lines.append(
        f"  ExclusionIP        : {'; '.join(dfn.get('exclusion_ips') or []) or '(nessuna)'}"
    )
    if dfn.get("policy_overrides"):
        lines.append("  Defender Policy Overrides:")
        for k, v in dfn["policy_overrides"].items():
            lines.append(f"    {k} = {v}")
    if dfn.get("recent_threats"):
        lines.append(f"  Defender Recent Threats ({len(dfn['recent_threats'])}):")
        for thr in dfn["recent_threats"][:20]:
            lines.append(
                f"    ThreatID={thr.get('threat_id')} | Time={thr.get('initial_detection')} | "
                f"Proc={thr.get('process')} | Resources={thr.get('resources')}"
            )

    lines.append("")
    lines.append("-- File Hosts (righe attive non commentate) --")
    hosts = net.get("hosts_entries") or []
    if not hosts:
        lines.append("  (pulito — nessuna voce personalizzata)")
    else:
        for h in hosts:
            lines.append(f"  {h}")

    lines.append("")
    lines.append("-- Configurazione Proxy & DNS --")
    proxy = net.get("proxy") or {}
    lines.append(f"  HKCU Internet Settings: {proxy.get('hkcu') or '{}'}")
    if proxy.get("hklm"):
        lines.append(f"  HKLM Internet Settings: {proxy.get('hklm')}")
    for dns in net.get("dns_servers") or []:
        lines.append(
            f"  DNS [{dns['interface']}]: Static='{dns['static_dns']}' | DHCP='{dns['dhcp_dns']}'"
        )

    lines.append("")
    lines.append("-- Connessioni TCP Established (non-loopback) --")
    est = net.get("established_connections") or []
    if not est:
        lines.append("  (nessuna connessione attiva verso l'esterno)")
    else:
        for c in est:
            lines.append(
                f"  {c['process_name']} (PID {c['pid']}) [{c['family']}] "
                f"{c['local_addr']}:{c['local_port']} -> {c['remote_addr']}:{c['remote_port']} "
                f"[{c['remote_scope']}] | Sig={c.get('signature', '')}"
            )

    syn = net.get("syn_sent_connections") or []
    if syn:
        lines.append("")
        lines.append("-- Connessioni TCP SYN_SENT (tentativi in corso) --")
        for c in syn:
            lines.append(
                f"  {c['process_name']} (PID {c['pid']}) -> {c['remote_addr']}:{c['remote_port']} "
                f"[{c['remote_scope']}] | Sig={c.get('signature', '')}"
            )

    listeners = net.get("non_system32_listeners") or []
    if listeners:
        lines.append("")
        lines.append("-- Porte in ascolto (LISTEN) da processi Non-System32 / Non firmati --")
        for c in listeners:
            lines.append(
                f"  {c['process_name']} (PID {c['pid']}) LISTEN {c['local_addr']}:{c['local_port']} "
                f"| Path={c.get('process_path', '')} | Sig={c.get('signature', '')}"
            )

    # SECTION 5: Recent Executables & Scripts
    rec = report.recent_files
    lines.append("")
    lines.append(
        f"=== 5. ESEGUIBILI / SCRIPT RECENTI (ULTIMI {rec.get('days', 90)}gg, ORDINATI DAL PIÙ RECENTE) ==="
    )
    for d in rec.get("directories") or []:
        lines.append(
            f"-- {d.get('label', '')}: {d['directory']} "
            f"(trovati={d['total_matched']}, mostrati={d['shown']}, errori_accesso={d['access_errors']}) --"
        )
        if not d["files"]:
            lines.append("  (nessun file recente)")
        else:
            for f in d["files"]:
                sig_p = f" | Sig={f['signature']}" if f.get("signature") else ""
                hash_p = f" | SHA256={f['sha256']}" if f.get("sha256") else ""
                lines.append(
                    f"  {f['modified']} | {f['size_mb']:>6.2f} MB | {f['path']}{sig_p}{hash_p}"
                )

    # SECTION 6: Audit errors / diagnostics
    if report.errors:
        lines.append("")
        lines.append("=== 6. DIAGNOSTICA / ERRORI NON BLOCCANTI DURANTE LA SCANSIONE ===")
        for err in report.errors:
            lines.append(f"  {err}")

    lines.append("")
    lines.append("=" * 80)
    lines.append("  FINE REPORT TRIAGE")
    lines.append("=" * 80)
    return "\n".join(lines) + "\n"


def save_reports(
    report: TriageReport, txt_path: Path, write_json: bool = True
) -> tuple[Path, Path | None]:
    txt_path.parent.mkdir(parents=True, exist_ok=True)
    txt_content = render_text_report(report)
    txt_path.write_text(txt_content, encoding="utf-8")

    json_path: Path | None = None
    if write_json:
        json_path = txt_path.with_suffix(".json")
        # Exclude internal pid_map lookup table from JSON bloat? Actually keep compact summary
        data = report.to_dict()
        if "processes" in data and "pid_map" in data["processes"]:
            data["processes"] = {k: v for k, v in data["processes"].items() if k != "pid_map"}
        json_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
    return txt_path, json_path
