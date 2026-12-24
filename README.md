# Windows 10 Malware Triage Toolkit (Python -> EXE)

Strumento forense **read-only** scritto in Python con chiamate native Win32/NT API (`ctypes`, `winreg`, `wintrust.dll`, `crypt32.dll`, `iphlpapi.dll`, `advapi32.dll`, COM WMI/Task Scheduler) per eseguire un triage malware accuratissimo su **Windows 10**.

## Cosa analizza (e miglioramenti rispetto allo script PowerShell originale)

0. **Riepilogo Allerte Prioritizzate (`CRITICAL` / `HIGH` / `MEDIUM`)**: evidenzia subito le anomalie gravi all'inizio del report, con evidenze complete e hash **SHA-256**.
1. **Processi, Browser Command Lines & Firme Digitali**:
   - Enumerazione nativa Win32 (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `NtQueryInformationProcess`, `GetTokenInformation`) + arricchimento WMI e `SeDebugPrivilege`.
   - Risoluzione del nome del processo padre (`PPID -> ParentName`), utente proprietario, data avvio e **command line completa** (non troncata a 220 caratteri).
   - Verifica firme Authenticode **sia embedded sia nei cataloghi di sistema Windows** (`WinVerifyTrust` + `CryptCATAdmin*`, come `Get-AuthenticodeSignature`) con estrazione del **Publisher/Signer** e hash **SHA-256** sui binari non firmati o compromessi (`HashMismatch`, `Revoked`, `Distrusted`).
   - Rilevamento `chrome.exe` / `msedge.exe` con percorsi anomali o flag di hijack (distinguendo il benigno `--type=crashpad-handler`).
   - Rilevamento processi di sistema mascherati (`svchost.exe`, `lsass.exe`, `explorer.exe`, `csrss.exe`, ecc.) e LOLBin/interpreti attivi con argomenti sospetti (`-enc`, `IEX`, `DownloadString`, ecc.).
2. **Browser Hijack (Chrome, Edge, Brave, Firefox)**:
   - Policy ricorsive HKLM/HKCU (64-bit e WOW6432Node) con alert automatici su `ExtensionInstallForcelist`, `ProxyServer`, `SafeBrowsingEnabled`, ecc.
   - `NativeMessagingHosts` (Chrome + Edge) con verifica esistenza, firma digitale e SHA-256 dell'eseguibile target.
   - Estensioni esterne registrate nel Registro (`SOFTWARE\Google\Chrome\Extensions`, `Microsoft\Edge\Extensions`).
   - Estensioni installate in tutti i profili con **risoluzione nomi localizzati (`__MSG_*__` da `_locales`)**, lettura di `Preferences` / `Secure Preferences` per scovare estensioni **Unpacked / Sideloaded** (anche fuori dalla cartella `Extensions\`), controllo `from_webstore`, `update_url` e permessi pericolosi.
   - Parser binario nativo **MS-SHLLINK (`.lnk`)** + fallback `WScript.Shell` per rilevare scorciatoie dirottate su Desktop, Taskbar e Start Menu.
3. **Persistenza**:
   - Chiavi `Run` / `RunOnce` / `Policies\Explorer\Run` (sia vista 64-bit che 32-bit WOW64) con firma/SHA-256 dei target.
   - Cartelle Startup (utente e ProgramData) con risoluzione `.lnk`.
   - `Winlogon` (HKLM + HKCU), `IFEO Debuggers`, `SilentProcessExit`, `AppInit_DLLs`.
   - Sottoscrizioni **WMI Fileless** (`root\subscription`: `__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding`).
   - **Scheduled Tasks** via `Schedule.Service` COM (inclusi task nascosti, `ComHandler` e task sospetti nascosti dentro `\Microsoft\Windows\`) + fallback XML.
   - **Servizi** Non-System32 (Auto/Running) + controllo `ServiceDll` sui servizi `svchost`.
4. **Antivirus, Esclusioni Defender, Hosts, Proxy & Rete**:
   - Servizi AV/EDR (Bitdefender, Defender, ecc.) + stato decodificato di `root\SecurityCenter2` (`AntiVirusProduct`).
   - Esclusioni Windows Defender (`Path`, `Process`, `Extension`, `IP`), `TamperProtection`, policy di disabilitazione e cronologia rilevamenti (`MSFT_MpThreatDetection`).
   - File `hosts` (con alert su domini AV/bancari/Google), Proxy HKCU/HKLM, DNS statici/DHCP.
   - Connessioni TCP IPv4 & IPv6 (`ESTABLISHED`, `SYN_SENT` e `LISTEN` non-System32) tramite `iphlpapi.dll`, mappate a processo, percorso e stato firma.
5. **Eseguibili e Script Recenti (90 giorni)**:
   - Scansione veloce via `os.scandir` su `%APPDATA%`, `%LOCALAPPDATA%\Temp`, `%TEMP%`, `C:\Users\Public`, `%USERPROFILE%\Downloads`.
   - **Ordinati dal più recente al più vecchio** (così i dropper recenti non vengono mai tagliati dal limite), con firma digitale e SHA-256.

---

## Come compilare l'eseguibile `.exe` per Windows 10

> **Nota importante (macOS -> Windows):** PyInstaller non supporta il cross-compiling nativo da macOS a Windows perché deve impacchettare il runtime Python e le DLL Windows. Per ottenere un `.exe` Windows 10 x64 genuino e stabile usa una delle due modalità qui sotto (mai compilare sul PC sospetto infetto!).

### Opzione 1 (Consigliata da macOS): GitHub Actions su runner Windows reale
Il repository include già `.github/workflows/build-windows-exe.yml`:
1. Carica questa cartella su un repository GitHub (anche **privato**).
2. GitHub Actions compila automaticamente su `windows-2022` con **Python 3.12 x64**, esegue i test e persino uno smoke-test reale dell'`.exe` su Windows.
3. Scarica l'artifact `win10-malware-triage-exe` contenente:
   - `triage_malware_win10.exe` (eseguibile singolo portatile)
   - `triage_malware_win10_portable.zip` (bundle cartella, meno soggetto a falsi positivi di Bitdefender/Defender)
   - `SHA256SUMS.txt`

### Opzione 2: Compilazione locale su un PC Windows 10/11 pulito
1. Installa **Python 3.12 (64-bit)** da python.org (spuntando *Add Python to PATH*).
2. Copia questa cartella sul PC Windows pulito e fai doppio clic su `build\build_windows.bat`.
3. Troverai gli eseguibili pronti nella cartella `dist\`.

---

## Come eseguirlo sul PC Windows 10 da analizzare

1. Copia `triage_malware_win10.exe` (o la cartella estratta da `triage_malware_win10_portable.zip`) su una chiavetta USB o sul Desktop del Windows 10.
2. Fai **doppio clic** (chiederà l'elevazione UAC ad Amministratore per leggere tutte le command-line, i task di sistema e le esclusioni di Defender; se clicchi *No*, prosegue comunque segnalando i privilegi ridotti).
3. Al termine troverai sul Desktop due file:
   - `triage_malware_<NOME_PC>_<DATA_ORA>.txt` (report completo leggibile)
   - `triage_malware_<NOME_PC>_<DATA_ORA>.json` (dati strutturati per analisi approfondita)

### Opzioni da riga di comando utili
```bat
triage_malware_win10.exe --classic-name          # Salva esattamente come Desktop\triage_malware_hp.txt
triage_malware_win10.exe --days 180              # Estende la scansione file recenti a 180 giorni
triage_malware_win10.exe --no-elevate --no-pause # Modalità non interattiva
triage_malware_win10.exe --out C:\Temp\rep.txt   # Percorso personalizzato
```

> **Nota sui falsi positivi Antivirus (Bitdefender / Defender):** gli eseguibili PyInstaller `--onefile` non firmati con certificato EV possono occasionalmente generare falsi positivi euristici perché si auto-estraggono in `%TEMP%`. Per ridurre questo rischio lo spec disabilita UPX (`upx=False`) e include metadati PE; se l'antivirus blocca comunque il file singolo, usa la variante `triage_malware_win10_portable.zip` (`--onedir`).
