# Isolation Bytes Antivirus

A cross-platform antivirus and security suite with a cloud-connected dashboard, YARA malware scanning, ML-assisted threat detection, real-time monitoring, encrypted quarantine, and a Windows MSIX desktop shell.

**Website:** [https://isolation-bytes.com](https://isolation-bytes.com)

## Architecture

Isolation Bytes consists of several components:

| Component | Description |
|-----------|-------------|
| **Cloud Server** | Flask-based cloud application serving the web dashboard, login, license validation, downloads, and API endpoints at `https://isolation-bytes.com`. On this PC it runs on `127.0.0.1:8000` behind the Cloudflare Worker (see Current Deployment). |
| **MSIX Desktop Shell** | WPF WebView2 app (`IsolationBytes.msix`) that loads the cloud dashboard in a native Windows window with auto-update support |
| **Login Launcher** | Thin Windows client (`IsolationBytesLogin.exe`) that authenticates against the cloud API, validates licenses, and launches the MSIX app |
| **Universal Launcher** | Cross-platform installer/launcher (`IsolationBytesLauncher.exe`) that downloads, trusts, and installs the MSIX on Windows, or installs ClamAV + Python scanners on macOS/Linux/ChromeOS |
| **Local Antivirus Server** | PyInstaller-bundled local server embedded inside the MSIX for on-device scanning, folder watching, and quarantine |
| **Universal Installer Scripts** | Platform-specific shell/batch scripts for Windows, macOS, Linux, ChromeOS, iOS, and Android |

## Current Deployment (Local Background Processes)

`https://isolation-bytes.com` is currently served by the `isolation-bytes` Cloudflare Worker. The Worker proxies the site to the Flask cloud server running on this PC through a Cloudflare quick tunnel. This setup depends on local processes on this PC. If they stop, or the PC restarts, the website, login, and agent dashboard stop working.

| Process | What it does | Start command |
|---------|--------------|---------------|
| Flask cloud server | Login, dashboard (`index.html`), YARA scanner (`yara_scanner.html`), license checks, agent API, and admin hash updates. Listens on `127.0.0.1:8000`. | `BEHIND_PROXY=1 PROXY_PORT=8000 .venv/Scripts/python.exe -m waitress --listen=127.0.0.1:8000 --threads=8 wsgi:application` |
| Cloudflare quick tunnel | Gives the Worker a public URL that reaches the local Flask server. The URL changes each time the tunnel starts. | `%LOCALAPPDATA%\IsolationBytes\cloudflared\cloudflared.exe tunnel --no-autoupdate --url http://127.0.0.1:8000` |
| Standalone agent (optional) | Connects to `https://isolation-bytes.com` and appears on the dashboard and YARA page. | `.venv/Scripts/python.exe standalone_agent.py --server https://isolation-bytes.com --key <CLOUD_API_KEY from .env>` |

- Put the tunnel URL printed by cloudflared into `ORIGIN_URL` in `worker/wrangler.toml`, then run `cd worker && npx wrangler deploy`. The current value is a quick tunnel URL that only works while that tunnel process is alive.
- On `isolation-bytes.com`, the Worker keeps `/edr`, `/health`, and `/api/edr/*`. It proxies all other routes to Flask, including `/`, `/login`, `/dashboard`, `/yara-scanner`, `/yara_scanner.html`, static files, downloads, `/api/user/login`, and `/agent/*`.
- The Worker's own agent API (`/agent/register`, `/agent/heartbeat`, `/agent/report`, `/agent/quarantine-key`, `/agent/update-check`) is handled by the Worker only on the `*.workers.dev` address. On `isolation-bytes.com` those paths go to the Flask server.

## Features

### Detection and Scanning

- YARA rule scanning for files and running processes
- Hash signatures, fuzzy hashing (TLSH/ssdeep), and heuristics
- EMBER, BODMAS, and ONNX-based ML model scoring
- Recursive folder watching and on-access scanning
- Real-time process monitoring
- Network traffic and DNS monitoring
- Ransomware and persistence checks
- Advanced EDR (ADR) engine: on-access protection, fileless attack detection, Advanced Threat Control, anti-exploit, and anti-tamper (see below)
- Windows Defender integration on Windows
- ClamAV integration on macOS, Linux, and ChromeOS (auto-installed via package managers)
- VirusTotal enrichment (optional, API key required)
- MalwareBazaar signature updates (optional, API key required)

### Advanced EDR (ADR) Protection

The built-in EDR engine (`security/edr/`) adds five protection layers. It starts with the local server, the standalone agent, and when `/start_realtime` is called.

| Layer | Module | What it does |
|-------|--------|--------------|
| **On-access anti-malware** | `security/edr/on_access.py` | Watches user-writable folders (Downloads, Desktop, Documents, Temp, Public Downloads, plus `EDR_WATCH_DIRS`). Scans each new or changed file with local hashes, signature DB, YARA, EMBER/BODMAS ML models, and ransomware-extension heuristics. Confirmed malware is quarantined, or blocked in place if quarantine fails. |
| **Fileless attack detection** | `security/edr/fileless.py` | Monitors new processes and command lines. Decodes base64 PowerShell payloads, catches download cradles, WMI execution, mshta/regsvr32/rundll32 abuse, shadow-copy deletion, credential dumping, Office/browser/PDF-to-shell chains, system binary masquerading, and executable memory artifacts (memfd, anonymous executable regions, modules from Temp). |
| **Advanced Threat Control** | `security/edr/threat_control.py` | Behavioral scoring and response: defense evasion, credential access, persistence, lateral movement, exfiltration, C2-port connections, bind shells, new Run-key/startup entries, and ransomware-style file modification bursts. |
| **Anti-exploit** | `security/edr/anti_exploit.py` | Protects Office, browsers, PDF readers, media players, and script hosts. Checks DEP/ASLR/CFG mitigations, untrusted modules from temp folders, heap-spray indicators, exploit parent-child chains, script-host network activity, and missing critical OS patches. |
| **Anti-tamper** | `security/edr/anti_tamper.py` | Baselines and verifies antivirus files (EDR modules, YARA rules, signatures, detectors) with hash manifest and automatic backup/restore, monitors Defender registry policy keys, detects commands that try to kill or stop protection, and restarts stopped protection engines. |

Configuration (environment variables, all optional):

```dotenv
EDR_AUTO_RESPOND=1          # 0 disables automatic terminate/block/quarantine response
EDR_AUTO_RESTORE=1          # 0 disables anti-tamper automatic restore
EDR_BLOCK_IP=1              # 0 disables firewall blocking of C2 connections
EDR_ON_ACCESS_MODE=block    # block (quarantine/deny) or alert (detect only)
EDR_DISABLED_FEATURES=      # comma list: on_access,fileless,threat_control,anti_exploit,anti_tamper
EDR_WATCH_DIRS=             # extra folders to watch (os.pathsep separated)
EDR_PROTECTED_PATHS=        # extra files/folders protected by anti-tamper
EDR_REQUIRE_AUTH=0          # 1 requires login or X-Api-Key for /api/edr/*
```

Dashboard and API:

- Dashboard page: `/edr` (also linked from the dashboard Tools menu)
- `GET /api/edr/status`, `GET /api/edr/features`, `GET /api/edr/features/<name>`
- `POST /api/edr/start`, `POST /api/edr/stop`, `POST /api/edr/features/<name>/start|stop`
- `GET /api/edr/events`, `GET /api/edr/alerts`, `POST /api/edr/alerts/clear`, `GET /api/edr/attack-chains`
- `POST /api/edr/scan` (`{"path": "..."}`), `POST /api/edr/scan-now`
- `POST /api/edr/response` (`{"action": "kill_process|block_ip|unblock_ip|quarantine_file|scan_path|verify_integrity", ...}`)
- `GET|POST /api/edr/antiexploit/audit`, `POST /api/edr/integrity/verify`

Headless usage and self-test:

```bash
python -m security.edr                  # run all EDR engines
python -m security.edr --scan C:\\Users\\Public\\Downloads
python -m security.edr --analyze-cmd "powershell.exe -enc ..."
python -m security.edr --selftest
```

## Cloudflare Worker

`worker/` contains a Cloudflare Worker for edge telemetry and agent APIs. It targets the `isolation-bytes` service.

- Agent API on the `workers.dev` address only: `/agent/register`, `/agent/heartbeat` (returns queued commands and auto-blocks flagged/C2 connections), `/agent/report`, `/agent/quarantine-key`, `/agent/update-check`. On `isolation-bytes.com` these paths are proxied to Flask.
- EDR API: `/api/edr/ingest`, `/api/edr/events`, `/api/edr/alerts`, `/api/edr/agents`, `/api/edr/status`, `/api/edr/commands`
- EDR dashboard: `GET /edr` on `isolation-bytes.com`, `GET /` on the `workers.dev` address (read-only, loads automatically). Health check: `GET /health`
- Origin proxy: `ORIGIN_URL` is set to the local Flask quick tunnel, so `/`, `/login`, `/dashboard`, `/yara-scanner`, and `/agent/*` on `isolation-bytes.com` go to Flask. Keep `ORIGIN_URL` synced with the current tunnel URL.
- Storage: optional KV (`EDR_KV`). Auth: the Worker secret `API_KEY` must equal `CLOUD_API_KEY` in `.env` for ingest and commands (`PUBLIC_DASHBOARD=0` also protects dashboard data reads).

Deploy with `cd worker && npx wrangler deploy` (this project uses Bun: `"$FREEBUFF_BUN" x wrangler deploy`), or paste `worker/src/index.js` into the Cloudflare dashboard editor. See `worker/README.md` for details.

### Cross-Platform Support

| Platform | Installation Method | Scanner |
|----------|-------------------|---------|
| **Windows 10/11** | MSIX + AppInstaller (auto-update) | Windows Defender + YARA + ML |
| **macOS 10.13+** | Shell installer / Universal launcher | ClamAV + YARA + ML |
| **Linux** | Shell installer / Universal launcher | ClamAV + YARA + ML |
| **ChromeOS** | PWA / Linux container (Crostini) | ClamAV + YARA + ML |
| **Android** | APK / PWA | YARA + ML (portable) |
| **iOS / iPadOS** | PWA / Web Clip profile | YARA + ML (portable) |
| **Any device** | PWA from `https://isolation-bytes.com` | Cloud-assisted |

### Quarantine and Remediation

- Fernet-encrypted quarantine
- Safe quarantine behavior for protected OS paths
- Ransomware and persistence review before bulk quarantine
- Quarantine listing, restore, deletion, and delete-all controls
- File encryption and decryption through the dashboard

### Dashboard and Administration

- Cloud-hosted web dashboard at `https://isolation-bytes.com`
- Cloud-based user authentication and license validation
- Windows Firewall integration
- Administrator service for protected scans, firewall actions, and quarantine actions
- Local findings assistant with report, IOC, prioritization, and service-status tools
- Startup apps management across platforms
- Network monitoring and blocking
- Process and service management

## Installation

### Windows (Recommended)

1. Download **IsolationBytesLauncher.exe** from the [install page](https://isolation-bytes.com/install)
2. Run it — it automatically:
   - Downloads the MSIX package and certificate
   - Trusts the certificate in `Root` and `TrustedPeople` stores
   - Installs the MSIX via `Add-AppxPackage`
   - Launches the app

Alternatively, use PowerShell:

```powershell
iwr https://isolation-bytes.com/download/install-windows.ps1 -UseBasicParsing | iex
```

Or use the Windows AppInstaller:

```
https://isolation-bytes.com/download/IsolationBytes.appinstaller
```

### macOS

```bash
bash install-macos.sh
```

Creates a `.app` bundle in `/Applications`. Auto-installs ClamAV via Homebrew if missing.

### Linux

```bash
bash install-linux.sh
```

Auto-detects the browser (Chromium, Firefox, Epiphany, Midori, Falkon). Installs ClamAV via the system package manager (`apt`, `dnf`, `pacman`, `apk`, `zypper`, `emerge`, `xbps-install`, FreeBSD `pkg`).

### ChromeOS

Install as a PWA from Chrome's address bar, or use the Linux container (Crostini) with the Linux installer.

### iOS / iPadOS

Open `https://isolation-bytes.com` in Safari, tap **Share > Add to Home Screen**. Or download the [Configuration Profile](https://isolation-bytes.com/download/install-ios.mobileconfig) for a fullscreen web app with its own icon.

### Android

**Option 1: APK / PWA**

Download the APK from the [install page](https://isolation-bytes.com/install) or install as a PWA from Chrome.

**Option 2: Termux (Python agent — no root required)**

1. Install [Termux from F-Droid](https://f-droid.org/packages/com.termux/) (not Play Store — it's outdated)
2. Open Termux and run:
   ```bash
   pkg install python git -y
   pip install psutil requests
   termux-setup-storage
   git clone https://github.com/soluzka/Isolation_Bytes.git
   cd Isolation_Bytes && git checkout security-v2
   python mobile_agent.py --server https://isolation-bytes.com --key <CLOUD_API_KEY from .env>
   ```

Without root: reports CPU, memory, disk, battery, file scanning, and network discovery. Process list is limited to Termux's sandbox.
With root: full process list, all network connections, and firewall blocking — same as the Windows agent.

### Universal (Any OS with Python 3.8+)

```bash
python universal_launcher.py
```

Auto-detects the OS, installs the appropriate components, and launches the app. Supports `--install`, `--launch`, `--uninstall`, `--status`, `--update`, `--repair`, and `--silent` modes.

## MSIX Package Identity

| Property | Value |
|----------|-------|
| Package Name | `soluzka.IsolationBytes` |
| Application ID | `IsolationBytes` |
| AUMID | `soluzka.IsolationBytes!IsolationBytes` |
| Publisher | `CN=soluzka, O=soluzka, C=US` |
| Auto-update | Every 6 hours via AppInstaller |

## Login Launcher

`IsolationBytesLogin.exe` is a thin Windows client that:

- Loads the login page from `https://isolation-bytes.com`
- Validates licenses via `POST /api/license/validate`
- Authenticates users via `POST /api/user/login`
- Launches the MSIX app after successful login
- No embedded server, no embedded secrets
- All authentication is server-side

## Building from Source

### Prerequisites

- Python 3.11+
- .NET 8 SDK
- Windows SDK (for `makeappx.exe` and `signtool.exe`)
- PyInstaller

### Full Build (Cloud Server + Login Launcher + MSIX)

```powershell
python build_config.py
```

This builds:
1. `cloud_server.exe` and `AntivirusServerLogin.exe` via `buildconfig.py`
2. `antivirus_server` onedir via PyInstaller
3. `IsolationBytesLauncher.exe` (universal launcher)
4. `IsolationBytes.msix` (signed, with WPF shell + embedded antivirus_server)
5. `IsolationBytes.cer` (public certificate for sideload trust)
6. `make_admin_hash.exe` (admin hash generator, no Python needed)

### Partial Builds

```powershell
python buildconfig.py --cloud       # only cloud_server.exe
python buildconfig.py --launcher    # only IsolationBytesLogin.exe
python buildconfig.py --admin-hash  # only make_admin_hash.exe
python build_config.py --skip-exe   # MSIX only (requires existing antivirus_server onedir)
```

### Admin Hash EXE (`dist/make_admin_hash.exe`)

`make_admin_hash.exe` runs without Python. It creates a bcrypt admin hash and can update both `.env` files:

- **Local `.env` (on this computer):** writes `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `CLOUD_ADMIN_USERNAME`, and `CLOUD_ADMIN_PASSWORD_HASH`.
- **Website `.env` (on the server):** sends the same values to `POST /api/admin-credentials` with the `X-Api-Key` header. The server writes its own `.env`. This works on any server that uses the same `CLOUD_API_KEY` or receives `--api-key`.

Commands:

```powershell
dist\make_admin_hash.exe --username NAME --password PASS --write-env
dist\make_admin_hash.exe --username NAME --password PASS --write-env --server https://isolation-bytes.com
dist\make_admin_hash.exe --username NAME --password PASS --server https://isolation-bytes.com --api-key <key>
```

- `--write-env` updates the local `.env` found near the EXE or current folder.
- `--server` updates the local `.env` and pushes to the website. The key comes from `--api-key`, or from `CLOUD_API_KEY` in the local `.env`.
- Double-click: it asks for username and password (blank generates them), then asks before updating the local `.env` (default Yes), then asks for the website URL (Enter = `https://isolation-bytes.com`, `skip` = local only).
- Log in with the username and password you entered, not with the hash line.
- **Plaintext `ADMIN_PASSWORD`:** it is never added or removed automatically. If the `.env` already has an `ADMIN_PASSWORD=` line, both the local update and the website update replace it with the new password so it stays in sync with the hash. If the line does not exist, it is not created. To stop storing plaintext, delete that line from `.env` yourself.
- The running Flask server reads `.env` on each login (`_reload_env`), so an admin hash update applies on the next login without a restart.
- To remove plaintext from the local `.env` manually, delete the `ADMIN_PASSWORD=` line. The configured admin login uses `ADMIN_PASSWORD_HASH` first, then falls back to `ADMIN_PASSWORD` if it exists.


### Build Outputs

| Artifact | Location | Approx. Size |
|----------|----------|-------------|
| `IsolationBytes.msix` | `dist/` | ~1.9 GB |
| `IsolationBytes.cer` | `dist/` | ~1 KB |
| `IsolationBytes.appinstaller` | `dist/` | ~2 KB |
| `IsolationBytesLauncher.exe` | `dist/` | ~6 MB |
| `AntivirusServerLogin.exe` | `dist/` | ~154 MB |
| `IsolationBytesLogin.exe` | `dist/` | ~154 MB |
| `cloud_server.exe` | `dist/` | ~293 MB |
| `make_admin_hash.exe` | `dist/` | ~7 MB |
| `antivirus_server/` | `dist/` | onedir |

## Configuration

Create a `.env` file in the project root. At minimum, configure a Fernet key:

```dotenv
FERNET_KEY=<44-character base64 Fernet key>
```

Generate one with:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Other important settings:

```dotenv
CLOUD_API_KEY=<64-character hex key for agents>
ADMIN_USERNAME=<configured admin username>
ADMIN_PASSWORD_HASH=<bcrypt hash for the admin login>
ADMIN_PASSWORD=<optional plaintext copy; updated only if this line already exists>
CLOUD_ADMIN_USERNAME=<same admin username>
CLOUD_ADMIN_PASSWORD_HASH=<same bcrypt hash>
MALWAREBAZAAR_API_KEY=<optional API key>
VT_API_KEY=<optional VirusTotal API key>
```

- **Agents need the `.env` API key.** Agents authenticate to `/agent/*` on `https://isolation-bytes.com` with `X-Api-Key: <CLOUD_API_KEY>`. The key in `standalone_agent.py` (`DEFAULT_API_KEY`), `static/sw.js`, and the dashboard install command (from `{{ cloud_api_key }}`) must match `CLOUD_API_KEY` in `.env`. The Worker secret `API_KEY` must also be the same value, or `/api/edr/ingest` and `/api/edr/commands` reject the agent.
- **Admin login:** `POST /login` accepts the configured admin username with the bcrypt hash (`ADMIN_PASSWORD_HASH` / `CLOUD_ADMIN_PASSWORD_HASH`), falls back to `ADMIN_PASSWORD` plaintext when that line exists, and also accepts the daily rotating admin credentials.
- **Make or change the admin hash** with `dist/make_admin_hash.exe` (or `python tools/make_admin_hash.py`). See Admin Hash EXE above for the exact local and website behavior.
- The Worker's `/api/edr/*` routes are separate from the Flask site. On `isolation-bytes.com` they are answered by the Worker; the Flask dashboard and YARA scanner pages use the Flask session login.

Never commit `.env`, `.pfx`, `.p12`, private keys, API keys, quarantine data, or local model files.

## Scanning Guidance

- YARA rules are loaded from `security/yara_rules/`
- ClamAV definitions are updated via `freshclam` on non-Windows systems
- Windows uses `Update-MpSignature` for Defender definitions
- Broad matches in legitimate OS files should be reviewed as heuristic indicators
- Protected scans and remediation may require the administrator service
- Use the dashboard review controls before bulk quarantine actions

## Administrator Service

The administrator service allows the dashboard to request privileged operations without running the dashboard itself as Administrator.

Supported operations:
- Protected YARA scans
- Multiple configured scan roots
- Public-IP firewall block and unblock
- Quarantine restore and deletion
- Service status and audit logging

The service uses a restricted local named pipe. It does not expose arbitrary shell commands or unrestricted file paths.

```powershell
.\manage_admin_service.ps1 Install `
  -ProtectedScanRoots 'C:\Users\Public\Downloads;D:\Samples' `
  -QuarantineRestoreRoots 'C:\ProgramData\AntivirusServer\restored'

.\manage_admin_service.ps1 Start
.\manage_admin_service.ps1 Status
.\manage_admin_service.ps1 Stop
.\manage_admin_service.ps1 Uninstall
```

## Privacy and Data Handling

The application may access:
- Files and running processes selected for scanning
- Network connection metadata
- Quarantine records
- Optional external malware reputation services (VirusTotal, MalwareBazaar)
- The optional local GGUF assistant model

For the full privacy policy, see [PRIVACY.md](PRIVACY.md).

## Security

See [SECURITY.md](SECURITY.md) for supported versions and vulnerability reporting guidance.

## License

See [LICENSE](LICENSE) for licensing information.

## Platform Limitations

Isolation Bytes is designed to work across all major platforms. However, each
operating system imposes its own sandbox and permission restrictions that
affect what the agent can do without user interaction.

### Admin/Root Elevation

The agent automatically elevates to admin/root on startup so it can block,
unblock, and quarantine files system-wide (including system files owned by
TrustedInstaller on Windows).

| Platform | Elevation Method | User Interaction | Auto-Start |
|----------|-----------------|------------------|------------|
| **Windows (MSIX)** | C# launches agent with `Verb="runas"` → UAC prompt | One UAC click on first launch | Task Scheduler (`/rl HIGHEST`) — no more prompts after first time |
| **Windows (standalone EXE)** | Python `ShellExecuteW(runas)` → UAC prompt | One UAC click on first launch | Task Scheduler (`/rl HIGHEST`) — no more prompts after first time |
| **Windows (from source)** | Python `ShellExecuteW(runas)` with `pythonw.exe` → UAC prompt | One UAC click on first launch | Task Scheduler (`/rl HIGHEST`) — no more prompts after first time |
| **Linux** | `pkexec` (GUI prompt) or `sudo` (terminal) | One password prompt | systemd system service (runs as root) — no more prompts |
| **macOS** | `osascript` (GUI admin prompt) or `sudo` | One password prompt | LaunchDaemon (runs as root) — no more prompts |
| **ChromeOS** | Same as Linux (Crostini container) | One password prompt | systemd service — no more prompts |

### OS-Level Restrictions (Cannot Be Bypassed)

These are hard limitations imposed by the operating system vendor. No app can
override them without jailbreaking/rooting the device.

| Platform | Limitation | What Still Works |
|----------|-----------|-----------------|
| **Android** (no root) | Cannot elevate to root. Cannot modify system file permissions. Cannot see all processes. | Block/quarantine files in shared storage (`/storage/emulated/0/`). Scan Downloads, Documents, Pictures, Music, Movies, DCIM. Report findings to cloud. Receive commands from dashboard. |
| **Android** (rooted) | Full access — same as Windows/Linux agent | Full process list, all network connections, firewall blocking, system file quarantine |
| **iOS / iPadOS** | Cannot run background agents. Cannot elevate. Third-party apps cannot auto-launch at boot. | PWA blocks suspicious downloads via service worker. Reports to cloud while open. Dashboard access. Push notifications for security alerts. |
| **PWA (any browser)** | Cannot access local filesystem. Cannot run background processes indefinitely. | Blocks suspicious downloads. Reports PWA status to cloud dashboard. Receives commands (delete quarantine, unblock). Offline caching. |
| **ChromeOS (host)** | Cannot scan ChromeOS host processes from Linux container | Scans Linux container files and network. Shared network monitoring. |
| **Windows (MSIX sandbox)** | MSIX AppContainer blocks `ShellExecuteW(runas)` from Python | The C# shell launches the agent outside the sandbox with `Verb="runas"`. Agent copies itself to `%LOCALAPPDATA%\IsolationBytes\` and runs elevated. |

### How to Work Around the Limitations

#### Android (no root)

The agent runs as a foreground service with storage permissions. It can
block and quarantine files in shared storage but cannot touch system files
or see all processes.

**To get full access:**
1. Root the device (e.g. via Magisk)
2. Install the APK
3. Grant root access to Isolation Bytes via Magisk
4. The agent automatically detects root and enables full process scanning,
   network connection monitoring, and firewall blocking

**Without root, you still get:**
- Scanning of Downloads, Documents, Pictures, Music, Movies, DCIM
- Blocking/quarantine of suspicious files in shared storage
- Cloud dashboard reporting
- Remote commands (scan now, quarantine, delete quarantine, unblock)

#### iOS / iPadOS

Apple does not allow third-party background agents or auto-launch at boot.
This is a hard OS restriction — no app can bypass it.

**What you can do:**
1. Install the PWA (Safari > Share > Add to Home Screen) for fullscreen app
2. Enable notifications for security alerts
3. Pin to home screen or Dock for one-tap access
4. The PWA blocks suspicious downloads via the service worker
5. While the PWA is open, it reports to the cloud dashboard and receives
   commands

**For developers (Xcode):**
Build a native WKWebView wrapper with `BGAppRefreshTask` for limited
background checks. Even then, iOS limits background execution to brief
windows — it cannot run a persistent agent.

#### PWA (any browser)

The PWA runs in the browser sandbox — it cannot access the local filesystem
or run indefinitely in the background.

**What you can do:**
1. Install the PWA (Add to Home Screen / Install App)
2. The service worker blocks downloads of suspicious file types (.exe, .dll,
   .bat, .cmd, .ps1, .vbs, .js, .wsf, .hta, .scr, .pif, .com, .msi, .jar,
   .sh, .apk, .dex, .lnk, .reg, .inf)
3. The PWA reports its status to the cloud dashboard every 30 seconds
4. It polls for commands every 15 seconds (scan, quarantine, unblock, delete)
5. Offline caching keeps the dashboard accessible without internet

**For full device scanning:** Install the native agent (Windows EXE, Linux
script, macOS installer, or Android APK).

#### ChromeOS (host)

ChromeOS host processes are not visible from the Linux container (Crostini).

**What you can do:**
1. Install the Linux agent inside the Crostini container
2. The agent scans all files inside the container
3. Network monitoring covers the container's connections (shared with
   ChromeOS)
4. Files in the Linux container's home directory are fully scanned and
   can be blocked/quarantined

**For ChromeOS host scanning:** Use the PWA from Chrome — it blocks
suspicious downloads at the browser level.

#### Windows (MSIX sandbox)

MSIX apps run in an AppContainer sandbox that blocks `ShellExecuteW(runas)`
from Python. The agent cannot elevate itself from inside the sandbox.

**How Isolation Bytes handles this:**
1. The C# MSIX shell (`IsolationBytes.exe`) copies the agent EXE to
   `%LOCALAPPDATA%\IsolationBytes\IsolationBytesAgent.exe`
2. The C# shell launches the copied agent with `Verb="runas"` — this
   triggers a UAC prompt
3. User clicks Yes once
4. The agent runs as admin outside the sandbox
5. The agent's `--auto-start` flag creates a Task Scheduler entry with
   `/rl HIGHEST` so it auto-starts as admin on future boots (no more UAC
   prompts)

**If UAC is declined:** The MSIX app still works (dashboard, web view) but
block/quarantine of system files won't work. Re-launch the app and click
Yes on the UAC prompt to enable full protection.

**For silent deployment (no UAC):** Deploy via MDM/Intune with the MSIX
pre-installed and a scheduled task pre-created with admin privileges.

### Quarantine Behavior by Platform

| Platform | Block Method | Quarantine Method | Encryption |
|----------|-------------|-------------------|------------|
| **Windows** | NTFS ACL deny (`icacls`) — denies `Everyone` + current user, preserves `SYSTEM` and `Administrators` access | `takeown` for TrustedInstaller files, remove deny ACEs, AES-256 encrypt, move to quarantine | AES-256 (server-side key) |
| **Linux** | `chmod 000` | Move to `~/.local/share/IsolationBytes/Quarantine/` | AES-256 (server-side key) |
| **macOS** | `chmod 000` | Move to `~/Library/Application Support/IsolationBytes/Quarantine/` | AES-256 (server-side key) |
| **Android** | `File.setReadable(false)` / `setWritable(false)` / `setExecutable(false)` | Copy to app private quarantine dir, delete original | None (app sandbox) |
| **PWA** | Service worker intercepts and blocks download (HTTP 403) | N/A — blocked at download time | N/A |

### Self-Healing (Windows Only)

On Windows, the agent self-heals files that were blocked by older versions
which denied permissions to `SYSTEM` and `Administrators` (making quarantine
impossible). On startup:

1. Takes ownership of system files with `takeown /a`
2. Removes old deny ACEs for `SYSTEM`, `Administrators`, and `Everyone`
3. Grants `SYSTEM` and `Administrators` full control
4. Re-blocks with the lighter method (only denies `Everyone` + current user)

This runs automatically on every agent startup. No user interaction required.

---

Isolation Bytes Antivirus &copy; 2026 soluzka
