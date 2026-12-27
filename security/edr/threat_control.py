"""Advanced Threat Control (ATC) behavioral engine.

Watches running processes, network connections, persistence locations, and
file-write bursts for malicious behavior, then scores and responds to threats:
- Defense evasion, credential access, persistence, lateral movement, exfiltration
- Suspicious C2 connections and bind shells
- New auto-start (Run key / startup folder) entries
- Ransomware-style rapid file modification bursts
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import Counter, deque

from security.edr.common import (
    IS_WINDOWS, basename_lower, block_ip_address, is_protected_process,
    now_iso, safe_terminate,
)

logger = logging.getLogger('edr.threat_control')

SEVERITY_WEIGHT = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}

BROWSER_NAMES = {
    'chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe',
    'vivaldi.exe', 'iexplore.exe', 'safari', 'msedgewebview2.exe',
    'webview2.exe',
}
SHELL_NAMES = {
    'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe',
    'mshta.exe', 'bash.exe', 'sh', 'python.exe', 'python', 'python3',
    'nc.exe', 'ncat.exe', 'netcat', 'socat', 'perl.exe', 'ruby.exe',
}

_BEHAVIOR_RULES = [
    {
        'rule_id': 'atc.defense_evasion.disable_defender',
        'category': 'defense_evasion',
        'severity': 'critical',
        'title': 'Attempt to disable or exclude from Microsoft Defender',
        'description': 'Process command line modifies Defender protection or exclusions.',
        'pattern': re.compile(
            r'(set-mppreference\b.*(?:disable|exclusion)|add-mppreference\b.*exclusion|'
            r'disableantispyware|disableantivirus|disablebehaviormonitoring|'
            r'disablerealtimemonitoring|disablescriptscanning|'
            r'taskkill(?:\.exe)?\s+.*(?:msmpeng|windefend|isolationbytes|antivirus_server)|'
            r'sc(?:\.exe)?\s+(?:stop|delete|config)\s+(?:windefend|wscsvc|sense|mpssvc)|'
            r'net(?:\.exe)?\s+stop\s+(?:windefend|wscsvc|sense|mpssvc))', re.I),
        'tactics': ['Defense Evasion'],
        'techniques': ['T1562.001'],
    },
    {
        'rule_id': 'atc.defense_evasion.firewall_off',
        'category': 'defense_evasion',
        'severity': 'high',
        'title': 'Attempt to disable the Windows firewall',
        'description': 'Process command line turns off Windows firewall profiles.',
        'pattern': re.compile(
            r'(netsh(?:\.exe)?\s+advfirewall\s+set\s+.*state\s+off|'
            r'set-netfirewallprofile\s+.*-enabled\s+false|'
            r'stop-service\s+mpssvc)', re.I),
        'tactics': ['Defense Evasion'],
        'techniques': ['T1562.004'],
    },
    {
        'rule_id': 'atc.defense_evasion.clear_logs',
        'category': 'defense_evasion',
        'severity': 'high',
        'title': 'Event log clearing',
        'description': 'Process command line clears Windows event logs.',
        'pattern': re.compile(
            r'(wevtutil(?:\.exe)?\s+cl\s+|clear-eventlog\b|'
            r'remove-eventlog\b|auditpol(?:\.exe)?\s+/clear)', re.I),
        'tactics': ['Defense Evasion'],
        'techniques': ['T1070.001'],
    },
    {
        'rule_id': 'atc.impact.destroy_recovery',
        'category': 'impact',
        'severity': 'critical',
        'title': 'Shadow copy / recovery destruction',
        'description': 'Process command line destroys backups or recovery options (ransomware behavior).',
        'pattern': re.compile(
            r'(vssadmin(?:\.exe)?\s+delete\s+shadows|'
            r'wmic(?:\.exe)?\s+shadowcopy\s+delete|'
            r'wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)|'
            r'bcdedit(?:\.exe)?\s+.*(?:recoveryenabled\s+no|'
            r'bootstatuspolicy\s+ignoreallfailures)|'
            r'cipher(?:\.exe)?\s+/w\b)', re.I),
        'tactics': ['Impact', 'Inhibit Recovery'],
        'techniques': ['T1490'],
    },
    {
        'rule_id': 'atc.credential_access.dump',
        'category': 'credential_access',
        'severity': 'critical',
        'title': 'Credential dumping behavior',
        'description': 'Process command line attempts to dump credentials or secrets.',
        'pattern': re.compile(
            r'(mimikatz|sekurlsa|procdump(?:\.exe)?\s+.*lsass|'
            r'comsvcs\.dll.*minidump|lsass\.exe.*(?:dump|minidump)|'
            r'reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|'
            r'ntdsutil|ntds\.dit|secretsdump|lazagne|vaultcmd|'
            r'net(?:\.exe)?\s+localgroup\s+administrators\s+.*/add)', re.I),
        'tactics': ['Credential Access', 'Persistence'],
        'techniques': ['T1003', 'T1098'],
    },
    {
        'rule_id': 'atc.persistence.autorun',
        'category': 'persistence',
        'severity': 'high',
        'title': 'Persistence mechanism created',
        'description': 'Process command line creates an auto-run, task, or service.',
        'pattern': re.compile(
            r'(schtasks(?:\.exe)?\s+/create|'
            r'sc(?:\.exe)?\s+create\s+|new-service\b|'
            r'reg(?:\.exe)?\s+add\s+.*\\currentversion\\run|'
            r'reg(?:\.exe)?\s+add\s+.*\\winlogon\\|'
            r'reg(?:\.exe)?\s+add\s+.*\\currentversion\\runonce?|'
            r'wmic(?:\.exe)?\s+.*process\s+call\s+create)', re.I),
        'tactics': ['Persistence'],
        'techniques': ['T1053.005', 'T1547.001', 'T1543.003'],
    },
    {
        'rule_id': 'atc.lateral_movement.remote_exec',
        'category': 'lateral_movement',
        'severity': 'high',
        'title': 'Remote execution / lateral movement',
        'description': 'Process command line uses remote execution or credential-based movement.',
        'pattern': re.compile(
            r'(psexec(?:\.exe)?\s+|psexesvc|wmic(?:\.exe)?\s+.*/node:|'
            r'winrs(?:\.exe)?\s+.*-r:|mstsc(?:\.exe)?\s+.*/v:|'
            r'net(?:\.exe)?\s+use\s+\\\\[^\s]+.*(?:/user:|password)|'
            r'schtasks(?:\.exe)?\s+.*/s\s+\S+|'
            r'enter-pssession\b|invoke-command\b.*-computername)', re.I),
        'tactics': ['Lateral Movement'],
        'techniques': ['T1021', 'T1570'],
    },
    {
        'rule_id': 'atc.exfiltration.upload',
        'category': 'exfiltration',
        'severity': 'high',
        'title': 'Possible data exfiltration command',
        'description': 'Process command line uploads or syncs data to an external destination.',
        'pattern': re.compile(
            r'(rclone(?:\.exe)?\s+(?:copy|sync|move)\b|'
            r'curl(?:\.exe)?\s+.*(?:-f\b|--form|--upload-file|-t\b|-d\s+@)|'
            r'wget(?:\.exe)?\s+.*--post-file|'
            r'invoke-webrequest\b.*-method\s+post|'
            r'downloadfile\s*\(.*,\s*[^)]*\)\s*;\s*\$?u|'
            r'mega(?:\.exe)?\s+-u\b)', re.I),
        'tactics': ['Exfiltration', 'Command and Control'],
        'techniques': ['T1048', 'T1567'],
    },
    {
        'rule_id': 'atc.command_and_control.remote_fetch',
        'category': 'command_and_control',
        'severity': 'high',
        'title': 'Remote payload fetch',
        'description': 'Process command line downloads a payload from the internet.',
        'pattern': re.compile(
            r'(certutil(?:\.exe)?\s+.*-urlcache|'
            r'bitsadmin(?:\.exe)?\s+/transfer|'
            r'mshta(?:\.exe)?\s+https?://|'
            r'regsvr32(?:\.exe)?\s+.*(/i:https?://|scrobj\.dll)|'
            r'rundll32(?:\.exe)?\s+.*javascript:|'
            r'msiexec(?:\.exe)?\s+.*https?://)', re.I),
        'tactics': ['Command and Control', 'Execution'],
        'techniques': ['T1105', 'T1218'],
    },
    {
        'rule_id': 'atc.execution.process_injection',
        'category': 'execution',
        'severity': 'high',
        'title': 'Process injection or hollowing indicator',
        'description': 'Command line references APIs or tools associated with process injection.',
        'pattern': re.compile(
            r'(virtualalloc(ex)?\b.*(writeprocessmemory|createremotethread)|'
            r'createremotethread\b|ntcreatethreadex\b|queueuserapc\b|'
            r'mapviewofsection\b|reflective\s*loader|process\s*hollow)', re.I),
        'tactics': ['Defense Evasion', 'Privilege Escalation'],
        'techniques': ['T1055'],
    },
]

COMMON_PORTS = {80, 443, 53, 8080, 1080, 3128, 22, 21, 25, 587, 993, 995, 3389}


def load_c2_ports():
    """Load suspicious C2 ports from c2_ports.json with a safe fallback."""
    ports = set()
    try:
        from security.edr.common import project_root
        candidates = [os.path.join(project_root(), 'c2_ports.json'),
                      os.path.join(os.getcwd(), 'c2_ports.json')]
        for path in candidates:
            if os.path.isfile(path):
                with open(path, 'r', encoding='utf-8') as fh:
                    data = json.load(fh)
                for port in data.get('ports', []):
                    try:
                        ports.add(int(port))
                    except (TypeError, ValueError):
                        continue
                break
    except Exception as exc:
        logger.debug('could not load c2_ports.json: %s', exc)
    if not ports:
        ports = {4444, 5555, 6666, 31337, 1337, 9001, 9030, 12345, 23456, 9875, 10101}
    return ports - COMMON_PORTS


def analyze_behavior(cmdline, name='', exe='', parent_name=''):
    """Analyze a process command line for Advanced Threat Control rules."""
    if isinstance(cmdline, (list, tuple)):
        cmd_text = ' '.join(str(p) for p in cmdline if p is not None)
    else:
        cmd_text = str(cmdline or '')
    findings = []
    if not cmd_text.strip():
        return findings
    for rule in _BEHAVIOR_RULES:
        try:
            if rule['pattern'].search(cmd_text):
                findings.append({
                    'rule_id': rule['rule_id'],
                    'category': rule['category'],
                    'severity': rule['severity'],
                    'title': rule['title'],
                    'description': rule['description'],
                    'tactics': list(rule['tactics']),
                    'techniques': list(rule['techniques']),
                    'details': {'command_line': cmd_text[:2000]},
                })
        except re.error:
            continue
    return findings


class ThreatControlEngine:
    """Advanced Threat Control behavioral monitor and responder."""

    def __init__(self, store=None, interval=3.0, auto_respond=True,
                 block_ip=True, ransomware_threshold=30, ransomware_window=10.0):
        self.store = store
        self.interval = max(1.0, float(interval or 3.0))
        self.auto_respond = auto_respond
        self.block_ip = block_ip
        self.ransomware_threshold = ransomware_threshold
        self.ransomware_window = ransomware_window
        self.running = False
        self.error = None
        self._thread = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._seen_processes = {}
        self._seen_connections = set()
        self._file_writes = deque(maxlen=5000)
        self._persistence_baseline = None
        self._last_ransomware_alert = 0.0
        self._process_name_cache = {}
        self.c2_ports = load_c2_ports()
        self.stats = {
            'processes_analyzed': 0,
            'behavior_findings': 0,
            'suspicious_connections': 0,
            'persistence_changes': 0,
            'ransomware_alerts': 0,
            'processes_terminated': 0,
            'ips_blocked': 0,
        }
        self.last_scan = None

    # -------------------------------------------------------------- control
    def start(self):
        if self.running:
            return True
        try:
            import psutil  # noqa: F401
        except Exception as exc:
            self.error = f'psutil not available: {exc}'
            logger.warning('Threat control cannot start: %s', self.error)
            return False
        self._stop_event.clear()
        self.running = True
        self.error = None
        try:
            self._persistence_baseline = self._read_persistence()
        except Exception:
            self._persistence_baseline = {}
        self._thread = threading.Thread(target=self._run, daemon=True, name='edr-atc')
        self._thread.start()
        if self.store:
            self.store.emit(
                module='threat_control', event_type='protection_started', severity='info',
                title='Advanced Threat Control started',
                description='Monitoring process behavior, network connections, persistence, and file activity.',
            )
        return True

    def stop(self):
        if not self.running:
            return True
        self.running = False
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        return True

    def status(self):
        return {
            'running': self.running,
            'interval': self.interval,
            'auto_respond': self.auto_respond,
            'block_ip': self.block_ip,
            'c2_ports': sorted(self.c2_ports),
            'error': self.error,
            'last_scan': self.last_scan,
            'stats': dict(self.stats),
        }

    def _run(self):
        while self.running and not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception as exc:
                logger.debug('threat control loop error: %s', exc)
            self._stop_event.wait(self.interval)

    def scan_now(self):
        return self.scan_once()

    # ------------------------------------------------------ external signals
    def record_file_event(self, event):
        """Called by the on-access engine for each observed file change."""
        try:
            path = event.get('path') if isinstance(event, dict) else None
            if not path:
                return
            with self._lock:
                self._file_writes.append((time.time(), path))
        except Exception:
            pass

    # ----------------------------------------------------------- scan cycle
    def scan_once(self):
        raised = 0
        raised += self._check_processes()
        raised += self._check_network()
        raised += self._check_persistence()
        raised += self._check_ransomware_burst()
        self.last_scan = now_iso()
        return raised

    def _check_processes(self):
        try:
            import psutil
        except Exception:
            return 0
        raised = 0
        for proc in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cmdline', 'create_time']):
            try:
                info = proc.info or {}
                pid = info.get('pid')
                if pid is None or pid == os.getpid():
                    continue
                name = info.get('name') or ''
                exe = info.get('exe') or ''
                cmd = info.get('cmdline') or []
                if not isinstance(cmd, (list, tuple)):
                    cmd = [str(cmd)]
                key = (pid, info.get('create_time'), ' '.join(str(c) for c in cmd))
                with self._lock:
                    if key in self._seen_processes:
                        continue
                    self._seen_processes[key] = time.time()
                self.stats['processes_analyzed'] += 1
                findings = analyze_behavior(cmd, name=name, exe=exe)
                if not findings:
                    continue
                max_sev = max(findings, key=lambda f: SEVERITY_WEIGHT.get(f['severity'], 0))['severity']
                action = 'detected'
                terminated = False
                if (self.auto_respond and max_sev in ('critical', 'high')
                        and not is_protected_process(pid, name) and info.get('ppid') != os.getpid()):
                    ok, _ = safe_terminate(pid, name)
                    if ok:
                        terminated = True
                        action = 'process_terminated'
                        self.stats['processes_terminated'] += 1
                cmd_text = ' '.join(str(c) for c in cmd)
                for finding in findings:
                    raised += 1
                    self.stats['behavior_findings'] += 1
                    if self.store:
                        details = dict(finding.get('details') or {})
                        details.update({'category': finding.get('category'), 'exe': exe,
                                        'command_line': cmd_text[:2000]})
                        self.store.emit(
                            module='threat_control',
                            event_type=finding['rule_id'],
                            severity=finding['severity'],
                            title=finding['title'],
                            description=finding['description'],
                            details=details,
                            pid=pid,
                            process_name=name,
                            file_path=exe or None,
                            action_taken=action if terminated else 'detected',
                            tactics=finding.get('tactics'),
                            techniques=finding.get('techniques'),
                            dedup_key=f'{pid}:{finding["rule_id"]}',
                            incident_key=f'pid:{pid}',
                        )
            except Exception as exc:
                logger.debug('threat control process check error: %s', exc)
                continue
        if len(self._seen_processes) > 4096:
            cutoff = time.time() - 3600
            with self._lock:
                self._seen_processes = {k: v for k, v in self._seen_processes.items() if v >= cutoff}
        return raised

    def _process_name(self, pid, psutil):
        if pid is None:
            return ''
        cached = self._process_name_cache.get(pid)
        if cached:
            return cached
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = ''
        self._process_name_cache[pid] = name
        if len(self._process_name_cache) > 2048:
            self._process_name_cache.clear()
        return name

    def _check_network(self):
        try:
            import psutil
        except Exception:
            return 0
        raised = 0
        try:
            connections = psutil.net_connections(kind='inet')
        except Exception:
            try:
                connections = psutil.net_connections()
            except Exception:
                return 0
        current = set()
        for conn in connections:
            try:
                pid = getattr(conn, 'pid', None)
                raddr = getattr(conn, 'raddr', None)
                laddr = getattr(conn, 'laddr', None)
                status = getattr(conn, 'status', '') or ''
                name = self._process_name(pid, psutil)
                # Bind shell: a shell/script interpreter listening for connections.
                if status == 'LISTEN' and basename_lower(name) in SHELL_NAMES and pid:
                    key = ('listen', pid, laddr.port if laddr else 0)
                    current.add(key)
                    if key not in self._seen_connections:
                        self._seen_connections.add(key)
                        raised += 1
                        self._emit_network_alert(
                            'atc.command_and_control.bind_shell', 'critical',
                            f'Bind shell detected: {name}',
                            f'Shell interpreter {name} (PID {pid}) is listening on port '
                            f'{getattr(laddr, "port", "?")}.',
                            pid, name, getattr(laddr, 'ip', ''), getattr(laddr, 'port', None),
                            ['Command and Control', 'Execution'], ['T1059', 'T1105'],
                        )
                if not raddr:
                    continue
                rip = getattr(raddr, 'ip', '') or ''
                rport = getattr(raddr, 'port', None)
                if not rip or rip in ('127.0.0.1', '::1', '0.0.0.0'):
                    continue
                key = (pid, rip, rport)
                current.add(key)
                if key in self._seen_connections:
                    continue
                self._seen_connections.add(key)
                if rport in self.c2_ports:
                    raised += 1
                    self.stats['suspicious_connections'] += 1
                    action = 'detected'
                    if self.block_ip and self.auto_respond:
                        ok, _ = block_ip_address(rip)
                        if ok:
                            action = f'ip_blocked:{rip}'
                            self.stats['ips_blocked'] += 1
                    if (self.auto_respond and name and basename_lower(name) not in BROWSER_NAMES
                            and not is_protected_process(pid, name)):
                        ok, _ = safe_terminate(pid, name)
                        if ok:
                            action = f'{action},process_terminated'
                            self.stats['processes_terminated'] += 1
                    self._emit_network_alert(
                        'atc.command_and_control.c2_port', 'high',
                        f'Suspicious C2 connection: {name or "unknown"} -> {rip}:{rport}',
                        f'Process {name or pid} connected to {rip}:{rport}, a known C2/malware port.',
                        pid, name, rip, rport,
                        ['Command and Control'], ['T1071', 'T1571'], action_taken=action,
                    )
            except Exception:
                continue
        if len(self._seen_connections) > 8192:
            self._seen_connections = current
        return raised

    def _emit_network_alert(self, event_type, severity, title, description, pid, name,
                            ip, port, tactics, techniques, action_taken='detected'):
        if not self.store:
            return
        self.store.emit(
            module='threat_control', event_type=event_type, severity=severity,
            title=title, description=description,
            details={'remote_ip': ip, 'remote_port': port},
            pid=pid, process_name=name or None,
            action_taken=action_taken, tactics=tactics, techniques=techniques,
            dedup_key=f'{pid}:{ip}:{port}:{event_type}',
            incident_key=f'pid:{pid}' if pid else f'net:{ip}',
        )

    def _read_persistence(self):
        items = {}
        if IS_WINDOWS:
            try:
                import winreg
            except Exception:
                winreg = None
            if winreg is not None:
                run_keys = [
                    (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU\\Run'),
                    (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKCU\\RunOnce'),
                    (winreg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM\\Run'),
                    (winreg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM\\RunOnce'),
                    (winreg.HKEY_LOCAL_MACHINE, r'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM\\Wow64\\Run'),
                ]
                for hive, subkey, label in run_keys:
                    try:
                        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                            index = 0
                            while True:
                                try:
                                    name, value, _ = winreg.EnumValue(key, index)
                                except OSError:
                                    break
                                items[f'{label}\\{name}'] = str(value)
                                index += 1
                    except Exception:
                        continue
        home = os.path.expanduser('~')
        if IS_WINDOWS:
            folders = [
                os.path.join(os.environ.get('APPDATA', home), r'Microsoft\Windows\Start Menu\Programs\Startup'),
                os.path.join(os.environ.get('PROGRAMDATA', r'C:\ProgramData'),
                             r'Microsoft\Windows\Start Menu\Programs\StartUp'),
            ]
        else:
            folders = [
                os.path.join(home, '.config', 'autostart'),
                os.path.join(home, '.config', 'systemd', 'user'),
                os.path.join(home, '.local', 'share', 'autostart'),
            ]
        for folder in folders:
            try:
                if folder and os.path.isdir(folder):
                    for entry in os.listdir(folder):
                        items[f'startup:{os.path.basename(folder)}/{entry}'] = os.path.join(folder, entry)
            except Exception:
                continue
        return items

    def _check_persistence(self):
        try:
            snapshot = self._read_persistence()
        except Exception:
            return 0
        if self._persistence_baseline is None:
            self._persistence_baseline = snapshot
            return 0
        raised = 0
        added = {k: v for k, v in snapshot.items() if k not in self._persistence_baseline}
        if added:
            for key, value in list(added.items())[:20]:
                raised += 1
                self.stats['persistence_changes'] += 1
                if self.store:
                    self.store.emit(
                        module='threat_control',
                        event_type='atc.persistence.autorun_added',
                        severity='high',
                        title='New auto-start entry added',
                        description=f'A new persistence entry was added: {key}',
                        details={'entry': key, 'value': str(value)[:500]},
                        action_taken='detected',
                        tactics=['Persistence'],
                        techniques=['T1547.001', 'T1037'],
                        dedup_key=key,
                    )
        self._persistence_baseline = snapshot
        return raised

    def _check_ransomware_burst(self):
        now = time.time()
        with self._lock:
            recent = [(t, p) for t, p in self._file_writes if now - t <= self.ransomware_window]
            while self._file_writes and now - self._file_writes[0][0] > max(self.ransomware_window * 6, 60):
                self._file_writes.popleft()
        distinct = {p for _, p in recent}
        if len(distinct) < self.ransomware_threshold:
            return 0
        if now - self._last_ransomware_alert < 60:
            return 0
        self._last_ransomware_alert = now
        self.stats['ransomware_alerts'] += 1
        dirs = Counter(os.path.dirname(p) for p in distinct)
        top_dirs = [{'directory': d, 'files': c} for d, c in dirs.most_common(5)]
        if self.store:
            self.store.emit(
                module='threat_control',
                event_type='atc.impact.ransomware_burst',
                severity='critical',
                title='Ransomware-like file modification burst',
                description=(
                    f'{len(distinct)} files were modified in {self.ransomware_window:.0f} seconds. '
                    'This pattern is typical of active ransomware encryption.'
                ),
                details={'files_in_window': len(distinct), 'top_directories': top_dirs,
                         'sample_files': list(distinct)[:10]},
                action_taken='detected',
                tactics=['Impact'],
                techniques=['T1486'],
                dedup_key='ransomware_burst',
            )
        return 1
