"""Fileless attack detection engine.

Detects memory-only and script-based attacks:
- Encoded / obfuscated PowerShell (decodes base64 payloads and inspects them)
- Download cradles and living-off-the-land binaries (LOLBins)
- WMI execution and persistence
- Shadow-copy / recovery destruction and defense evasion
- Credential dumping commands
- Suspicious parent-child chains (Office / browsers / PDF viewers -> shell)
- System binary masquerading
- Executable memory artifacts (memfd, anonymous executable regions, modules from Temp)
"""
from __future__ import annotations

import base64
import binascii
import logging
import os
import re
import threading
import time

from security.edr.common import basename_lower, is_protected_process, safe_terminate

logger = logging.getLogger('edr.fileless')

OFFICE_PARENTS = {
    'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msaccess.exe',
    'mspub.exe', 'onenote.exe', 'visio.exe', 'excelcnv.exe', 'eqnedt32.exe',
}
BROWSER_PARENTS = {
    'chrome.exe', 'msedge.exe', 'firefox.exe', 'iexplore.exe', 'brave.exe',
    'opera.exe', 'vivaldi.exe', 'safari', 'waterfox.exe', 'librewolf.exe',
}
PDF_PARENTS = {
    'acrord32.exe', 'acrobat.exe', 'foxitreader.exe', 'foxitpdfreader.exe',
    'sumatrapdf.exe', 'nitropdf.exe', 'pdfxedit.exe', 'mupdf.exe',
}
OFFICE_BROWSER_PDF_PARENTS = OFFICE_PARENTS | BROWSER_PARENTS | PDF_PARENTS

SHELL_CHILDREN = {
    'cmd.exe', 'powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'wscript.exe',
    'cscript.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'certutil.exe',
    'bitsadmin.exe', 'curl.exe', 'wget.exe', 'wmic.exe', 'schtasks.exe',
    'msbuild.exe', 'installutil.exe', 'forfiles.exe', 'hh.exe', 'bash.exe',
    'sh', 'python.exe', 'python3', 'python', 'node.exe', 'node', 'java.exe',
    'javaw.exe', 'msiexec.exe', 'regasm.exe', 'regsvcs.exe', 'cmstp.exe',
    'pcalua.exe', 'msxsl.exe', 'msdt.exe', 'xwizard.exe',
}

SCRIPT_HOSTS = {
    'powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'wscript.exe',
    'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msbuild.exe',
    'installutil.exe', 'cmd.exe', 'bash.exe', 'sh',
}

SYSTEM_BINARY_NAMES = {
    'svchost.exe', 'lsass.exe', 'csrss.exe', 'services.exe', 'smss.exe',
    'wininit.exe', 'winlogon.exe', 'spoolsv.exe', 'taskhostw.exe',
}

# Apps that legitimately use anonymous executable memory (JIT / sandboxes).
SAFE_MEMORY_APPS = {
    'chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe',
    'vivaldi.exe', 'java.exe', 'javaw.exe', 'javaw', 'node.exe', 'node',
    'dotnet.exe', 'python.exe', 'python3', 'python', 'pythonw.exe', 'code.exe',
    'teams.exe', 'ms-teams.exe', 'discord.exe', 'slack.exe', 'zoom.exe',
    'spotify.exe', 'explorer.exe', 'dwm.exe', 'searchhost.exe', 'msmpeng.exe',
    'webview2.exe', 'msedgewebview2.exe', 'notepad++.exe', 'devenv.exe',
    'idea64.exe', 'pycharm64.exe', 'werfault.exe', 'sihost.exe',
}

_PS_ENCODED_RE = re.compile(
    r'(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{12,})', re.I)
_PS_DECODED_KEYWORDS = re.compile(
    r'(invoke-expression|\biex\b|downloadstring|downloadfile|downloaddata|'
    r'net\.webclient|invoke-webrequest|start-bitstransfer|frombase64string|'
    r'reflection\.assembly|\[assembly\]::load|virtualalloc|createthread|'
    r'mimikatz|sekurlsa|amsiinitfailed|bypass|hidden|lsass|comsvcs|'
    r'register-wmievent|root\\subscription|new-object\s+net\.webclient)',
    re.I)

_COMMAND_RULES = [
    {
        'rule_id': 'fileless.encoded_powershell',
        'severity': 'critical',
        'title': 'Encoded PowerShell execution',
        'description': 'PowerShell was launched with an encoded command, a common fileless attack technique.',
        'pattern': re.compile(
            r'(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}', re.I),
        'tactics': ['Execution', 'Defense Evasion'],
        'techniques': ['T1059.001', 'T1027'],
    },
    {
        'rule_id': 'fileless.hidden_powershell',
        'severity': 'high',
        'title': 'Hidden-window PowerShell with bypass flags',
        'description': 'PowerShell ran hidden with execution-policy bypass and no profile flags.',
        'pattern': re.compile(
            r'powershell(?:\.exe)?\b.*(?:-w(?:indowstyle)?\s+hidden|'
            r'-nop\b|-noprofile\b|executionpolicy\s+bypass|-ep\s+bypass|-bypass\b)',
            re.I),
        'tactics': ['Execution', 'Defense Evasion'],
        'techniques': ['T1059.001', 'T1564.003'],
    },
    {
        'rule_id': 'fileless.download_cradle',
        'severity': 'high',
        'title': 'PowerShell download cradle',
        'description': 'Command downloads remote content and executes it in memory.',
        'pattern': re.compile(
            r'(downloadstring|downloadfile|downloaddata|net\.webclient|'
            r'invoke-webrequest|\biwr\s+https?://|\birm\s+https?://|'
            r'start-bitstransfer|bitsadmin(?:\.exe)?\s+/transfer|'
            r'certutil(?:\.exe)?\s+.*-(?:urlcache|decode)\b)', re.I),
        'tactics': ['Execution', 'Command and Control'],
        'techniques': ['T1105', 'T1059.001'],
    },
    {
        'rule_id': 'fileless.wmi_execution',
        'severity': 'high',
        'title': 'WMI execution or event subscription',
        'description': 'WMI was used to create processes or register permanent event consumers.',
        'pattern': re.compile(
            r'(wmic(?:\.exe)?\s+.*call\s+create|invoke-wmimethod|'
            r'register-wmievent|root\\+subscription|'
            r'win32_process\s*\)?\s*\.\s*create|'
            r'wmic(?:\.exe)?\s+.*process\s+call\s+create)', re.I),
        'tactics': ['Execution', 'Persistence'],
        'techniques': ['T1047', 'T1546.003'],
    },
    {
        'rule_id': 'fileless.mshta_remote',
        'severity': 'high',
        'title': 'mshta executing remote or script content',
        'description': 'mshta.exe was used to run remote HTA or inline script content.',
        'pattern': re.compile(
            r'mshta(?:\.exe)?\s+.*(https?://|javascript:|vbscript:|about:)', re.I),
        'tactics': ['Execution', 'Defense Evasion'],
        'techniques': ['T1218.005'],
    },
    {
        'rule_id': 'fileless.squiblydoo',
        'severity': 'high',
        'title': 'regsvr32 remote scriptlet execution',
        'description': 'regsvr32 was used with scrobj.dll or a remote scriptlet (Squiblydoo).',
        'pattern': re.compile(
            r'regsvr32(?:\.exe)?\s+.*(/i:https?://|scrobj\.dll|/s\s+.*https?://)', re.I),
        'tactics': ['Execution', 'Defense Evasion'],
        'techniques': ['T1218.010'],
    },
    {
        'rule_id': 'fileless.rundll32_script',
        'severity': 'high',
        'title': 'rundll32 inline script execution',
        'description': 'rundll32 was used to run javascript/vbscript or mshtml content.',
        'pattern': re.compile(
            r'rundll32(?:\.exe)?\s+.*(javascript:|vbscript:|url\.dll|mshtml|'
            r'shell32\.dll,control_rundll)', re.I),
        'tactics': ['Execution', 'Defense Evasion'],
        'techniques': ['T1218.011'],
    },
    {
        'rule_id': 'fileless.shadow_copy_delete',
        'severity': 'critical',
        'title': 'Shadow copy or recovery destruction',
        'description': 'Command deletes volume shadow copies or disables Windows recovery.',
        'pattern': re.compile(
            r'(vssadmin(?:\.exe)?\s+delete\s+shadows|'
            r'wmic(?:\.exe)?\s+shadowcopy\s+delete|'
            r'wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)|'
            r'bcdedit(?:\.exe)?\s+.*(?:recoveryenabled\s+no|'
            r'bootstatuspolicy\s+ignoreallfailures))', re.I),
        'tactics': ['Impact', 'Inhibit Recovery'],
        'techniques': ['T1490'],
    },
    {
        'rule_id': 'fileless.defense_evasion',
        'severity': 'critical',
        'title': 'Security control tampering command',
        'description': 'Command tries to disable Defender, firewall, or antivirus services.',
        'pattern': re.compile(
            r'(set-mppreference\b.*(?:disable|exclusion)|'
            r'add-mppreference\b.*exclusion|'
            r'netsh(?:\.exe)?\s+advfirewall\s+set\s+.*state\s+off|'
            r'disableantispyware|disableantivirus|disablebehaviormonitoring|'
            r'disablerealtimemonitoring|'
            r'sc(?:\.exe)?\s+stop\s+(?:windefend|wscsvc|sense|mpssvc)|'
            r'net(?:\.exe)?\s+stop\s+(?:windefend|wscsvc|sense|mpssvc)|'
            r'taskkill(?:\.exe)?\s+.*(?:msmpeng|windefend|isolationbytes|'
            r'antivirus_server))', re.I),
        'tactics': ['Defense Evasion'],
        'techniques': ['T1562.001', 'T1562.004'],
    },
    {
        'rule_id': 'fileless.credential_access',
        'severity': 'critical',
        'title': 'Credential dumping command',
        'description': 'Command attempts to dump credentials or secrets from the system.',
        'pattern': re.compile(
            r'(mimikatz|sekurlsa|procdump(?:\.exe)?\s+.*lsass|'
            r'comsvcs\.dll.*minidump|lsass\.exe.*(?:dump|minidump)|'
            r'reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|'
            r'ntds\.dit|secretsdump|lazagne|vaultcmd)', re.I),
        'tactics': ['Credential Access'],
        'techniques': ['T1003'],
    },
    {
        'rule_id': 'fileless.persistence',
        'severity': 'high',
        'title': 'Persistence command',
        'description': 'Command creates a scheduled task, service, or Run-key entry.',
        'pattern': re.compile(
            r'(schtasks(?:\.exe)?\s+/create|'
            r'reg(?:\.exe)?\s+add\s+.*\\currentversion\\run|'
            r'sc(?:\.exe)?\s+create\s+|new-service\b|'
            r'\\currentversion\\runonce?\b)', re.I),
        'tactics': ['Persistence'],
        'techniques': ['T1053.005', 'T1547.001'],
    },
    {
        'rule_id': 'fileless.lolbin_download',
        'severity': 'high',
        'title': 'Living-off-the-land binary download',
        'description': 'Signed OS binary was used to download or run remote content.',
        'pattern': re.compile(
            r'(certutil(?:\.exe)?\s+.*-urlcache|'
            r'bitsadmin(?:\.exe)?\s+/transfer|'
            r'msiexec(?:\.exe)?\s+.*https?://|'
            r'installutil(?:\.exe)?\s+.*https?://|'
            r'regasm(?:\.exe)?\s+.*https?://|'
            r'regsvcs(?:\.exe)?\s+.*https?://|'
            r'msbuild(?:\.exe)?\s+.*https?://|'
            r'cmstp(?:\.exe)?\s+.*https?://|'
            r'msdt(?:\.exe)?\s+.*(?:pcwdiagnostic|https?://))', re.I),
        'tactics': ['Execution', 'Command and Control'],
        'techniques': ['T1105', 'T1218'],
    },
    {
        'rule_id': 'fileless.lateral_movement',
        'severity': 'high',
        'title': 'Lateral movement command',
        'description': 'Command uses remote execution or credential-based lateral movement tools.',
        'pattern': re.compile(
            r'(psexec(?:\.exe)?\s+|psexesvc|wmic(?:\.exe)?\s+.*/node:|'
            r'winrs(?:\.exe)?\s+.*-r:|mstsc(?:\.exe)?\s+.*/v:|'
            r'net(?:\.exe)?\s+use\s+\\\\[^\s]+.*(?:/user:|password))', re.I),
        'tactics': ['Lateral Movement'],
        'techniques': ['T1021', 'T1570'],
    },
]


def decode_powershell_payload(cmdline):
    """Extract and decode any base64-encoded PowerShell command from a command line."""
    payloads = []
    for match in _PS_ENCODED_RE.finditer(cmdline or ''):
        raw = match.group(1)
        padded = raw + '=' * (-len(raw) % 4)
        for encoding in ('utf-16-le', 'utf-8', 'latin-1'):
            try:
                decoded = base64.b64decode(padded, validate=False).decode(encoding, errors='ignore')
            except (binascii.Error, ValueError, Exception):
                continue
            cleaned = ''.join(ch for ch in decoded if ch.isprintable() or ch in '\r\n\t').strip()
            if len(cleaned) >= 4 and sum(c.isalnum() or c in ' -_.\\/:(){}[]$=;,+@\'"' for c in cleaned) / len(cleaned) > 0.6:
                payloads.append(cleaned)
                break
    return payloads


def analyze_command_line(cmdline, name='', exe='', parent_name='', parent_exe='', pid=None):
    """Analyze a process command line. Returns a list of finding dicts."""
    if isinstance(cmdline, (list, tuple)):
        cmd_text = ' '.join(str(p) for p in cmdline if p is not None)
    else:
        cmd_text = str(cmdline or '')
    findings = []
    seen_rules = set()
    if cmd_text.strip():
        for rule in _COMMAND_RULES:
            try:
                if rule['pattern'].search(cmd_text):
                    if rule['rule_id'] in seen_rules:
                        continue
                    seen_rules.add(rule['rule_id'])
                    findings.append({
                        'rule_id': rule['rule_id'],
                        'severity': rule['severity'],
                        'title': rule['title'],
                        'description': rule['description'],
                        'tactics': list(rule['tactics']),
                        'techniques': list(rule['techniques']),
                        'details': {'command_line': cmd_text[:2000]},
                    })
            except re.error:
                continue

    # Inspect base64 PowerShell payloads for malicious content.
    for payload in decode_powershell_payload(cmd_text):
        if _PS_DECODED_KEYWORDS.search(payload):
            if 'fileless.encoded_malicious_payload' not in seen_rules:
                seen_rules.add('fileless.encoded_malicious_payload')
                findings.append({
                    'rule_id': 'fileless.encoded_malicious_payload',
                    'severity': 'critical',
                    'title': 'Malicious encoded PowerShell payload',
                    'description': 'A base64 PowerShell payload decoded to suspicious in-memory execution commands.',
                    'tactics': ['Execution', 'Defense Evasion'],
                    'techniques': ['T1059.001', 'T1027', 'T1140'],
                    'details': {'decoded_payload': payload[:800], 'command_line': cmd_text[:2000]},
                })
        else:
            findings.append({
                'rule_id': 'fileless.encoded_powershell',
                'severity': 'high',
                'title': 'Encoded PowerShell command',
                'description': 'PowerShell ran a base64-encoded command.',
                'tactics': ['Execution', 'Defense Evasion'],
                'techniques': ['T1059.001', 'T1027'],
                'details': {'decoded_payload': payload[:400]},
            })

    # Suspicious parent-child chains.
    child = basename_lower(name or (cmd_text.split()[0] if cmd_text.split() else ''))
    parent = basename_lower(parent_name or parent_exe or '')
    if parent in OFFICE_BROWSER_PDF_PARENTS and child in SHELL_CHILDREN:
        key = f'fileless.{parent}_spawns_{child}'
        if key not in seen_rules:
            findings.append({
                'rule_id': 'fileless.suspicious_parent_child',
                'severity': 'high',
                'title': f'{parent} spawned {child}',
                'description': (
                    f'A document/browser process ({parent}) started a shell or script '
                    f'interpreter ({child}), a common exploit and phishing payload chain.'
                ),
                'tactics': ['Execution', 'Privilege Escalation'],
                'techniques': ['T1204.002', 'T1059'],
                'details': {
                    'parent': parent, 'parent_exe': parent_exe or '',
                    'child': child, 'exe': exe or '', 'command_line': cmd_text[:2000],
                },
            })

    # System binary masquerading.
    lower_exe = (exe or '').lower().replace('/', '\\')
    if child in SYSTEM_BINARY_NAMES and lower_exe and '\\windows\\' not in lower_exe:
        findings.append({
            'rule_id': 'fileless.masquerading_system_binary',
            'severity': 'high',
            'title': f'Masquerading system binary: {child}',
            'description': f'{child} is running from a non-system path: {exe}',
            'tactics': ['Defense Evasion'],
            'techniques': ['T1036.005'],
            'details': {'exe': exe, 'expected_dir': r'C:\Windows\System32'},
        })
    return findings


class FilelessDetector:
    """Monitors process creation and command lines for fileless attack behavior."""

    def __init__(self, store=None, interval=2.0, auto_respond=True):
        self.store = store
        self.interval = max(0.5, float(interval or 2.0))
        self.auto_respond = auto_respond
        self.running = False
        self.error = None
        self._thread = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._seen = {}
        self._first_pass = True
        self.stats = {
            'processes_analyzed': 0,
            'findings': 0,
            'processes_terminated': 0,
        }
        self.last_scan = None

    def start(self):
        if self.running:
            return True
        try:
            import psutil  # noqa: F401
        except Exception as exc:
            self.error = f'psutil not available: {exc}'
            logger.warning('Fileless detector cannot start: %s', self.error)
            return False
        self._stop_event.clear()
        self._first_pass = True
        self.running = True
        self.error = None
        self._thread = threading.Thread(target=self._run, daemon=True, name='edr-fileless')
        self._thread.start()
        if self.store:
            self.store.emit(
                module='fileless', event_type='protection_started', severity='info',
                title='Fileless attack detection started',
                description='Monitoring new processes and command lines for fileless techniques.',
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
            'error': self.error,
            'last_scan': self.last_scan,
            'stats': dict(self.stats),
        }

    def _run(self):
        while self.running and not self._stop_event.is_set():
            try:
                self.scan_processes(initial=self._first_pass)
                self._first_pass = False
            except Exception as exc:
                logger.debug('fileless loop error: %s', exc)
            self._stop_event.wait(self.interval)

    # ------------------------------------------------------------- scanning
    def scan_processes(self, initial=False, full=False):
        """Scan running processes. Returns the number of findings raised."""
        try:
            import psutil
        except Exception:
            return 0
        from security.edr.common import now_iso
        raised = 0
        current = set()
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
                current.add(key)
                if not full and key in self._seen:
                    continue
                with self._lock:
                    self._seen[key] = time.time()
                self.stats['processes_analyzed'] += 1

                parent_name = ''
                parent_pid = info.get('ppid')
                if parent_pid:
                    try:
                        parent = psutil.Process(parent_pid)
                        parent_name = parent.name()
                    except Exception:
                        parent_name = ''

                findings = analyze_command_line(
                    cmd, name=name, exe=exe, parent_name=parent_name, pid=pid,
                )
                if not initial and name.lower() not in SAFE_MEMORY_APPS:
                    findings.extend(self._memory_findings(proc, name, exe))

                if findings:
                    raised += self._handle_findings(findings, pid, name, exe, cmd, parent_pid)
            except Exception as exc:
                logger.debug('process analysis error: %s', exc)
                continue

        # Trim the seen map so it does not grow without bound.
        if len(self._seen) > 4096:
            cutoff = time.time() - 3600
            with self._lock:
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff or k in current}
        self.last_scan = now_iso()
        return raised

    def _memory_findings(self, proc, name, exe):
        findings = []
        try:
            maps = proc.memory_maps()
        except Exception:
            return findings
        memfd = []
        temp_modules = []
        anon_exec = 0
        anon_exec_bytes = 0
        try:
            safe_root = os.environ.get('SYSTEMROOT', r'C:\Windows').lower().replace('/', '\\')
        except Exception:
            safe_root = 'c:\\windows'
        for region in maps:
            try:
                path = (getattr(region, 'path', '') or '').strip()
                lower = path.lower().replace('/', '\\')
                perms = (getattr(region, 'perms', '') or '').lower()
                size = getattr(region, 'size', 0) or 0
                if 'memfd:' in lower:
                    memfd.append(path)
                if lower.endswith(('.dll', '.so', '.ocx')):
                    in_temp = any(tok in lower for tok in (
                        '\\temp\\', '\\tmp\\', '\\downloads\\', '/tmp/', '/var/tmp/',
                    ))
                    if in_temp and not lower.startswith(safe_root + '\\system32\\'):
                        temp_modules.append(path)
                if not path or path in ('[anon]', '[heap]', '[stack]'):
                    if 'x' in perms:
                        anon_exec += 1
                        anon_exec_bytes += size
            except Exception:
                continue
        if memfd:
            findings.append({
                'rule_id': 'fileless.memfd_execution',
                'severity': 'high',
                'title': 'Executable memory-only file (memfd)',
                'description': f'{name} has executable memory backed by memfd (fileless payload).',
                'tactics': ['Defense Evasion'],
                'techniques': ['T1620'],
                'details': {'regions': memfd[:5]},
            })
        if temp_modules:
            findings.append({
                'rule_id': 'fileless.module_from_temp',
                'severity': 'high',
                'title': 'Module loaded from a temp or download folder',
                'description': f'{name} loaded a library from a user-writable temp/download path.',
                'tactics': ['Defense Evasion', 'Persistence'],
                'techniques': ['T1574.002'],
                'details': {'modules': temp_modules[:5]},
            })
        if anon_exec >= 8 and anon_exec_bytes > 64 * 1024 * 1024:
            findings.append({
                'rule_id': 'fileless.anonymous_executable_memory',
                'severity': 'high',
                'title': 'Large anonymous executable memory',
                'description': (
                    f'{name} has {anon_exec} executable anonymous memory regions '
                    f'({anon_exec_bytes // (1024 * 1024)} MB), a possible injected payload or heap spray.'
                ),
                'tactics': ['Defense Evasion'],
                'techniques': ['T1055', 'T1027.009'],
                'details': {'regions': anon_exec, 'bytes': anon_exec_bytes},
            })
        return findings

    def _handle_findings(self, findings, pid, name, exe, cmd, parent_pid=None):
        raised = 0
        worst = max(findings, key=lambda f: {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}.get(f['severity'], 0))
        max_sev = worst['severity']
        for finding in findings:
            raised += 1
            self.stats['findings'] += 1
            action = 'detected'
            did_respond = False
            if (self.auto_respond and max_sev in ('critical', 'high')
                    and not is_protected_process(pid, name)):
                # Never terminate our own child processes (tools run by the AV itself).
                if parent_pid != os.getpid():
                    ok, msg = safe_terminate(pid, name)
                    if ok:
                        did_respond = True
                        action = 'process_terminated'
                        self.stats['processes_terminated'] += 1
            if self.store:
                details = dict(finding.get('details') or {})
                details.update({
                    'rule_id': finding.get('rule_id'),
                    'exe': exe,
                    'command_line': (' '.join(str(c) for c in cmd) if isinstance(cmd, (list, tuple)) else str(cmd))[:2000],
                })
                self.store.emit(
                    module='fileless',
                    event_type=finding.get('rule_id', 'fileless_attack'),
                    severity=finding.get('severity', 'high'),
                    title=finding.get('title'),
                    description=finding.get('description'),
                    details=details,
                    pid=pid,
                    process_name=name,
                    file_path=exe or None,
                    action_taken=action if did_respond else 'detected',
                    tactics=finding.get('tactics'),
                    techniques=finding.get('techniques'),
                    dedup_key=f'{pid}:{finding.get("rule_id")}',
                    incident_key=f'pid:{pid}',
                )
        return raised

    def scan_now(self):
        return self.scan_processes(initial=False, full=True)
