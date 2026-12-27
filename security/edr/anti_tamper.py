"""Anti-tampering engine.

Protects the antivirus itself and its security data from modification:
- File integrity baseline with hash manifest and automatic backup/restore
- Protected area watch (YARA rules, signatures, detection engines, EDR modules)
- Windows Defender registry policy monitoring and restoration
- Detection of process/command attempts to stop or kill protection
- Self-healing health check that restarts disabled protection features
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import threading
import time

from security.edr.common import IS_WINDOWS, basename_lower, data_dir, now_iso, project_root

logger = logging.getLogger('edr.anti_tamper')

PROTECTED_RELATIVE_PATHS = [
    'security/edr',
    'security/yara_scanner.py',
    'security/detector.py',
    'security/process_monitor.py',
    'security/process_security.py',
    'security/self_protect.py',
    'security/c2_detector.py',
    'security/yara_rules',
    'compiled_rules.yarc',
    'c2_ports.json',
    'malware_signatures.txt',
    'folder_watcher.py',
    'quarantine_utils.py',
]

DEFENDER_REGISTRY_KEYS = [
    (r'SOFTWARE\Policies\Microsoft\Windows Defender', 'HKLM\\Policies\\Defender', 'HKEY_LOCAL_MACHINE'),
    (r'SOFTWARE\Microsoft\Windows Defender', 'HKLM\\Defender', 'HKEY_LOCAL_MACHINE'),
    (r'SOFTWARE\Microsoft\Windows Defender\Real-Time Protection', 'HKLM\\Defender\\RTP', 'HKEY_LOCAL_MACHINE'),
    (r'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths', 'HKLM\\Defender\\Exclusions\\Paths', 'HKEY_LOCAL_MACHINE'),
    (r'SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths', 'HKLM\\Policies\\Defender\\Exclusions\\Paths', 'HKEY_LOCAL_MACHINE'),
]

_SKIP_DIR_NAMES = {'__pycache__', '.git', 'node_modules'}
_SKIP_EXTS = {'.pyc', '.pyo', '.log', '.tmp'}


def _hash_file(path):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


class AntiTamperEngine:
    """Protects antivirus files, configuration, registry, and processes."""

    def __init__(self, store=None, interval=15.0, auto_restore=True,
                 health_check=None, restart_callback=None, max_backup_bytes=5 * 1024 * 1024):
        self.store = store
        self.interval = max(3.0, float(interval or 15.0))
        self.auto_restore = auto_restore
        self.health_check = health_check
        self.restart_callback = restart_callback
        self.max_backup_bytes = max_backup_bytes
        self.running = False
        self.error = None
        self._thread = None
        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._state_dir = data_dir()
        self._manifest_path = os.path.join(self._state_dir, 'integrity_manifest.json')
        self._backup_dir = os.path.join(self._state_dir, 'backups')
        os.makedirs(self._backup_dir, exist_ok=True)
        self._root = project_root()
        self._manifest = {}
        self._registry_baseline = None
        self._last_verify = 0.0
        self._last_integrity = 0.0
        self.stats = {
            'tamper_events': 0,
            'restored_files': 0,
            'registry_changes': 0,
            'health_restarts': 0,
            'termination_attempts': 0,
        }
        self.last_verify = None

    # -------------------------------------------------------------- control
    def start(self):
        if self.running:
            return True
        self._stop_event.clear()
        self.running = True
        self.error = None
        try:
            self._load_manifest()
            tampered = self._verify_integrity(initial=True)
            if tampered:
                logger.warning('Anti-tamper detected %s tampered file(s) at startup', tampered)
            self._registry_baseline = self._read_registry()
        except Exception as exc:
            self.error = str(exc)
            logger.debug('anti-tamper init error: %s', exc)
        self._thread = threading.Thread(target=self._run, daemon=True, name='edr-antitamper')
        self._thread.start()
        if self.store:
            self.store.emit(
                module='anti_tamper', event_type='protection_started', severity='info',
                title='Anti-tamper protection started',
                description='Protecting antivirus files, configuration, registry keys, and processes.',
                details={'protected_files': len(self._manifest), 'auto_restore': self.auto_restore},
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
            'auto_restore': self.auto_restore,
            'protected_files': len(self._manifest),
            'backup_dir': self._backup_dir,
            'error': self.error,
            'last_verify': self.last_verify,
            'stats': dict(self.stats),
        }

    def _run(self):
        tick = 3.0
        while self.running and not self._stop_event.is_set():
            try:
                now = time.time()
                self._check_termination_attempts()
                self._check_health()
                if now - self._last_integrity >= self.interval:
                    self._last_integrity = now
                    self._verify_integrity(initial=False)
                    self._verify_registry()
                self.last_verify = now_iso()
            except Exception as exc:
                logger.debug('anti-tamper loop error: %s', exc)
            self._stop_event.wait(tick)

    def verify_now(self):
        """Force a full integrity and registry verification."""
        tampered = self._verify_integrity(initial=False)
        registry = self._verify_registry()
        return {'tampered_files': tampered, 'registry_changes': registry, 'timestamp': now_iso()}

    # ------------------------------------------------------------- manifest
    def _relpath(self, path):
        try:
            return os.path.relpath(path, self._root).replace('\\', '/')
        except Exception:
            return path.replace('\\', '/')

    def _protected_roots(self):
        roots = []
        extra = os.environ.get('EDR_PROTECTED_PATHS', '')
        if extra:
            for entry in extra.split(os.pathsep):
                entry = entry.strip()
                if entry:
                    roots.append(os.path.abspath(entry))
        for rel in PROTECTED_RELATIVE_PATHS:
            candidate = os.path.join(self._root, rel.replace('/', os.sep))
            if os.path.exists(candidate):
                roots.append(candidate)
        if getattr(__import__('sys'), 'frozen', False):
            try:
                exe = __import__('sys').executable
                if os.path.isfile(exe):
                    roots.append(exe)
            except Exception:
                pass
        deduped = []
        seen = set()
        for path in roots:
            norm = os.path.normcase(os.path.abspath(path))
            if norm not in seen:
                seen.add(norm)
                deduped.append(os.path.abspath(path))
        return deduped

    def _collect_files(self):
        files = []
        state_norm = os.path.normcase(os.path.abspath(self._state_dir))
        for root in self._protected_roots():
            try:
                if os.path.isfile(root):
                    if os.path.normcase(os.path.abspath(root)) != state_norm:
                        files.append(root)
                    continue
                if not os.path.isdir(root):
                    continue
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [d for d in dirnames if d not in _SKIP_DIR_NAMES]
                    for filename in filenames:
                        if os.path.splitext(filename)[1].lower() in _SKIP_EXTS:
                            continue
                        full = os.path.join(dirpath, filename)
                        if os.path.normcase(os.path.abspath(full)).startswith(state_norm):
                            continue
                        files.append(full)
                        if len(files) >= 5000:
                            return files
            except Exception:
                continue
        return files

    def _backup_path(self, relpath):
        digest = hashlib.sha256(relpath.encode('utf-8', errors='ignore')).hexdigest()[:20]
        return os.path.join(self._backup_dir, digest + '.bak')

    def _save_manifest(self):
        try:
            os.makedirs(self._state_dir, exist_ok=True)
            tmp = self._manifest_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as fh:
                json.dump(self._manifest, fh, indent=2, sort_keys=True)
            os.replace(tmp, self._manifest_path)
        except Exception as exc:
            logger.debug('could not save integrity manifest: %s', exc)

    def _load_manifest(self):
        try:
            if os.path.isfile(self._manifest_path):
                with open(self._manifest_path, 'r', encoding='utf-8') as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    self._manifest = data
                    return
        except Exception as exc:
            logger.debug('could not load integrity manifest: %s', exc)
        self._manifest = {}

    def _write_backup(self, relpath, path):
        try:
            if os.path.getsize(path) > self.max_backup_bytes:
                return None
            dest = self._backup_path(relpath)
            tmp = dest + '.tmp'
            shutil.copyfile(path, tmp)
            os.replace(tmp, dest)
            return dest
        except Exception as exc:
            logger.debug('could not back up %s: %s', path, exc)
            return None

    def _restore_from_backup(self, relpath, path, expected_hash):
        backup = self._backup_path(relpath)
        if not os.path.isfile(backup):
            return False
        try:
            if _hash_file(backup) != expected_hash:
                return False
            tmp = path + '.edr_restore'
            shutil.copyfile(backup, tmp)
            try:
                os.replace(tmp, path)
            except Exception:
                try:
                    os.remove(path)
                except Exception:
                    pass
                shutil.move(tmp, path)
            return _hash_file(path) == expected_hash
        except Exception as exc:
            logger.debug('restore failed for %s: %s', path, exc)
            return False

    # ------------------------------------------------------------ integrity
    def _emit_tamper(self, event_type, severity, title, description, relpath, path,
                     action_taken, details=None):
        self.stats['tamper_events'] += 1
        if self.store:
            payload = {'relpath': relpath, 'path': path}
            payload.update(details or {})
            self.store.emit(
                module='anti_tamper',
                event_type=event_type,
                severity=severity,
                title=title,
                description=description,
                details=payload,
                file_path=path,
                action_taken=action_taken,
                tactics=['Defense Evasion', 'Impact'],
                techniques=['T1562.001', 'T1565.001'],
                dedup_key=relpath,
            )

    def _verify_integrity(self, initial=False):
        """Verify protected files against the manifest. Returns tamper count."""
        tampered = 0
        with self._lock:
            files = self._collect_files()
            current = {}
            for path in files:
                rel = self._relpath(path)
                digest = _hash_file(path)
                if digest is not None:
                    current[rel] = (path, digest)

            changed_manifest = False
            # 1. Existing manifest entries: verify hash and restore on tamper.
            for rel, entry in list(self._manifest.items()):
                expected = entry.get('sha256') if isinstance(entry, dict) else entry
                info = current.get(rel)
                path = info[0] if info else os.path.join(self._root, rel.replace('/', os.sep))
                if info is None:
                    # Protected file was deleted.
                    tampered += 1
                    restored = False
                    if self.auto_restore and expected:
                        restored = self._restore_from_backup(rel, path, expected)
                    if restored:
                        self.stats['restored_files'] += 1
                        self._emit_tamper(
                            'tamper.restored', 'high',
                            f'Protected file restored: {os.path.basename(rel)}',
                            'A protected antivirus file was deleted and has been restored from backup.',
                            rel, path, 'restored', {'expected_sha256': expected},
                        )
                    else:
                        self._emit_tamper(
                            'tamper.file_deleted', 'critical',
                            f'Protected file deleted: {os.path.basename(rel)}',
                            'A protected antivirus file was removed. Automatic restore was not possible.',
                            rel, path, 'detected', {'expected_sha256': expected},
                        )
                    continue
                actual = info[1]
                if expected and actual != expected:
                    tampered += 1
                    restored = False
                    if self.auto_restore:
                        restored = self._restore_from_backup(rel, path, expected)
                    if restored:
                        self.stats['restored_files'] += 1
                        new_hash = _hash_file(path)
                        self._manifest[rel] = {'sha256': new_hash, 'size': os.path.getsize(path)}
                        changed_manifest = True
                        self._emit_tamper(
                            'tamper.restored', 'high',
                            f'Protected file restored: {os.path.basename(rel)}',
                            f'{rel} was modified and restored to its trusted baseline.',
                            rel, path, 'restored',
                            {'expected_sha256': expected, 'tampered_sha256': actual},
                        )
                    elif initial and not self.auto_restore:
                        # Restore is disabled: accept the new baseline at startup and report it.
                        self.stats['tamper_events'] += 1
                        self._manifest[rel] = {'sha256': actual, 'size': os.path.getsize(path)}
                        changed_manifest = True
                        self._emit_tamper(
                            'tamper.file_modified', 'critical',
                            f'Protected file modified: {os.path.basename(rel)}',
                            f'{rel} differs from its trusted baseline and was not restored.',
                            rel, path, 'detected',
                            {'expected_sha256': expected, 'actual_sha256': actual},
                        )
                    else:
                        self._emit_tamper(
                            'tamper.file_modified', 'critical',
                            f'Protected file modified: {os.path.basename(rel)}',
                            f'{rel} differs from its trusted baseline.',
                            rel, path, 'detected',
                            {'expected_sha256': expected, 'actual_sha256': actual},
                        )

            # 2. New files inside protected folders.
            for rel, (path, digest) in current.items():
                if rel in self._manifest:
                    continue
                changed_manifest = True
                if initial:
                    self._manifest[rel] = {
                        'sha256': digest,
                        'size': os.path.getsize(path),
                        'backup': os.path.basename(self._write_backup(rel, path) or ''),
                    }
                else:
                    tampered += 1
                    self._emit_tamper(
                        'tamper.new_file', 'high',
                        f'New file in protected area: {os.path.basename(rel)}',
                        f'An unexpected file appeared in a protected antivirus location: {rel}',
                        rel, path, 'detected',
                        {'sha256': digest},
                    )
            if changed_manifest:
                self._save_manifest()
        return tampered

    # ------------------------------------------------------------- registry
    def _read_registry(self):
        snapshot = {}
        if not IS_WINDOWS:
            return snapshot
        try:
            import winreg
        except Exception:
            return snapshot
        hive_map = {
            'HKEY_LOCAL_MACHINE': winreg.HKEY_LOCAL_MACHINE,
            'HKEY_CURRENT_USER': winreg.HKEY_CURRENT_USER,
        }
        for subkey, label, hive_name in DEFENDER_REGISTRY_KEYS:
            hive = hive_map.get(hive_name)
            if hive is None:
                continue
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                    index = 0
                    while True:
                        try:
                            name, value, value_type = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        snapshot[f'{label}\\{name}'] = {
                            'value': value if isinstance(value, (str, int)) else str(value),
                            'type': int(value_type),
                            'subkey': subkey,
                            'hive': hive_name,
                            'name': name,
                        }
                        index += 1
            except FileNotFoundError:
                continue
            except Exception:
                continue
        return snapshot

    def _restore_registry_value(self, entry, delete=False):
        if not IS_WINDOWS:
            return False
        try:
            import winreg
        except Exception:
            return False
        hive_map = {
            'HKEY_LOCAL_MACHINE': winreg.HKEY_LOCAL_MACHINE,
            'HKEY_CURRENT_USER': winreg.HKEY_CURRENT_USER,
        }
        hive = hive_map.get(entry.get('hive'))
        if hive is None:
            return False
        try:
            with winreg.OpenKey(hive, entry.get('subkey'), 0, winreg.KEY_SET_VALUE) as key:
                if delete:
                    winreg.DeleteValue(key, entry.get('name'))
                else:
                    winreg.SetValueEx(key, entry.get('name'), 0, entry.get('type', winreg.REG_SZ),
                                      entry.get('value'))
            return True
        except Exception as exc:
            logger.debug('registry restore failed: %s', exc)
            return False

    def _verify_registry(self):
        if not IS_WINDOWS:
            return 0
        snapshot = self._read_registry()
        if self._registry_baseline is None:
            self._registry_baseline = snapshot
            return 0
        changes = 0
        # Newly added values (e.g. DisableRealtimeMonitoring=1 or new exclusion paths).
        for key, entry in snapshot.items():
            if key in self._registry_baseline:
                continue
            changes += 1
            self.stats['registry_changes'] += 1
            severity = 'critical' if 'Exclusions' in key or 'Disable' in key else 'high'
            restored = False
            if self.auto_restore and 'Exclusions' in key:
                restored = self._restore_registry_value(entry, delete=True)
            self.stats['tamper_events'] += 1
            if self.store:
                self.store.emit(
                    module='anti_tamper',
                    event_type='tamper.registry_modified',
                    severity=severity,
                    title='Security registry value added',
                    description=f'A new value was written to a protected security registry key: {key}',
                    details={'registry_key': key, 'value': str(entry.get('value'))[:300]},
                    action_taken='restored' if restored else 'detected',
                    tactics=['Defense Evasion'],
                    techniques=['T1562.001', 'T1112'],
                    dedup_key=key,
                )
        # Modified or deleted baseline values (e.g. Defender disabled).
        for key, old in self._registry_baseline.items():
            new = snapshot.get(key)
            if new is not None and new.get('value') == old.get('value'):
                continue
            changes += 1
            self.stats['registry_changes'] += 1
            restored = False
            if self.auto_restore:
                restored = self._restore_registry_value(old, delete=False)
            self.stats['tamper_events'] += 1
            if self.store:
                self.store.emit(
                    module='anti_tamper',
                    event_type='tamper.registry_tampered',
                    severity='critical',
                    title='Security registry value tampered',
                    description=f'A protected security registry value was changed or removed: {key}',
                    details={'registry_key': key, 'expected': str(old.get('value'))[:300],
                             'actual': str(new.get('value'))[:300] if new else None},
                    action_taken='restored' if restored else 'detected',
                    tactics=['Defense Evasion'],
                    techniques=['T1562.001', 'T1112'],
                    dedup_key=key,
                )
        self._registry_baseline = snapshot
        return changes

    # ------------------------------------------------------ process tamper
    def _detection_tokens(self):
        tokens = set()
        import sys as _sys
        try:
            tokens.add(basename_lower(_sys.executable))
        except Exception:
            pass
        env_tokens = os.environ.get('EDR_AGENT_NAMES', '')
        if env_tokens:
            for entry in env_tokens.split(','):
                entry = basename_lower(entry.strip())
                if entry:
                    tokens.add(entry)
        for default in ('antivirus_server.exe', 'isolationbytes.exe',
                        'isolationbytesagent.exe', 'cloud_server.exe',
                        'antivirusprotectedadmin.exe'):
            tokens.add(default)
        tokens.discard('')
        tokens.discard('python.exe')
        tokens.discard('python')
        return tokens

    def _check_termination_attempts(self):
        """Detect commands that try to stop or kill the antivirus processes."""
        try:
            import psutil
        except Exception:
            return 0
        tokens = self._detection_tokens()
        service_names = {'antivirusserver', 'isolationbytes', 'antivirusprotectedadmin'}
        raised = 0
        try:
            processes = psutil.process_iter(['pid', 'name', 'cmdline'])
        except Exception:
            return 0
        for proc in processes:
            try:
                info = proc.info or {}
                pid = info.get('pid')
                if pid == os.getpid():
                    continue
                cmd = info.get('cmdline') or []
                if not isinstance(cmd, (list, tuple)):
                    continue
                text = ' '.join(str(c) for c in cmd)
                if not text:
                    continue
                lower = text.lower()
                matched = None
                if 'taskkill' in lower or 'stop-process' in lower or 'kill' in lower:
                    for token in tokens:
                        if token in lower:
                            matched = token
                            break
                if not matched:
                    for service in service_names:
                        if re.search(
                            r'(?:sc(?:\.exe)?\s+(?:stop|delete|config)\s+|'
                            r'net(?:\.exe)?\s+stop\s+|stop-service\s+(?:-name\s+)?|'
                            r'set-service\s+(?:-name\s+)?)' + re.escape(service),
                            lower,
                        ):
                            matched = service
                            break
                if not matched:
                    continue
                raised += 1
                self.stats['termination_attempts'] += 1
                self.stats['tamper_events'] += 1
                if self.store:
                    self.store.emit(
                        module='anti_tamper',
                        event_type='tamper.termination_attempt',
                        severity='critical',
                        title='Attempt to terminate antivirus protection',
                        description=(
                            f'Process {info.get("name") or pid} tried to stop or kill '
                            f'{matched}: {text[:300]}'
                        ),
                        details={'command_line': text[:2000], 'target': matched},
                        pid=pid, process_name=info.get('name'),
                        action_taken='blocked' if self._block_attacker_process(pid, info.get('name')) else 'detected',
                        tactics=['Defense Evasion', 'Impact'],
                        techniques=['T1562.001', 'T1489'],
                        dedup_key=f'{pid}:{matched}',
                        incident_key=f'pid:{pid}',
                    )
            except Exception:
                continue
        return raised

    def _block_attacker_process(self, pid, name):
        """Block an attacker command process. Guarded to exclude system/own processes."""
        if not pid:
            return False
        try:
            lower = basename_lower(name or '')
            if lower in ('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe',
                         'cscript.exe', 'mshta.exe', 'taskkill.exe', 'wmic.exe'):
                from security.edr.common import safe_terminate, is_protected_process
                if is_protected_process(pid, name):
                    return False
                ok, _ = safe_terminate(pid, name)
                return ok
        except Exception:
            return False
        return False

    # ---------------------------------------------------------------- health
    def _check_health(self):
        """Ask the manager whether any feature stopped and restart it."""
        if not callable(self.health_check):
            return 0
        raised = 0
        try:
            down = self.health_check() or []
        except Exception:
            return 0
        for feature in down:
            raised += 1
            restarted = False
            if callable(self.restart_callback):
                try:
                    restarted = bool(self.restart_callback(feature))
                except Exception:
                    restarted = False
            if restarted:
                self.stats['health_restarts'] += 1
            self.stats['tamper_events'] += 1
            if self.store:
                self.store.emit(
                    module='anti_tamper',
                    event_type='tamper.protection_disabled',
                    severity='critical',
                    title=f'Protection feature stopped: {feature}',
                    description=f'The {feature} protection engine was not running and was '
                                f'{"restarted" if restarted else "not restarted"}.',
                    details={'feature': feature, 'restarted': restarted},
                    action_taken='restarted' if restarted else 'detected',
                    tactics=['Defense Evasion'],
                    techniques=['T1562.001'],
                    dedup_key=f'health:{feature}',
                )
        return raised
