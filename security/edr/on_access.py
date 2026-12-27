"""On-access (real-time) file protection engine.

Watches user-writable locations for created/changed files and scans each file
through layered detection: local hash signatures, YARA rules, ML models, and
ransomware-extension heuristics. Confirmed malware is quarantined (or blocked
in place when quarantine fails).
"""
from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess
import tempfile
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

from security.edr.common import now_iso, sha256_file, CREATE_NO_WINDOW, IS_WINDOWS

logger = logging.getLogger('edr.on_access')

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    _WATCHDOG_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    class FileSystemEventHandler(object):  # type: ignore
        pass
    Observer = None
    _WATCHDOG_AVAILABLE = False

SKIP_EXTENSIONS = {
    '.tmp', '.temp', '.part', '.partial', '.crdownload', '.download', '.lock',
    '.lck', '.etl', '.evtx', '.evt', '.dmp', '.mdmp', '.wc', '.log',
    '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.ico',
    '.mp3', '.mp4', '.avi', '.mkv', '.mov', '.wmv', '.flv', '.wav', '.flac',
    '.m4a', '.wma', '.aac', '.ogg',
}
SKIP_PATH_TOKENS = {
    '\\windows\\winsxs\\', '\\windows\\servicing\\', '\\windows\\installer\\',
    '\\windows\\assembly\\', '\\windows\\softwaredistribution\\',
    '\\windows\\system32\\config\\', '\\windows\\system32\\winevt\\',
    '\\$recycle.bin\\s-1-5-18\\', '\\node_modules\\', '\\.git\\',
    '\\site-packages\\', '__pycache__', '\\defender_quarantine\\',
    '/proc/', '/sys/', '/dev/', '/run/',
}
RANSOMWARE_EXTENSIONS = {
    '.locked', '.crypt', '.crypted', '.ransom', '.wcry', '.wncry',
    '.wannacry', '.locky', '.cerber', '.zepto', '.cryptolocker', '.cryp1',
    '.crinf', '.r5a', '.xtbl', '.aes256',
}


def default_watch_dirs():
    """Return the default set of user-writable folders to protect."""
    home = os.path.expanduser('~')
    candidates = [
        os.path.join(home, 'Downloads'),
        os.path.join(home, 'Desktop'),
        os.path.join(home, 'Documents'),
        tempfile.gettempdir(),
    ]
    public = os.environ.get('PUBLIC') or os.path.join(os.path.dirname(home), 'Public')
    candidates.append(os.path.join(public, 'Downloads'))
    env_dirs = os.environ.get('EDR_WATCH_DIRS', '')
    if env_dirs:
        for entry in env_dirs.split(os.pathsep):
            entry = entry.strip()
            if entry:
                candidates.append(os.path.expanduser(entry))
    result = []
    seen = set()
    for path in candidates:
        try:
            if not path or not os.path.isdir(path):
                continue
            real = os.path.normcase(os.path.abspath(path))
            if real in seen:
                continue
            seen.add(real)
            result.append(os.path.abspath(path))
        except Exception:
            continue
    return result


class _OnAccessHandler(FileSystemEventHandler):
    def __init__(self, engine):
        super().__init__()
        self.engine = engine

    def on_created(self, event):
        if not getattr(event, 'is_directory', False):
            self.engine.schedule_scan(event.src_path, 'created')

    def on_modified(self, event):
        if not getattr(event, 'is_directory', False):
            self.engine.schedule_scan(event.src_path, 'modified')

    def on_moved(self, event):
        if not getattr(event, 'is_directory', False):
            dest = getattr(event, 'dest_path', '') or ''
            if dest:
                self.engine.schedule_scan(dest, 'moved')


class OnAccessProtection:
    """Real-time on-access scanner and responder."""

    def __init__(self, store=None, directories=None, mode='block',
                 max_file_size=100 * 1024 * 1024, cache_ttl=300.0,
                 on_file_event=None):
        self.store = store
        self.mode = (mode or 'block').lower()
        self.max_file_size = max_file_size
        self.cache_ttl = cache_ttl
        self.on_file_event = on_file_event
        self.running = False
        self.error = None
        self._observer = None
        self._handler = None
        self._executor = None
        self._lock = threading.RLock()
        self._cache = OrderedDict()  # path -> (size, mtime, epoch, result)
        self._cache_max = 4096
        self._recent = OrderedDict()  # path -> epoch (event debounce)
        self._excluded = []
        self.directories = list(directories) if directories else default_watch_dirs()
        self.stats = {
            'files_scanned': 0,
            'threats_blocked': 0,
            'quarantined': 0,
            'suspicious': 0,
            'skipped': 0,
        }
        self._signature_cache = {'path': None, 'mtime': 0, 'hashes': set()}
        self._ml_checked = False
        self._ml_module = None
        self._init_excluded_paths()

    # ----------------------------------------------------------- exclusions
    def _init_excluded_paths(self):
        excluded = set()
        home = os.path.expanduser('~')
        candidates = [
            os.path.join(home, 'AppData', 'Local', 'Temp', 'Defender_Quarantine'),
            os.path.join(home, 'AppData', 'Local', 'IsolationBytes'),
            os.path.join(home, '.isolationbytes_edr'),
        ]
        try:
            from security.edr.common import data_dir, project_root
            excluded.add(os.path.join(project_root(), 'quarantine'))
            excluded.add(os.path.join(project_root(), 'failed_quarantine'))
            excluded.add(os.path.join(project_root(), 'encrypted'))
            excluded.add(data_dir())
            excluded.add(os.path.join(project_root(), 'data', 'edr_backups'))
        except Exception:
            pass
        try:
            import quarantine_utils
            if getattr(quarantine_utils, 'QUARANTINE_FOLDER', None):
                excluded.add(quarantine_utils.QUARANTINE_FOLDER)
        except Exception:
            pass
        try:
            import config
            if getattr(config, 'QUARANTINE_FOLDER', None):
                excluded.add(config.QUARANTINE_FOLDER)
            if getattr(config, 'FAILED_QUARANTINE_FOLDER', None):
                excluded.add(config.FAILED_QUARANTINE_FOLDER)
        except Exception:
            pass
        for path in candidates:
            if path:
                excluded.add(path)
        self._excluded = [os.path.normcase(os.path.abspath(p)) for p in excluded if p]

    def is_excluded(self, path):
        if not path:
            return True
        try:
            norm = os.path.normcase(os.path.abspath(path))
        except Exception:
            norm = str(path).lower()
        for prefix in self._excluded:
            if norm == prefix or norm.startswith(prefix + os.sep) or norm.startswith(prefix):
                return True
        lower = norm.lower()
        base = os.path.basename(lower)
        if base.startswith('~$') or base.startswith('.~lock'):
            return True
        if os.path.splitext(base)[1] in SKIP_EXTENSIONS:
            return True
        for token in SKIP_PATH_TOKENS:
            if token in lower:
                return True
        return False

    # --------------------------------------------------------------- control
    def start(self):
        with self._lock:
            if self.running:
                return True
            if not _WATCHDOG_AVAILABLE or Observer is None:
                self.error = 'watchdog is not installed'
                logger.warning('On-access protection cannot start: %s', self.error)
                return False
            if not self.directories:
                self.directories = default_watch_dirs()
            self._observer = Observer()
            self._handler = _OnAccessHandler(self)
            self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='edr-onaccess')
            scheduled = 0
            for directory in list(self.directories):
                try:
                    if not os.path.isdir(directory):
                        continue
                    self._observer.schedule(self._handler, directory, recursive=True)
                    scheduled += 1
                except Exception as exc:
                    logger.warning('Could not watch %s: %s', directory, exc)
            if scheduled == 0:
                self.error = 'no watchable directories'
                logger.warning('On-access protection has %s', self.error)
                self._observer = None
                self._executor.shutdown(wait=False)
                self._executor = None
                return False
            self._observer.start()
            self.running = True
            self.error = None
        if self.store:
            self.store.emit(
                module='on_access', event_type='protection_started', severity='info',
                title='On-access protection started',
                description=f'Watching {scheduled} folder(s) in {self.mode} mode.',
                details={'directories': list(self.directories), 'mode': self.mode},
            )
        return True

    def stop(self):
        with self._lock:
            if not self.running:
                return True
            self.running = False
            observer = self._observer
            self._observer = None
            executor = self._executor
            self._executor = None
        try:
            if observer is not None:
                observer.stop()
                observer.join(timeout=3)
        except Exception as exc:
            logger.debug('observer stop error: %s', exc)
        try:
            if executor is not None:
                executor.shutdown(wait=False)
        except Exception:
            pass
        return True

    def status(self):
        return {
            'running': self.running,
            'mode': self.mode,
            'watched_directories': list(self.directories),
            'error': self.error,
            'stats': dict(self.stats),
            'cache_size': len(self._cache),
            'watchdog_available': _WATCHDOG_AVAILABLE,
        }

    # -------------------------------------------------------------- scanning
    def schedule_scan(self, path, event_type='created'):
        if not self.running or not path:
            return
        try:
            if self.is_excluded(path):
                return
            now = time.time()
            with self._lock:
                last = self._recent.get(path)
                if last is not None and (now - last) < 1.0:
                    return
                self._recent[path] = now
                while len(self._recent) > 2048:
                    self._recent.popitem(last=False)
                executor = self._executor
            if self.on_file_event:
                try:
                    self.on_file_event({'path': path, 'event': event_type, 'epoch': now})
                except Exception:
                    pass
            if executor is not None:
                executor.submit(self._background_scan, path)
        except Exception as exc:
            logger.debug('schedule_scan failed for %s: %s', path, exc)

    def _background_scan(self, path):
        try:
            self.scan_file(path)
        except Exception as exc:
            logger.debug('background scan error for %s: %s', path, exc)

    def _load_local_signature_hashes(self):
        """Load hash sets from malware_signatures.txt (cached by mtime)."""
        try:
            from utils.paths import get_resource_path
            candidates = [
                get_resource_path('malware_signatures.txt'),
                os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__)))), 'malware_signatures.txt'),
            ]
        except Exception:
            candidates = [os.path.join(os.getcwd(), 'malware_signatures.txt')]
        for sig_path in candidates:
            try:
                if not sig_path or not os.path.isfile(sig_path):
                    continue
                mtime = os.path.getmtime(sig_path)
                cache = self._signature_cache
                if cache['path'] == sig_path and cache['mtime'] == mtime:
                    return cache['hashes']
                hashes = set()
                with open(sig_path, 'r', encoding='utf-8', errors='ignore') as fh:
                    for line in fh:
                        line = line.strip().lower()
                        if not line or line.startswith('#'):
                            continue
                        if ':' in line:
                            parts = line.split(':', 2)
                            if len(parts) >= 3:
                                hashes.add(parts[2].strip())
                            else:
                                hashes.add(parts[-1].strip())
                        else:
                            hashes.add(line)
                self._signature_cache = {'path': sig_path, 'mtime': mtime, 'hashes': hashes}
                return hashes
            except Exception:
                continue
        return set()

    def _check_local_hashes(self, path):
        reasons = []
        try:
            import hashlib
            h_md5 = hashlib.md5(usedforsecurity=False)  # nosem
            h_sha1 = hashlib.sha1(usedforsecurity=False)  # nosem
            h_sha256 = hashlib.sha256()
            datasize = 0
            with open(path, 'rb') as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                    datasize += len(chunk)
                    if datasize > self.max_file_size:
                        break
                    h_md5.update(chunk)
                    h_sha1.update(chunk)
                    h_sha256.update(chunk)
            hashes = self._load_local_signature_hashes()
            if not hashes:
                return reasons
            for label, value in (('md5', h_md5.hexdigest()), ('sha1', h_sha1.hexdigest()),
                                 ('sha256', h_sha256.hexdigest())):
                if value.lower() in hashes:
                    reasons.append(f'local signature {label} match')
        except Exception as exc:
            logger.debug('local hash check failed for %s: %s', path, exc)
        return reasons

    def _scan_with_signature_db(self, path):
        try:
            from scan_utils import scan_file_for_viruses
            ok, found, message = scan_file_for_viruses(path)
            if found:
                return [message or 'signature database match']
        except Exception as exc:
            logger.debug('signature DB scan unavailable: %s', exc)
        return []

    def _scan_with_yara(self, path):
        reasons = []
        try:
            from security.yara_scanner import (
                scan_file_with_yara, get_highest_severity, _rank_of,
            )
            matches = scan_file_with_yara(path, timeout=5)
            if matches:
                highest = get_highest_severity(matches)
                names = [getattr(m, 'rule', str(m)) for m in matches[:5]]
                if _rank_of(highest) >= _rank_of('high'):
                    reasons.append(
                        f'YARA {highest or "match"}: ' + ', '.join(names)
                    )
                else:
                    logger.info('Low/medium YARA match in %s: %s', path, names)
        except Exception as exc:
            logger.debug('YARA scan unavailable for %s: %s', path, exc)
        return reasons

    def _get_ml_module(self):
        if self._ml_checked:
            return self._ml_module
        self._ml_checked = True
        try:
            from security import detector as detector_module
            self._ml_module = detector_module
        except Exception as exc:
            logger.debug('ML detector module unavailable: %s', exc)
            self._ml_module = None
        return self._ml_module

    def _scan_with_ml(self, path):
        reasons = []
        module = self._get_ml_module()
        if module is None:
            return reasons
        for attr, label in (('ember_detector', 'EMBER ML'),
                            ('bodmas_cnn_detector', 'BODMAS CNN')):
            try:
                det = getattr(module, attr, None)
                if det is None or not getattr(det, 'available', False):
                    continue
                score = det.score(path)
                if score is not None and det.is_malicious(path):
                    reasons.append(f'{label} malicious score {score:.2f}')
            except Exception as exc:
                logger.debug('%s scan failed for %s: %s', label, path, exc)
        return reasons

    def _scan_with_heuristics(self, path):
        reasons = []
        try:
            ext = os.path.splitext(path)[1].lower()
            if ext in RANSOMWARE_EXTENSIONS:
                reasons.append(f'ransomware-style extension {ext}')
        except Exception:
            pass
        return reasons

    def scan_file(self, path, source='on-access', force=False):
        """Scan a single file and respond when malware is found."""
        result = {
            'path': path, 'status': 'clean', 'reasons': [],
            'action': 'none', 'sha256': None, 'severity': 'info',
            'timestamp': now_iso(), 'source': source,
        }
        try:
            if not path or not os.path.isfile(path):
                result['status'] = 'skipped'
                return result
            if not force and self.is_excluded(path):
                result['status'] = 'skipped'
                self.stats['skipped'] += 1
                return result
            stat = os.stat(path)
            if stat.st_size == 0:
                result['status'] = 'skipped'
                return result
            if stat.st_size > self.max_file_size:
                result['status'] = 'skipped'
                result['reasons'].append('file too large')
                return result

            cache_key = (stat.st_size, stat.st_mtime)
            now = time.time()
            if not force:
                with self._lock:
                    cached = self._cache.get(path)
                    if cached and cached[0] == cache_key[0] and cached[1] == cache_key[1] \
                            and (now - cached[2]) < self.cache_ttl:
                        return dict(cached[3])

            reasons = []
            reasons.extend(self._scan_with_signature_db(path))
            reasons.extend(self._check_local_hashes(path))
            reasons.extend(self._scan_with_yara(path))
            reasons.extend(self._scan_with_ml(path))
            reasons.extend(self._scan_with_heuristics(path))
            reasons = list(dict.fromkeys(reasons))

            self.stats['files_scanned'] += 1
            result['sha256'] = sha256_file(path)
            result['reasons'] = reasons

            if reasons:
                result['status'] = 'malicious'
                result['severity'] = 'critical'
                action = 'detected'
                if self.mode == 'block':
                    action = self._respond(path)
                    result['action'] = action
                if self.store:
                    reason_text = '; '.join(reasons)
                    self.store.emit(
                        module='on_access',
                        event_type='malware_blocked' if action in ('quarantined', 'blocked') else 'malware_detected',
                        severity='critical',
                        title=f'Malware {"blocked" if action in ("quarantined", "blocked") else "detected"}: {os.path.basename(path)}',
                        description=reason_text,
                        details={
                            'reasons': reasons, 'sha256': result['sha256'],
                            'action': action, 'mode': self.mode, 'source': source,
                        },
                        file_path=path,
                        action_taken=action,
                        tactics=['Execution', 'Defense Evasion'],
                        dedup_key=path,
                    )
            else:
                result['status'] = 'clean'

            with self._lock:
                self._cache[path] = (cache_key[0], cache_key[1], now, dict(result))
                while len(self._cache) > self._cache_max:
                    self._cache.popitem(last=False)
            return result
        except Exception as exc:
            logger.debug('scan_file error for %s: %s', path, exc)
            result['status'] = 'error'
            result['reasons'] = [str(exc)]
            return result

    def scan_path(self, path, max_files=5000):
        """Scan a file or a directory tree. Returns a summary dict."""
        findings = []
        scanned = 0
        if not path or not os.path.exists(path):
            return {'path': path, 'scanned': 0, 'findings': [], 'error': 'path not found'}
        if os.path.isfile(path):
            res = self.scan_file(path, source='manual', force=True)
            return {'path': path, 'scanned': 1, 'findings': [res] if res['status'] == 'malicious' else [], 'result': res}
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not self.is_excluded(os.path.join(root, d))]
            for name in files:
                if scanned >= max_files:
                    break
                full = os.path.join(root, name)
                if self.is_excluded(full):
                    continue
                res = self.scan_file(full, source='manual', force=True)
                scanned += 1
                if res['status'] == 'malicious':
                    findings.append(res)
            if scanned >= max_files:
                break
        return {'path': path, 'scanned': scanned, 'findings': findings}

    # ------------------------------------------------------------- response
    def _respond(self, path):
        reason = 'On-access detection'
        try:
            from quarantine_utils import quarantine_file
            quarantine_file(path, reason=reason)
            if not os.path.exists(path):
                self.stats['threats_blocked'] += 1
                self.stats['quarantined'] += 1
                return 'quarantined'
        except Exception as exc:
            logger.debug('quarantine failed for %s: %s', path, exc)
        if self._block_file(path):
            self.stats['threats_blocked'] += 1
            return 'blocked'
        return 'detected'

    def _block_file(self, path):
        try:
            if IS_WINDOWS:
                icacls = shutil.which('icacls') or 'icacls'
                import getpass
                user = getpass.getuser()
                subprocess.run(  # nosem; nosec B603 - static argument list
                    [icacls, path, '/deny', f'{user}:(F)', '/deny', 'Everyone:(F)'],
                    check=False, capture_output=True, timeout=10,
                    creationflags=CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                )
                return True
            os.chmod(path, 0o000)  # nosec B103 - intentional block
            return True
        except Exception as exc:
            logger.debug('block failed for %s: %s', path, exc)
            return False
