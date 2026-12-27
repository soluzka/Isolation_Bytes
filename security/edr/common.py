"""Shared helpers for the Isolation Bytes EDR (ADR) protection engines."""
from __future__ import annotations

import hashlib
import logging
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone

logger = logging.getLogger('edr.common')

IS_WINDOWS = sys.platform == 'win32'
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
DETACHED_PROCESS = 0x00000008 if IS_WINDOWS else 0

# Processes that must never be terminated automatically, even on a strong match.
PROTECTED_PROCESS_NAMES = {
    'system', 'registry', 'memory compression', 'secure system',
    'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 'lsass.exe',
    'winlogon.exe', 'svchost.exe', 'dwm.exe', 'fontdrvhost.exe',
    'sihost.exe', 'ctfmon.exe', 'spoolsv.exe', 'taskhostw.exe',
    'msmpeng.exe', 'nissrv.exe', 'securityhealthservice.exe',
    'explorer.exe',
}
CRITICAL_PIDS = {0, 4}


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def basename_lower(path_or_name: str) -> str:
    """Return the lower-case base name for a path or process name."""
    if not path_or_name:
        return ''
    return os.path.basename(path_or_name.replace('\\', '/').rstrip('/')).lower()


def is_protected_process(pid=None, name: str = '') -> bool:
    """Return True when a process must not be terminated automatically."""
    try:
        own_pid = os.getpid()
        parent_pid = os.getppid()
    except Exception:
        own_pid, parent_pid = -1, -1
    if pid is not None and int(pid) in (own_pid, parent_pid):
        return True
    if pid is not None and int(pid) in CRITICAL_PIDS:
        return True
    if basename_lower(name or '') in PROTECTED_PROCESS_NAMES:
        return True
    return False


def safe_terminate(pid, name: str = '', force: bool = False):
    """Terminate a process if it is safe to do so.

    Returns (success: bool, message: str).
    """
    if pid is None:
        return False, 'no pid'
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False, 'invalid pid'
    if is_protected_process(pid, name) and not force:
        return False, 'process is protected'
    try:
        import psutil
    except Exception:
        return False, 'psutil not available'
    try:
        proc = psutil.Process(pid)
        proc_name = name or proc.name()
        if is_protected_process(pid, proc_name) and not force:
            return False, 'process is protected'
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        return True, 'terminated'
    except Exception as exc:
        return False, str(exc)


def block_ip_address(ip: str):
    """Block a remote IP with the Windows firewall when possible.

    Returns (success: bool, message: str).
    """
    if not ip:
        return False, 'no ip'
    if not IS_WINDOWS:
        return False, 'firewall blocking is only implemented on Windows'
    netsh = shutil.which('netsh') or 'netsh'
    name = f'IsolationBytes_EDR_Block_{ip}'
    try:
        for direction in ('out', 'in'):
            subprocess.run(  # nosem; nosec B603 - static argument list
                [
                    netsh, 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={name}', f'dir={direction}', 'action=block',
                    f'remoteip={ip}',
                ],
                check=False, capture_output=True, timeout=10,
                creationflags=CREATE_NO_WINDOW,
                stdin=subprocess.DEVNULL,
            )
        return True, f'blocked {ip}'
    except Exception as exc:
        return False, str(exc)


def unblock_ip_address(ip: str):
    """Remove firewall rules created by block_ip_address."""
    if not ip or not IS_WINDOWS:
        return False, 'not supported'
    netsh = shutil.which('netsh') or 'netsh'
    name = f'IsolationBytes_EDR_Block_{ip}'
    try:
        for direction in ('out', 'in'):
            subprocess.run(  # nosem; nosec B603 - static argument list
                [
                    netsh, 'advfirewall', 'firewall', 'delete', 'rule',
                    f'name={name}', f'dir={direction}',
                ],
                check=False, capture_output=True, timeout=10,
                creationflags=CREATE_NO_WINDOW,
                stdin=subprocess.DEVNULL,
            )
        return True, f'unblocked {ip}'
    except Exception as exc:
        return False, str(exc)


def sha256_file(path: str, max_bytes: int = 512 * 1024 * 1024):
    """Return the SHA-256 hex digest for a file, or None on error."""
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def project_root() -> str:
    """Return the application root (works in source and frozen builds)."""
    runtime = os.environ.get('ANTIVIRUS_RUNTIME_DIR')
    if runtime and os.path.isdir(runtime):
        return runtime
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def data_dir() -> str:
    """Return the writable runtime state directory for the EDR engine."""
    base = project_root()
    candidate = os.path.join(base, 'data', 'edr')
    try:
        os.makedirs(candidate, exist_ok=True)
        return candidate
    except Exception:
        fallback = os.path.join(os.path.expanduser('~'), '.isolationbytes_edr')
        os.makedirs(fallback, exist_ok=True)
        return fallback
