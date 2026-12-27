"""EDR (ADR) manager: owns the event store and coordinates all protection engines."""
from __future__ import annotations

import logging
import os
import threading
import time

from security.edr.common import (
    block_ip_address, data_dir, now_iso, safe_terminate, unblock_ip_address,
)
from security.edr.event_store import EventStore
from security.edr.on_access import OnAccessProtection
from security.edr.fileless import FilelessDetector
from security.edr.threat_control import ThreatControlEngine
from security.edr.anti_exploit import AntiExploitEngine
from security.edr.anti_tamper import AntiTamperEngine

logger = logging.getLogger('edr.manager')

EDR_VERSION = '1.0.0'
FEATURES = ('on_access', 'fileless', 'threat_control', 'anti_exploit', 'anti_tamper')


def _env_flag(name, default=True):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in ('0', 'false', 'no', 'off')


class EDRManager:
    """Coordinates on-access, fileless, threat control, anti-exploit, and anti-tamper."""

    def __init__(self):
        self.store = EventStore()
        auto_respond = _env_flag('EDR_AUTO_RESPOND', True)
        block_ip = _env_flag('EDR_BLOCK_IP', True)
        auto_restore = _env_flag('EDR_AUTO_RESTORE', True)
        disabled = {
            item.strip().lower()
            for item in os.environ.get('EDR_DISABLED_FEATURES', '').split(',')
            if item.strip()
        }
        self.config = {
            'on_access': {
                'enabled': ('on_access' not in disabled),
                'mode': os.environ.get('EDR_ON_ACCESS_MODE', 'block').lower(),
            },
            'fileless': {
                'enabled': ('fileless' not in disabled),
                'interval': float(os.environ.get('EDR_FILELESS_INTERVAL', '2.0') or 2.0),
                'auto_respond': auto_respond,
            },
            'threat_control': {
                'enabled': ('threat_control' not in disabled),
                'interval': float(os.environ.get('EDR_ATC_INTERVAL', '3.0') or 3.0),
                'auto_respond': auto_respond,
                'block_ip': block_ip,
            },
            'anti_exploit': {
                'enabled': ('anti_exploit' not in disabled),
                'interval': float(os.environ.get('EDR_ANTIEXPLOIT_INTERVAL', '3.0') or 3.0),
                'auto_respond': auto_respond,
            },
            'anti_tamper': {
                'enabled': ('anti_tamper' not in disabled),
                'interval': float(os.environ.get('EDR_ANTITAMPER_INTERVAL', '15.0') or 15.0),
                'auto_restore': auto_restore,
            },
        }
        self._lock = threading.RLock()
        self._restart_lock = threading.Lock()
        self._restart_attempts = {}
        self.running = False
        self._stopping = False
        self._started_at = None

        self.engines = {
            'on_access': OnAccessProtection(
                store=self.store,
                mode=self.config['on_access']['mode'],
                on_file_event=self._on_file_event,
            ),
            'fileless': FilelessDetector(
                store=self.store,
                interval=self.config['fileless']['interval'],
                auto_respond=self.config['fileless']['auto_respond'],
            ),
            'threat_control': ThreatControlEngine(
                store=self.store,
                interval=self.config['threat_control']['interval'],
                auto_respond=self.config['threat_control']['auto_respond'],
                block_ip=self.config['threat_control']['block_ip'],
            ),
            'anti_exploit': AntiExploitEngine(
                store=self.store,
                interval=self.config['anti_exploit']['interval'],
                auto_respond=self.config['anti_exploit']['auto_respond'],
            ),
            'anti_tamper': AntiTamperEngine(
                store=self.store,
                interval=self.config['anti_tamper']['interval'],
                auto_restore=self.config['anti_tamper']['auto_restore'],
                health_check=self._health_check,
                restart_callback=self._restart_feature,
            ),
        }

    # -------------------------------------------------------------- control
    def start(self):
        """Start all enabled protection engines. Idempotent."""
        with self._lock:
            if self.running:
                return self.status()
            self._stopping = False
            self.running = True
            self._started_at = time.time()
            if self.config['on_access']['enabled']:
                self._start_engine('on_access')
            for feature in ('fileless', 'threat_control', 'anti_exploit'):
                if self.config[feature]['enabled']:
                    self._start_engine(feature)
            if self.config['anti_tamper']['enabled']:
                self._start_engine('anti_tamper')
        return self.status()

    def _start_engine(self, feature):
        engine = self.engines.get(feature)
        if engine is None:
            return False
        try:
            started = bool(engine.start())
            if not started:
                logger.warning('EDR feature %s failed to start: %s', feature, getattr(engine, 'error', ''))
            return started
        except Exception as exc:
            try:
                engine.error = str(exc)
            except Exception:
                pass
            logger.warning('EDR feature %s raised during start: %s', feature, exc)
            return False

    def stop(self, allow_tamper=True):
        """Stop all engines. Internal shutdown path (used by tests/admin)."""
        with self._lock:
            self._stopping = True
            for feature in reversed(FEATURES):
                engine = self.engines.get(feature)
                if engine is not None:
                    try:
                        engine.stop()
                    except Exception as exc:
                        logger.debug('stop %s error: %s', feature, exc)
            self.running = False
        return self.status()

    def start_feature(self, feature):
        feature = (feature or '').strip().lower()
        if feature not in FEATURES:
            return {'success': False, 'error': f'unknown feature: {feature}'}
        self.config[feature]['enabled'] = True
        with self._lock:
            self._stopping = False
            if not self.running:
                self.running = True
                if self._started_at is None:
                    self._started_at = time.time()
        ok = self._start_engine(feature)
        return {'success': ok, 'feature': feature, 'status': self.engines[feature].status()}

    def stop_feature(self, feature):
        feature = (feature or '').strip().lower()
        if feature not in FEATURES:
            return {'success': False, 'error': f'unknown feature: {feature}'}
        if feature == 'anti_tamper':
            return {
                'success': False,
                'error': 'Anti-tamper cannot be stopped while protection is running.',
            }
        with self._lock:
            engine = self.engines[feature]
            # Mark disabled first so anti-tamper health check does not restart it.
            self.config[feature]['enabled'] = False
            try:
                engine.stop()
            except Exception as exc:
                return {'success': False, 'error': str(exc)}
        return {'success': True, 'feature': feature, 'status': engine.status()}

    # --------------------------------------------------------- health/tamper
    def _health_check(self):
        if self._stopping or not self.running:
            return []
        down = []
        for feature in ('on_access', 'fileless', 'threat_control', 'anti_exploit'):
            if not self.config[feature]['enabled']:
                continue
            engine = self.engines.get(feature)
            if engine is not None and not getattr(engine, 'running', False):
                down.append(feature)
        return down

    def _restart_feature(self, feature):
        now = time.time()
        with self._restart_lock:
            last = self._restart_attempts.get(feature, 0.0)
            if now - last < 30.0:
                return False
            self._restart_attempts[feature] = now
        if self._stopping or not self.running:
            return False
        return self._start_engine(feature)

    # ------------------------------------------------------------- callbacks
    def _on_file_event(self, event):
        try:
            atc = self.engines.get('threat_control')
            if atc is not None and getattr(atc, 'running', False):
                atc.record_file_event(event)
        except Exception:
            pass

    # -------------------------------------------------------------- queries
    def status(self):
        features = {}
        for feature in FEATURES:
            engine = self.engines.get(feature)
            try:
                info = engine.status() if engine is not None else {}
            except Exception as exc:
                info = {'error': str(exc)}
            info = dict(info)
            info['enabled'] = bool(self.config[feature]['enabled'])
            features[feature] = info
        stats = self.store.stats()
        return {
            'running': self.running,
            'version': EDR_VERSION,
            'started_at': self._started_at,
            'uptime_seconds': round(time.time() - self._started_at, 1) if self._started_at else 0,
            'timestamp': now_iso(),
            'data_dir': data_dir(),
            'features': features,
            'store': stats,
            'alerts_total': stats.get('total_alerts', 0),
        }

    def feature_status(self, feature):
        feature = (feature or '').strip().lower()
        if feature not in FEATURES:
            return None
        engine = self.engines.get(feature)
        info = dict(engine.status()) if engine is not None else {}
        info['enabled'] = bool(self.config[feature]['enabled'])
        return info

    def events(self, limit=200, **filters):
        return self.store.get_events(limit=limit, **filters)

    def alerts(self, limit=200, **filters):
        return self.store.get_alerts(limit=limit, **filters)

    def attack_chains(self, limit=25):
        return self.store.get_attack_chains(limit=limit)

    def clear_alerts(self):
        self.store.clear_alerts()
        return {'success': True}

    def clear_events(self):
        self.store.clear_events()
        return {'success': True}

    # ------------------------------------------------------------- actions
    def scan_path(self, path):
        engine = self.engines.get('on_access')
        if engine is None:
            return {'error': 'on-access engine unavailable'}
        return engine.scan_path(path)

    def scan_now(self):
        """Run one synchronous pass of fileless, threat control, and anti-exploit scans."""
        results = {}
        for feature in ('fileless', 'threat_control', 'anti_exploit'):
            engine = self.engines.get(feature)
            if engine is None:
                continue
            if not self.running and not self.config[feature]['enabled']:
                continue
            try:
                results[feature] = engine.scan_now()
            except Exception as exc:
                results[feature] = {'error': str(exc)}
        return results

    def audit_anti_exploit(self):
        engine = self.engines.get('anti_exploit')
        if engine is None:
            return {'error': 'anti-exploit engine unavailable'}
        return engine.audit_system()

    def verify_integrity(self):
        engine = self.engines.get('anti_tamper')
        if engine is None:
            return {'error': 'anti-tamper engine unavailable'}
        return engine.verify_now()

    def respond(self, action, **params):
        """Run a manual response action: kill_process, block_ip, unblock_ip,
        quarantine_file, scan_path, verify_integrity."""
        action = (action or '').strip().lower()
        if action == 'kill_process':
            pid = params.get('pid')
            name = params.get('name', '')
            ok, message = safe_terminate(pid, name, force=bool(params.get('force')))
            return {'success': ok, 'message': message, 'action': action}
        if action == 'block_ip':
            ok, message = block_ip_address(params.get('ip', ''))
            return {'success': ok, 'message': message, 'action': action}
        if action == 'unblock_ip':
            ok, message = unblock_ip_address(params.get('ip', ''))
            return {'success': ok, 'message': message, 'action': action}
        if action == 'quarantine_file':
            path = params.get('path', '')
            if not path or not os.path.isfile(path):
                return {'success': False, 'message': 'file not found', 'action': action}
            engine = self.engines.get('on_access')
            try:
                from quarantine_utils import quarantine_file
                quarantine_file(path, reason='Manual EDR response')
            except Exception as exc:
                if engine is None or not engine._block_file(path):
                    return {'success': False, 'message': str(exc), 'action': action}
                return {'success': True, 'message': 'blocked in place', 'action': action}
            if not os.path.exists(path):
                self.store.emit(
                    module='response', event_type='manual_quarantine', severity='high',
                    title=f'File quarantined: {os.path.basename(path)}',
                    description='Quarantined through the EDR response API.',
                    file_path=path, action_taken='quarantined',
                )
                return {'success': True, 'message': 'quarantined', 'action': action}
            return {'success': False, 'message': 'file still exists after quarantine', 'action': action}
        if action == 'scan_path':
            return {'success': True, 'result': self.scan_path(params.get('path', '')), 'action': action}
        if action == 'verify_integrity':
            return {'success': True, 'result': self.verify_integrity(), 'action': action}
        return {'success': False, 'message': f'unknown action: {action}'}


_edr_manager = None
_manager_lock = threading.Lock()


def get_edr_manager():
    """Return the process-wide EDRManager singleton."""
    global _edr_manager
    if _edr_manager is None:
        with _manager_lock:
            if _edr_manager is None:
                _edr_manager = EDRManager()
    return _edr_manager
