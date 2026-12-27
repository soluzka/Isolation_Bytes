"""Thread-safe event and alert store with deduplication and attack-chain correlation."""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone

logger = logging.getLogger('edr.events')

SEVERITY_RANK = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
RANK_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}
ALERT_MIN_RANK = 2  # medium and above become alerts


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def normalize_severity(severity):
    sev = str(severity or 'medium').strip().lower()
    return sev if sev in SEVERITY_RANK else 'medium'


class EventStore:
    """Stores EDR telemetry, deduplicated alerts, and correlated attack chains."""

    def __init__(self, max_events=5000, max_alerts=1000, dedup_window=60.0):
        self.max_events = max_events
        self.max_alerts = max_alerts
        self.dedup_window = dedup_window
        self._lock = threading.RLock()
        self._events = deque(maxlen=max_events)
        self._alerts = deque(maxlen=max_alerts)
        self._alert_index = OrderedDict()  # dedup key -> alert dict
        self._listeners = []
        self._stats = Counter()
        self._started_at = time.time()

    # ------------------------------------------------------------------ emit
    def add_listener(self, callback):
        """Register a callback invoked with every new (non-duplicate) event."""
        if callable(callback) and callback not in self._listeners:
            with self._lock:
                self._listeners.append(callback)

    def emit(self, module, event_type, severity='medium', title=None, description='',
             details=None, pid=None, process_name=None, file_path=None,
             action_taken=None, tactics=None, techniques=None, dedup_key=None,
             incident_key=None):
        """Record an event. Returns the stored event dict.

        Medium-and-above events also create an alert. Identical alerts within
        the dedup window are merged (their ``count`` increases) so a single
        noisy condition cannot flood the dashboard or trigger repeated
        response actions.
        """
        sev = normalize_severity(severity)
        rank = SEVERITY_RANK[sev]
        now = time.time()
        event = {
            'id': uuid.uuid4().hex[:12],
            'timestamp': _now_iso(),
            'epoch': now,
            'module': module,
            'event_type': event_type,
            'severity': sev,
            'title': title or str(event_type).replace('_', ' ').title(),
            'description': description or '',
            'details': dict(details or {}),
            'pid': pid,
            'process_name': process_name,
            'file_path': file_path,
            'action_taken': action_taken,
            'tactics': list(tactics or []),
            'techniques': list(techniques or []),
            'incident_key': incident_key,
        }

        listeners = []
        with self._lock:
            self._stats['total_events'] += 1
            self._stats[f'sev_{sev}'] += 1
            self._stats[f'mod_{module}'] += 1
            self._stats[f'type_{event_type}'] += 1

            if rank >= ALERT_MIN_RANK:
                key = dedup_key or pid or file_path or process_name or title or event_type
                dedup = f'{module}|{event_type}|{key}'
                existing = self._alert_index.get(dedup)
                if existing is not None and (now - existing['_last_epoch']) < self.dedup_window:
                    existing['count'] += 1
                    existing['_last_epoch'] = now
                    existing['last_seen'] = event['timestamp']
                    self._stats['duplicate_events'] += 1
                    duplicate = dict(existing)
                    duplicate['details'] = dict(existing.get('details', {}))
                    duplicate['duplicate'] = True
                    return duplicate
                alert = dict(event)
                alert['count'] = 1
                alert['first_seen'] = event['timestamp']
                alert['last_seen'] = event['timestamp']
                alert['_last_epoch'] = now
                self._alert_index[dedup] = alert
                # Keep the index bounded and evict stale entries.
                while len(self._alert_index) > self.max_alerts:
                    self._alert_index.popitem(last=False)
                self._alerts.append(alert)
                self._stats['total_alerts'] += 1
                self._stats[f'alert_sev_{sev}'] += 1

            self._events.append(event)
            listeners = list(self._listeners)

        for callback in listeners:
            try:
                callback(dict(event))
            except Exception as exc:
                logger.debug('event listener failed: %s', exc)
        return event

    # ------------------------------------------------------------------ query
    @staticmethod
    def _public(record):
        item = {k: v for k, v in record.items() if not k.startswith('_')}
        if 'details' in item:
            item['details'] = dict(item['details'] or {})
        return item

    def _filter(self, records, module=None, severity=None, min_severity=None,
                event_type=None, search=None, limit=200):
        min_rank = 0
        if min_severity:
            min_rank = SEVERITY_RANK.get(normalize_severity(min_severity), 0)
        sev_rank = SEVERITY_RANK.get(normalize_severity(severity), None) if severity else None
        needle = search.lower() if search else None
        result = []
        for rec in reversed(records):
            if module and rec.get('module') != module:
                continue
            if severity and SEVERITY_RANK.get(rec.get('severity'), 0) != sev_rank:
                continue
            if min_rank and SEVERITY_RANK.get(rec.get('severity'), 0) < min_rank:
                continue
            if event_type and rec.get('event_type') != event_type:
                continue
            if needle:
                haystack = ' '.join([
                    str(rec.get('title', '')), str(rec.get('description', '')),
                    str(rec.get('process_name', '')), str(rec.get('file_path', '')),
                    str(rec.get('event_type', '')),
                ]).lower()
                if needle not in haystack:
                    continue
            result.append(self._public(rec))
            if limit and len(result) >= limit:
                break
        return result

    def get_events(self, limit=200, **filters):
        with self._lock:
            return self._filter(self._events, limit=limit, **filters)

    def get_alerts(self, limit=200, **filters):
        with self._lock:
            return self._filter(self._alerts, limit=limit, **filters)

    def clear_events(self):
        with self._lock:
            self._events.clear()

    def clear_alerts(self):
        with self._lock:
            self._alerts.clear()
            self._alert_index.clear()

    def stats(self):
        with self._lock:
            data = dict(self._stats)
        data['stored_events'] = len(self._events)
        data['stored_alerts'] = len(self._alerts)
        data['uptime_seconds'] = round(time.time() - self._started_at, 1)
        return data

    # ----------------------------------------------------------- correlation
    def get_attack_chains(self, limit=25, min_events=2):
        """Group related events into simple attack chains (one per process/incident)."""
        with self._lock:
            events = list(self._events)
        groups = OrderedDict()
        for ev in events:
            if ev.get('incident_key'):
                key = str(ev['incident_key'])
            elif ev.get('pid'):
                key = f"pid:{ev['pid']}"
            elif ev.get('process_name'):
                key = f"proc:{ev['process_name']}"
            elif ev.get('file_path'):
                key = f"file:{ev['file_path']}"
            else:
                key = f"module:{ev.get('module')}"
            groups.setdefault(key, []).append(ev)

        chains = []
        for key, items in groups.items():
            max_rank = max(SEVERITY_RANK.get(e.get('severity'), 0) for e in items)
            if len(items) < min_events and max_rank < SEVERITY_RANK['high']:
                continue
            items.sort(key=lambda e: e.get('epoch', 0))
            tactics = []
            techniques = []
            for e in items:
                for t in e.get('tactics') or []:
                    if t not in tactics:
                        tactics.append(t)
                for t in e.get('techniques') or []:
                    if t not in techniques:
                        techniques.append(t)
            chains.append({
                'chain_id': key,
                'event_count': len(items),
                'max_severity': RANK_SEVERITY.get(max_rank, 'info'),
                'first_seen': items[0].get('timestamp'),
                'last_seen': items[-1].get('timestamp'),
                'process_names': sorted({e.get('process_name') for e in items if e.get('process_name')}),
                'pids': sorted({e.get('pid') for e in items if e.get('pid') is not None}),
                'modules': sorted({e.get('module') for e in items if e.get('module')}),
                'tactics': tactics,
                'techniques': techniques,
                'events': [self._public(e) for e in items[-50:]],
            })
        chains.sort(key=lambda c: c.get('last_seen') or '', reverse=True)
        return chains[:limit]

    def snapshot(self, limit=100):
        return {
            'stats': self.stats(),
            'alerts': self.get_alerts(limit=limit),
            'events': self.get_events(limit=limit),
            'attack_chains': self.get_attack_chains(limit=25),
        }

    def export_json(self):
        return json.dumps(self.snapshot(limit=self.max_events), default=str, indent=2)
