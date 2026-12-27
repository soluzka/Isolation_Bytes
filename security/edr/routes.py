"""Flask endpoints for the EDR (ADR) protection engine."""
from __future__ import annotations

import logging
import os

from flask import Blueprint, jsonify, render_template, request

logger = logging.getLogger('edr.routes')


def register_edr_routes(app, require_auth=None):
    """Register /api/edr/* endpoints and the /edr dashboard page on a Flask app."""
    if require_auth is None:
        require_auth = os.environ.get('EDR_REQUIRE_AUTH', '0').strip().lower() in ('1', 'true', 'yes')

    bp = Blueprint('edr_engine', __name__)

    def _authorized():
        if not require_auth:
            return True
        try:
            from flask import session
            from flask_login import current_user
            if getattr(current_user, 'is_authenticated', False):
                return True
            if session.get('logged_in') or session.get('user_id') or session.get('authenticated'):
                return True
            api_key = request.headers.get('X-Api-Key', '')
            expected = os.environ.get('CLOUD_API_KEY', '')
            if api_key and expected and api_key == expected:
                return True
        except Exception:
            pass
        return False

    def _deny():
        return jsonify({'success': False, 'error': 'Authentication required'}), 401

    def _manager():
        from security.edr.manager import get_edr_manager
        return get_edr_manager()

    @bp.route('/api/edr/status', methods=['GET'])
    def edr_status():
        if not _authorized():
            return _deny()
        return jsonify({'success': True, 'status': _manager().status()})

    @bp.route('/api/edr/start', methods=['POST'])
    def edr_start():
        if not _authorized():
            return _deny()
        status = _manager().start()
        return jsonify({'success': True, 'status': status})

    @bp.route('/api/edr/stop', methods=['POST'])
    def edr_stop():
        if not _authorized():
            return _deny()
        status = _manager().stop()
        return jsonify({'success': True, 'status': status})

    @bp.route('/api/edr/features', methods=['GET'])
    def edr_features():
        if not _authorized():
            return _deny()
        status = _manager().status()
        return jsonify({'success': True, 'features': status.get('features', {})})

    @bp.route('/api/edr/features/<feature>', methods=['GET'])
    def edr_feature_status(feature):
        if not _authorized():
            return _deny()
        info = _manager().feature_status(feature)
        if info is None:
            return jsonify({'success': False, 'error': 'unknown feature'}), 404
        return jsonify({'success': True, 'feature': feature, 'status': info})

    @bp.route('/api/edr/features/<feature>/start', methods=['POST'])
    def edr_feature_start(feature):
        if not _authorized():
            return _deny()
        result = _manager().start_feature(feature)
        if not result.get('success') and 'unknown feature' in str(result.get('error', '')):
            return jsonify(result), 404
        return jsonify(result)

    @bp.route('/api/edr/features/<feature>/stop', methods=['POST'])
    def edr_feature_stop(feature):
        if not _authorized():
            return _deny()
        result = _manager().stop_feature(feature)
        if not result.get('success') and 'unknown feature' in str(result.get('error', '')):
            return jsonify(result), 404
        return jsonify(result), (200 if result.get('success') else 400)

    @bp.route('/api/edr/events', methods=['GET'])
    def edr_events():
        if not _authorized():
            return _deny()
        try:
            limit = min(max(int(request.args.get('limit', 200)), 1), 2000)
        except (TypeError, ValueError):
            limit = 200
        events = _manager().events(
            limit=limit,
            module=request.args.get('module') or None,
            severity=request.args.get('severity') or None,
            min_severity=request.args.get('min_severity') or None,
            event_type=request.args.get('event_type') or None,
            search=request.args.get('search') or None,
        )
        return jsonify({'success': True, 'count': len(events), 'events': events})

    @bp.route('/api/edr/alerts', methods=['GET'])
    def edr_alerts():
        if not _authorized():
            return _deny()
        try:
            limit = min(max(int(request.args.get('limit', 200)), 1), 2000)
        except (TypeError, ValueError):
            limit = 200
        alerts = _manager().alerts(
            limit=limit,
            module=request.args.get('module') or None,
            severity=request.args.get('severity') or None,
            min_severity=request.args.get('min_severity') or None,
            search=request.args.get('search') or None,
        )
        return jsonify({'success': True, 'count': len(alerts), 'alerts': alerts})

    @bp.route('/api/edr/alerts/clear', methods=['POST'])
    def edr_alerts_clear():
        if not _authorized():
            return _deny()
        return jsonify(_manager().clear_alerts())

    @bp.route('/api/edr/events/clear', methods=['POST'])
    def edr_events_clear():
        if not _authorized():
            return _deny()
        return jsonify(_manager().clear_events())

    @bp.route('/api/edr/attack-chains', methods=['GET'])
    def edr_attack_chains():
        if not _authorized():
            return _deny()
        try:
            limit = min(max(int(request.args.get('limit', 25)), 1), 200)
        except (TypeError, ValueError):
            limit = 25
        chains = _manager().attack_chains(limit=limit)
        return jsonify({'success': True, 'count': len(chains), 'chains': chains})

    @bp.route('/api/edr/scan', methods=['POST'])
    def edr_scan():
        if not _authorized():
            return _deny()
        data = request.get_json(silent=True) or {}
        path = data.get('path') or request.args.get('path')
        if not path:
            return jsonify({'success': False, 'error': 'path is required'}), 400
        result = _manager().scan_path(path)
        return jsonify({'success': True, 'result': result})

    @bp.route('/api/edr/scan-now', methods=['POST'])
    def edr_scan_now():
        if not _authorized():
            return _deny()
        return jsonify({'success': True, 'results': _manager().scan_now()})

    @bp.route('/api/edr/response', methods=['POST'])
    def edr_response():
        if not _authorized():
            return _deny()
        data = request.get_json(silent=True) or {}
        action = data.get('action')
        if not action:
            return jsonify({'success': False, 'error': 'action is required'}), 400
        params = {k: v for k, v in data.items() if k != 'action'}
        result = _manager().respond(action, **params)
        return jsonify(result), (200 if result.get('success') else 400)

    @bp.route('/api/edr/antiexploit/audit', methods=['GET', 'POST'])
    def edr_antiexploit_audit():
        if not _authorized():
            return _deny()
        return jsonify({'success': True, 'audit': _manager().audit_anti_exploit()})

    @bp.route('/api/edr/integrity/verify', methods=['POST'])
    def edr_integrity_verify():
        if not _authorized():
            return _deny()
        return jsonify({'success': True, 'result': _manager().verify_integrity()})

    @bp.route('/edr', methods=['GET'])
    def edr_dashboard():
        if not _authorized():
            return _deny()
        return render_template('edr.html')

    app.register_blueprint(bp)
    return bp
