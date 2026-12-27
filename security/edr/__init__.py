"""Isolation Bytes EDR (ADR) engine.

Advanced Endpoint Detection and Response with:
- On-access (real-time) anti-malware protection
- Fileless attack detection
- Advanced Threat Control (behavioral monitoring and response)
- Anti-exploit protection
- Anti-tampering self-protection
"""
from security.edr.event_store import EventStore
from security.edr.manager import EDRManager, EDR_VERSION, FEATURES, get_edr_manager

__all__ = [
    'EventStore', 'EDRManager', 'EDR_VERSION', 'FEATURES', 'get_edr_manager',
]
