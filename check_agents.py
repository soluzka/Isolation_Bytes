import sys, os, json
sys.path.insert(0, '/opt/antivirus-server')
from cloud.cloud_server import _get_agents
agents = _get_agents()
for device_id, a in agents.items():
    host = a.get('hostname', '?')
    qcount = a.get('quarantined_count', 0)
    qfiles = a.get('quarantine_files', []) or []
    blocked = a.get('blocked_files', []) or []
    unblocked = a.get('unblocked_files', []) or []
    pending = []
    from cloud.cloud_server import commands
    pending = commands.get(device_id, [])
    print(f"{host}: quarantined={qcount}, qfiles={len(qfiles)}, blocked={len(blocked)}, unblocked={len(unblocked)}, pending_cmds={len(pending)}")
    for c in pending[:3]:
        print(f"  pending: {c.get('action')} findings={len(c.get('findings',[]))}")
