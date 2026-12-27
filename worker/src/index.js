/**
 * Isolation Bytes cloud edge Worker (service: isolation-bytes).
 *
 * Compatible with the existing Isolation Bytes agents and the EDR engine:
 *   Agent API (X-Api-Key):
 *     POST /agent/register        POST /agent/heartbeat       POST /agent/report
 *     GET  /agent/quarantine-key  GET  /agent/update-check
 *   EDR / telemetry API (X-Api-Key or Authorization: Bearer <key>):
 *     POST /api/edr/ingest        GET  /api/edr/events         GET  /api/edr/alerts
 *     GET  /api/edr/agents        GET  /api/edr/status
 *     GET|POST /api/edr/commands
 *   Public:
 *     GET  /health, GET / (dashboard)
 *
 * Storage: optional Workers KV binding "EDR_KV" for durable state.
 * Without KV, state lives in isolate memory (short-lived, per location).
 * Any unmatched route can be proxied to ORIGIN_URL when that variable is set.
 */

const SERVICE_NAME = 'isolation-bytes';
const WORKER_VERSION = '1.0.0';

const MAX_EVENTS = 500;
const MAX_ALERTS = 200;
const MAX_COMMANDS = 50;
const MAX_FINDINGS_PER_REPORT = 500;
const EVENT_TTL = 60 * 60 * 24 * 7;   // 7 days
const ALERT_TTL = 60 * 60 * 24 * 30;  // 30 days
const COMMAND_TTL = 60 * 60 * 24;     // 24 hours

const SEVERITY_RISK = { critical: 95, high: 75, medium: 50, low: 20, info: 5 };

const ALLOWED_COMMANDS = new Set([
  'toggle_startup', 'scan_now', 'scan_file', 'list_quarantine',
  'restore_quarantine', 'delete_quarantine', 'delete_all_quarantine',
  'block_findings', 'quarantine_findings', 'unblock_findings',
  'add_folder', 'remove_folder', 'block_ip', 'unblock_ip',
  'edr_scan_now', 'edr_verify_integrity',
]);

const C2_PORTS = new Set([
  4444, 5555, 6666, 6667, 6668, 6669, 9001, 9030, 1337, 9999, 31337,
  12345, 23456, 9875, 10101, 1178, 1234, 27374,
]);

// ----------------------------------------------------------------- helpers
function corsHeaders() {
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type, x-api-key, authorization, x-license-key',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
  };
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...corsHeaders(),
      ...extraHeaders,
    },
  });
}

function nowIso() {
  return new Date().toISOString();
}

function cleanString(value, maxLength = 256) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maxLength);
}

function asNumber(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function bearerToken(request) {
  const header = request.headers.get('authorization') || '';
  if (header.toLowerCase().startsWith('bearer ')) {
    return header.slice(7).trim();
  }
  return '';
}

function suppliedKey(request) {
  return cleanString(request.headers.get('x-api-key') || bearerToken(request), 512);
}

function checkAuth(request, env) {
  const configured = (env && env.API_KEY) ? String(env.API_KEY) : '';
  if (!configured) {
    return { ok: false, status: 503, error: 'API_KEY is not configured on the Worker' };
  }
  const supplied = suppliedKey(request);
  if (!supplied || !timingSafeEqual(supplied, configured)) {
    return { ok: false, status: 401, error: 'unauthorized' };
  }
  return { ok: true };
}

// The dashboard read-only GET endpoints are public by default so the page
// loads without typing a key. Set PUBLIC_DASHBOARD="0" to require a key.
function publicDashboard(env) {
  const value = env && env.PUBLIC_DASHBOARD;
  if (value === undefined || value === null || value === '') return true;
  return !['0', 'false', 'no', 'off'].includes(String(value).trim().toLowerCase());
}

function isPrivateIp(ip) {
  const value = cleanString(ip, 64);
  if (!value) return true;
  return /^10\./.test(value) || /^192\.168\./.test(value) || /^172\.(1[6-9]|2\d|3[01])\./.test(value)
    || /^127\./.test(value) || /^169\.254\./.test(value) || value === '::1' || /^fe80:/i.test(value)
    || /^fc|^fd/i.test(value);
}

// ------------------------------------------------------------------ storage
// Shared per-isolate memory used when no EDR_KV binding is configured, so
// state survives across requests handled by the same isolate.
const sharedMemory = new Map();

function createStore(env) {
  const kv = (env && env.EDR_KV) ? env.EDR_KV : null;
  const memory = kv ? null : sharedMemory;
  return {
    durable: Boolean(kv),
    async get(key, fallback = null) {
      try {
        if (kv) {
          const raw = await kv.get(key);
          if (raw === null || raw === undefined) return fallback;
          try { return JSON.parse(raw); } catch (_e) { return fallback; }
        }
        const entry = memory.get(key);
        if (!entry) return fallback;
        if (entry.expiresAt && Date.now() > entry.expiresAt) {
          memory.delete(key);
          return fallback;
        }
        return entry.value;
      } catch (_err) {
        return fallback;
      }
    },
    async put(key, value, ttlSeconds) {
      try {
        if (kv) {
          const options = {};
          if (ttlSeconds) options.expirationTtl = Math.max(60, Math.floor(ttlSeconds));
          await kv.put(key, JSON.stringify(value), options);
        } else {
          memory.set(key, {
            value,
            expiresAt: ttlSeconds ? Date.now() + ttlSeconds * 1000 : 0,
          });
          if (memory.size > 1000) {
            const oldest = memory.keys().next().value;
            memory.delete(oldest);
          }
        }
        return true;
      } catch (err) {
        console.log('store put failed', key, err && err.message);
        return false;
      }
    },
    async listKeys(prefix) {
      try {
        if (kv) {
          const names = [];
          let cursor;
          for (let guard = 0; guard < 20; guard += 1) {
            const page = await kv.list({ prefix, cursor });
            for (const item of (page.keys || [])) names.push(item.name);
            if (page.list_complete || !page.cursor) break;
            cursor = page.cursor;
          }
          return names;
        }
        return Array.from(memory.keys()).filter((key) => key.startsWith(prefix));
      } catch (_err) {
        return [];
      }
    },
  };
}

async function appendBounded(store, key, items, max, ttlSeconds) {
  const existing = await store.get(key, []);
  const list = Array.isArray(existing) ? existing : [];
  const incoming = Array.isArray(items) ? items : [items];
  const next = incoming.concat(list).slice(0, max);
  await store.put(key, next, ttlSeconds);
  return next.length;
}

async function popCommands(store, deviceId) {
  const key = `commands:${deviceId}`;
  const pending = await store.get(key, []);
  const commands = Array.isArray(pending) ? pending : [];
  if (commands.length > 0) {
    await store.put(key, [], COMMAND_TTL);
  }
  return commands;
}

// ------------------------------------------------------------------- agents
function agentKey(deviceId) {
  return `agent:${deviceId}`;
}

async function loadAgents(store) {
  const keys = await store.listKeys('agent:');
  const agents = [];
  for (const key of keys.slice(0, 500)) {
    const record = await store.get(key, null);
    if (record && typeof record === 'object') agents.push(record);
  }
  agents.sort((a, b) => String(b.last_seen || '').localeCompare(String(a.last_seen || '')));
  return agents;
}

function summarizeAgent(agent) {
  const copy = { ...agent };
  copy.process_count = Array.isArray(agent.processes) ? agent.processes.length : asNumber(agent.process_count, 0);
  copy.connection_count = Array.isArray(agent.network_connections)
    ? agent.network_connections.length : asNumber(agent.connection_count, 0);
  delete copy.processes;
  delete copy.network_connections;
  delete copy.network_devices;
  return copy;
}

function classifyFinding(finding, deviceId, hostname, timestamp) {
  const item = (finding && typeof finding === 'object') ? { ...finding } : { value: String(finding) };
  const severity = cleanString(item.severity || item.risk || 'low', 16).toLowerCase() || 'low';
  let threatType = cleanString(item.threat_type || '', 40).toLowerCase();
  const blob = [
    item.reason, item.description, item.path, item.file, item.rule,
    Array.isArray(item.tags) ? item.tags.join(' ') : '',
  ].join(' ').toLowerCase();
  if (!threatType || threatType === 'unknown') {
    if (/ransom|lockbit|cerber|wannacry/.test(blob)) threatType = 'ransomware';
    else if (/persist|startup|autorun/.test(blob)) threatType = 'persistence';
    else if (/keylog/.test(blob)) threatType = 'keylogger';
    else if (/trojan|backdoor/.test(blob)) threatType = 'trojan';
    else if (/rootkit|kernel/.test(blob)) threatType = 'rootkit';
    else if (/adware|\bpup\b/.test(blob)) threatType = 'adware';
    else if (/spyware/.test(blob)) threatType = 'spyware';
    else if (/miner|crypto/.test(blob)) threatType = 'cryptominer';
    else if (/\bc2\b|command/.test(blob)) threatType = 'c2_beacon';
    else if (/yara/.test(blob)) threatType = 'yara_match';
    else if (item.ml_score) threatType = 'ml_suspicious';
    else threatType = 'unknown';
  }
  let risk = SEVERITY_RISK[severity] !== undefined ? SEVERITY_RISK[severity] : 25;
  if (['ransomware', 'rootkit', 'keylogger', 'persistence'].includes(threatType)) {
    risk = Math.max(risk, 90);
  }
  item.severity = severity;
  item.threat_type = threatType;
  item.risk_score = risk;
  item.device_id = deviceId;
  item.hostname = hostname;
  item.detected_at = item.detected_at || timestamp || nowIso();
  return item;
}

function normalizeEvent(raw, deviceId, hostname) {
  const event = (raw && typeof raw === 'object') ? { ...raw } : { title: String(raw) };
  const severity = cleanString(event.severity || 'medium', 16).toLowerCase() || 'medium';
  const module = cleanString(event.module || 'agent', 40) || 'agent';
  return {
    id: cleanString(event.id || '', 64) || `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`,
    timestamp: event.timestamp || nowIso(),
    module,
    event_type: cleanString(event.event_type || event.type || 'event', 80) || 'event',
    severity: ['info', 'low', 'medium', 'high', 'critical'].includes(severity) ? severity : 'medium',
    title: cleanString(event.title || event.name || event.event_type || 'Event', 200) || 'Event',
    description: cleanString(event.description || event.message || '', 1000),
    details: (event.details && typeof event.details === 'object') ? event.details : {},
    pid: event.pid !== undefined ? event.pid : null,
    process_name: cleanString(event.process_name || '', 200) || null,
    file_path: cleanString(event.file_path || '', 500) || null,
    action_taken: cleanString(event.action_taken || '', 120) || null,
    tactics: Array.isArray(event.tactics) ? event.tactics.slice(0, 10) : [],
    techniques: Array.isArray(event.techniques) ? event.techniques.slice(0, 10) : [],
    device_id: cleanString(event.device_id || deviceId || '', 120) || null,
    hostname: cleanString(event.hostname || hostname || '', 200) || null,
  };
}

async function ensureAgent(store, deviceId, hostname, source) {
  let agent = await store.get(agentKey(deviceId), null);
  if (!agent || typeof agent !== 'object') {
    agent = {
      device_id: deviceId,
      hostname: hostname || deviceId,
      registered_at: nowIso(),
      source: source || 'api',
      findings_count: 0,
      threats_blocked: 0,
      files_scanned: 0,
      quarantined_count: 0,
      total_findings: 0,
      total_ransomware: 0,
      total_persistence: 0,
      total_yara: 0,
      total_ml: 0,
    };
  }
  agent.last_seen = nowIso();
  agent.status = 'online';
  return agent;
}

// ----------------------------------------------------------------- handlers
async function handleRegister(request, env, store) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const data = await readJson(request);
  const deviceId = cleanString(data.device_id, 120);
  if (!deviceId) return json({ error: 'device_id required' }, 400);
  const hostname = cleanString(data.hostname, 200);
  const existing = await store.get(agentKey(deviceId), null) || {};
  const agent = {
    device_id: deviceId,
    hostname: hostname || existing.hostname || deviceId,
    os: cleanString(data.os, 120),
    os_version: cleanString(data.os_version, 120),
    arch: cleanString(data.arch, 60),
    cpu: cleanString(data.cpu, 200),
    ram_mb: asNumber(data.ram_mb, 0),
    ip: cleanString(data.ip, 64),
    mac: cleanString(data.mac, 64),
    agent_version: cleanString(data.agent_version, 60),
    registered_at: nowIso(),
    last_seen: nowIso(),
    status: 'online',
    last_scan: existing.last_scan || null,
    last_report: existing.last_report || null,
    findings_count: asNumber(existing.findings_count, 0),
    threats_blocked: asNumber(existing.threats_blocked, 0),
    files_scanned: asNumber(existing.files_scanned, 0),
    quarantined_count: asNumber(existing.quarantined_count, 0),
    total_findings: asNumber(existing.total_findings, 0),
    total_ransomware: asNumber(existing.total_ransomware, 0),
    total_persistence: asNumber(existing.total_persistence, 0),
    total_yara: asNumber(existing.total_yara, 0),
    total_ml: asNumber(existing.total_ml, 0),
    processes: Array.isArray(existing.processes) ? existing.processes : [],
    network_connections: Array.isArray(existing.network_connections) ? existing.network_connections : [],
    blocked_files: Array.isArray(existing.blocked_files) ? existing.blocked_files : [],
  };
  await store.put(agentKey(deviceId), agent);
  await store.put(`commands:${deviceId}`, existing.commands || [], COMMAND_TTL);
  return json({ ok: true, device_id: deviceId, timestamp: nowIso() });
}

async function handleHeartbeat(request, env, store) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const data = await readJson(request);
  const deviceId = cleanString(data.device_id, 120);
  if (!deviceId) return json({ error: 'device_id required' }, 400);
  const agent = await store.get(agentKey(deviceId), null);
  if (!agent) return json({ error: 'unknown device' }, 404);

  const numericFields = [
    'cpu_usage', 'mem_usage', 'disk_usage', 'files_scanned', 'threats_blocked',
    'quarantined_count', 'flagged_count', 'watched_count', 'findings_count',
    'total_findings', 'total_ransomware', 'total_persistence', 'total_yara', 'total_ml',
  ];
  for (const field of numericFields) {
    if (data[field] !== undefined) agent[field] = asNumber(data[field], asNumber(agent[field], 0));
  }
  const stringFields = ['uptime', 'last_report_error', 'agent_version', 'ip', 'mac', 'scan_status'];
  for (const field of stringFields) {
    if (data[field] !== undefined) agent[field] = cleanString(data[field], 200);
  }
  const boolFields = ['startup_enabled', 'last_report_ok'];
  for (const field of boolFields) {
    if (data[field] !== undefined) agent[field] = Boolean(data[field]);
  }
  const arrayFields = [
    'processes', 'network_connections', 'network_devices', 'flagged_connections',
    'watched_connections', 'quarantine_files', 'scan_dirs', 'blocked_files', 'unblocked_files',
  ];
  const MAX_ARRAY = 500;
  for (const field of arrayFields) {
    if (Array.isArray(data[field])) agent[field] = data[field].slice(0, MAX_ARRAY);
  }
  if (data.dir_file_counts && typeof data.dir_file_counts === 'object') {
    agent.dir_file_counts = data.dir_file_counts;
  }
  agent.last_seen = nowIso();
  agent.status = 'online';

  // Auto-queue block_ip for flagged or C2 connections (same behavior as cloud server).
  const autoBlock = String((env && env.AUTO_BLOCK) || '1') !== '0';
  const conns = Array.isArray(data.network_connections) ? data.network_connections : [];
  let newlyBlocked = 0;
  if (autoBlock && conns.length > 0) {
    const queued = await store.get(`commands:${deviceId}`, []);
    const queue = Array.isArray(queued) ? queued : [];
    const blockedSet = new Set(queue.filter((c) => c && c.action === 'block_ip').map((c) => c.ip));
    for (const conn of conns.slice(0, 500)) {
      if (!conn || typeof conn !== 'object') continue;
      const remoteIp = cleanString(conn.remote_ip, 64);
      const remotePort = asNumber(conn.remote_port, 0);
      const proc = cleanString(conn.process, 120).toLowerCase();
      const flag = cleanString(conn.flag || 'clean', 20).toLowerCase();
      if (!remoteIp || remoteIp === '-' || isPrivateIp(remoteIp) || blockedSet.has(remoteIp)) continue;
      let reason = '';
      if (flag === 'flagged' || flag === 'suspicious') reason = 'agent flagged connection';
      else if (C2_PORTS.has(remotePort)) reason = `C2 port ${remotePort}`;
      if (reason) {
        blockedSet.add(remoteIp);
        queue.push({ action: 'block_ip', ip: remoteIp, reason: `Auto-blocked: ${reason}` });
        newlyBlocked += 1;
      }
    }
    if (newlyBlocked > 0) {
      await store.put(`commands:${deviceId}`, queue.slice(-MAX_COMMANDS), COMMAND_TTL);
    }
  }

  await store.put(agentKey(deviceId), agent);
  const commands = await popCommands(store, deviceId);
  return json({ commands, ok: true, timestamp: nowIso() });
}

async function handleReport(request, env, store) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const data = await readJson(request);
  const deviceId = cleanString(data.device_id, 120);
  if (!deviceId) return json({ error: 'device_id required' }, 400);
  const agent = await store.get(agentKey(deviceId), null);
  if (!agent) return json({ error: 'unknown device' }, 404);

  const timestamp = data.timestamp || nowIso();
  const reportType = cleanString(data.type || 'scan', 60) || 'scan';
  const hostname = agent.hostname || deviceId;

  if (reportType === 'quarantine_list' && Array.isArray(data.quarantine_files)) {
    agent.quarantine_files = data.quarantine_files.slice(0, 500);
    agent.quarantined_count = asNumber(data.quarantined_count, agent.quarantined_count || 0);
  }

  const rawFindings = Array.isArray(data.findings) ? data.findings
    : (Array.isArray(data.results) ? data.results : []);
  const findings = rawFindings.slice(0, MAX_FINDINGS_PER_REPORT)
    .map((item) => classifyFinding(item, deviceId, hostname, timestamp));

  if (findings.length > 0) {
    const events = findings.map((finding) => ({
      id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`,
      timestamp: finding.detected_at,
      module: 'agent',
      event_type: 'scan.finding',
      severity: ['info', 'low', 'medium', 'high', 'critical'].includes(finding.severity)
        ? finding.severity : 'medium',
      title: cleanString(finding.reason || finding.rule || finding.path || 'Threat found', 200),
      description: cleanString(finding.description || finding.reason || '', 1000),
      details: {
        threat_type: finding.threat_type,
        risk_score: finding.risk_score,
        rule: finding.rule || null,
        path: finding.path || finding.file || null,
        hash: finding.hash || null,
      },
      file_path: cleanString(finding.path || finding.file || '', 500) || null,
      action_taken: cleanString(finding.action_taken || finding.action || 'detected', 120) || null,
      tactics: Array.isArray(finding.tactics) ? finding.tactics.slice(0, 10) : [],
      techniques: Array.isArray(finding.techniques) ? finding.techniques.slice(0, 10) : [],
      device_id: deviceId,
      hostname,
    }));
    await appendBounded(store, 'edr:events', events, MAX_EVENTS, EVENT_TTL);
    const alertEvents = events.filter((ev) => ev.severity === 'high' || ev.severity === 'critical');
    if (alertEvents.length > 0) {
      const alerts = alertEvents.map((ev) => ({
        ...ev,
        count: 1,
        first_seen: ev.timestamp,
        last_seen: ev.timestamp,
      }));
      await appendBounded(store, 'edr:alerts', alerts, MAX_ALERTS, ALERT_TTL);
    }
  }

  agent.findings_count = asNumber(agent.findings_count, 0) + findings.length;
  agent.total_findings = asNumber(agent.total_findings, 0) + findings.length;
  if (data.files_scanned !== undefined) agent.files_scanned = asNumber(data.files_scanned, agent.files_scanned || 0);
  if (data.quarantined_count !== undefined) agent.quarantined_count = asNumber(data.quarantined_count, 0);
  if (data.threats_blocked !== undefined) agent.threats_blocked = asNumber(data.threats_blocked, 0);
  for (const finding of findings) {
    if (finding.threat_type === 'ransomware') agent.total_ransomware = asNumber(agent.total_ransomware, 0) + 1;
    else if (finding.threat_type === 'persistence') agent.total_persistence = asNumber(agent.total_persistence, 0) + 1;
    else if (finding.threat_type === 'ml_suspicious') agent.total_ml = asNumber(agent.total_ml, 0) + 1;
    else if (finding.threat_type === 'yara_match') agent.total_yara = asNumber(agent.total_yara, 0) + 1;
  }
  agent.last_report = {
    type: reportType,
    timestamp,
    finding_count: findings.length,
    files_scanned: asNumber(data.files_scanned, 0),
  };
  if (reportType !== 'heartbeat_scan' || findings.length > 0) agent.last_scan = timestamp;
  agent.last_seen = nowIso();
  agent.status = 'online';
  await store.put(agentKey(deviceId), agent);
  return json({ ok: true, finding_count: findings.length, timestamp: nowIso() });
}

async function handleQuarantineKey(request, env) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const key = (env && env.QUARANTINE_AES_KEY) ? String(env.QUARANTINE_AES_KEY) : '';
  if (!key) return json({ error: 'QUARANTINE_AES_KEY is not configured on the Worker' }, 404);
  return json({ quarantine_aes_key: key });
}

async function handleUpdateCheck(request, env) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const version = (env && env.AGENT_VERSION) ? String(env.AGENT_VERSION) : '';
  return json({
    update_available: false,
    latest_version: version,
    version,
    download_url: '',
    url: '',
    sha256: '',
    checked_at: nowIso(),
  });
}

async function handleEdrIngest(request, env, store) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const data = await readJson(request);
  let rawEvents;
  let deviceId = cleanString(data.device_id, 120);
  let hostname = cleanString(data.hostname, 200);
  if (Array.isArray(data)) rawEvents = data;
  else if (Array.isArray(data.events)) rawEvents = data.events;
  else if (data.event && typeof data.event === 'object') rawEvents = [data.event];
  else if (data.event_type || data.title) rawEvents = [data];
  else rawEvents = [];
  if (rawEvents.length === 0) return json({ success: false, error: 'events array is required' }, 400);
  if (rawEvents.length > 200) rawEvents = rawEvents.slice(0, 200);

  if (deviceId) {
    const agent = await ensureAgent(store, deviceId, hostname, 'edr');
    agent.last_edr_event = nowIso();
    await store.put(agentKey(deviceId), agent);
  }
  const events = rawEvents.map((raw) => normalizeEvent(raw, deviceId, hostname));
  await appendBounded(store, 'edr:events', events, MAX_EVENTS, EVENT_TTL);
  const alerts = events.filter((ev) => ev.severity === 'high' || ev.severity === 'critical')
    .map((ev) => ({ ...ev, count: 1, first_seen: ev.timestamp, last_seen: ev.timestamp }));
  if (alerts.length > 0) {
    await appendBounded(store, 'edr:alerts', alerts, MAX_ALERTS, ALERT_TTL);
  }
  return json({
    success: true,
    accepted: events.length,
    alerts: alerts.length,
    storage: store.durable ? 'kv' : 'memory',
    timestamp: nowIso(),
  });
}

async function listRecords(store, key, url) {
  const existing = await store.get(key, []);
  let items = Array.isArray(existing) ? existing.slice() : [];
  const severity = cleanString(url.searchParams.get('severity'), 16).toLowerCase();
  const moduleFilter = cleanString(url.searchParams.get('module'), 40);
  const deviceFilter = cleanString(url.searchParams.get('device_id'), 120);
  const search = cleanString(url.searchParams.get('search'), 200).toLowerCase();
  const limitRaw = asNumber(url.searchParams.get('limit'), 100);
  const limit = Math.min(Math.max(Math.floor(limitRaw), 1), 500);
  if (severity) items = items.filter((item) => String(item.severity || '').toLowerCase() === severity);
  if (moduleFilter) items = items.filter((item) => item.module === moduleFilter);
  if (deviceFilter) items = items.filter((item) => item.device_id === deviceFilter);
  if (search) {
    items = items.filter((item) => [
      item.title, item.description, item.event_type, item.module,
      item.process_name, item.file_path, item.hostname,
    ].join(' ').toLowerCase().includes(search));
  }
  return items.slice(0, limit);
}

async function handleEdrEvents(request, env, store, url) {
  if (!publicDashboard(env)) {
    const auth = checkAuth(request, env);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
  }
  const events = await listRecords(store, 'edr:events', url);
  return json({
    success: true, count: events.length, events,
    storage: store.durable ? 'kv' : 'memory',
  });
}

async function handleEdrAlerts(request, env, store, url) {
  if (!publicDashboard(env)) {
    const auth = checkAuth(request, env);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
  }
  const alerts = await listRecords(store, 'edr:alerts', url);
  return json({
    success: true, count: alerts.length, alerts,
    storage: store.durable ? 'kv' : 'memory',
  });
}

async function handleEdrAgents(request, env, store) {
  if (!publicDashboard(env)) {
    const auth = checkAuth(request, env);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
  }
  const agents = await loadAgents(store);
  const now = Date.now();
  const summarized = agents.map((agent) => {
    const item = summarizeAgent(agent);
    const lastSeen = Date.parse(agent.last_seen || '');
    item.online = Number.isFinite(lastSeen) ? (now - lastSeen) < 120000 : false;
    return item;
  });
  return json({
    success: true,
    count: summarized.length,
    agents: summarized,
    storage: store.durable ? 'kv' : 'memory',
  });
}

async function handleEdrStatus(request, env, store) {
  if (!publicDashboard(env)) {
    const auth = checkAuth(request, env);
    if (!auth.ok) return json({ error: auth.error }, auth.status);
  }
  const agents = await loadAgents(store);
  const events = await store.get('edr:events', []);
  const alerts = await store.get('edr:alerts', []);
  const now = Date.now();
  const online = agents.filter((agent) => {
    const lastSeen = Date.parse(agent.last_seen || '');
    return Number.isFinite(lastSeen) && (now - lastSeen) < 120000;
  }).length;
  const criticalAlerts = (Array.isArray(alerts) ? alerts : [])
    .filter((alert) => alert.severity === 'critical').length;
  return json({
    success: true,
    status: {
      service: SERVICE_NAME,
      version: WORKER_VERSION,
      running: true,
      timestamp: nowIso(),
      storage: store.durable ? 'kv' : 'memory',
      origin_proxy: Boolean(env && env.ORIGIN_URL),
      agents_total: agents.length,
      agents_online: online,
      events_total: Array.isArray(events) ? events.length : 0,
      alerts_total: Array.isArray(alerts) ? alerts.length : 0,
      critical_alerts: criticalAlerts,
      features: {
        on_access: true,
        fileless: true,
        threat_control: true,
        anti_exploit: true,
        anti_tamper: true,
      },
    },
  });
}

async function handleEdrCommands(request, env, store, url) {
  const auth = checkAuth(request, env);
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  if (request.method === 'GET') {
    const deviceId = cleanString(url.searchParams.get('device_id'), 120);
    if (!deviceId) return json({ success: false, error: 'device_id required' }, 400);
    const pending = await store.get(`commands:${deviceId}`, []);
    return json({ success: true, device_id: deviceId, commands: Array.isArray(pending) ? pending : [] });
  }
  const data = await readJson(request);
  const deviceId = cleanString(data.device_id, 120);
  if (!deviceId) return json({ success: false, error: 'device_id required' }, 400);
  let command = data.command;
  if (typeof command === 'string') command = { action: command };
  if (!command || typeof command !== 'object' || !command.action) {
    return json({ success: false, error: 'command.action is required' }, 400);
  }
  const action = cleanString(command.action, 60);
  if (!ALLOWED_COMMANDS.has(action)) {
    return json({ success: false, error: `unsupported command action: ${action}` }, 400);
  }
  const agent = await store.get(agentKey(deviceId), null);
  if (!agent) return json({ success: false, error: 'unknown device' }, 404);
  const sanitized = { ...command, action, queued_at: nowIso() };
  const pending = await store.get(`commands:${deviceId}`, []);
  const queue = Array.isArray(pending) ? pending : [];
  queue.push(sanitized);
  await store.put(`commands:${deviceId}`, queue.slice(-MAX_COMMANDS), COMMAND_TTL);
  return json({ success: true, device_id: deviceId, queued: true, commands: queue.length });
}

async function readJson(request) {
  try {
    const data = await request.json();
    return (data && typeof data === 'object') ? data : {};
  } catch (_err) {
    return {};
  }
}

// ---------------------------------------------------------------- dashboard
function dashboardHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Isolation Bytes — Cloud Worker</title>
<style>
  body { margin: 0; padding: 2em; font-family: Inter, Arial, sans-serif; background: #0e1726; color: #e6edf7; }
  h1 { margin: 0 0 0.2em; }
  .sub { color: #9fb0c8; margin-top: 0; }
  .bar { display: flex; flex-wrap: wrap; gap: 0.6em; margin: 1em 0; align-items: center; }
  input, select { background: #0e1726; color: #e6edf7; border: 1px solid #2c446c; border-radius: 6px; padding: 0.5em 0.7em; }
  input[type=password] { min-width: 300px; }
  button { background: #1f6feb; color: #fff; border: none; border-radius: 6px; padding: 0.55em 1em; cursor: pointer; }
  button.secondary { background: #33435c; }
  button:hover { filter: brightness(1.12); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 0.8em; margin: 1em 0; }
  .card { background: #16233a; border: 1px solid #24385a; border-radius: 10px; padding: 0.9em 1em; }
  .card .num { font-size: 1.6em; font-weight: 700; }
  .meta { color: #9fb0c8; font-size: 0.82em; }
  .panel { background: #16233a; border: 1px solid #24385a; border-radius: 10px; padding: 1em; margin-top: 1em; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86em; margin-top: 0.5em; }
  th, td { text-align: left; padding: 0.45em 0.5em; border-bottom: 1px solid #24385a; vertical-align: top; }
  th { color: #9fb0c8; }
  .sev-critical { color: #ff6b6b; font-weight: 700; }
  .sev-high { color: #ffb454; font-weight: 700; }
  .sev-medium { color: #ffe066; }
  .sev-low, .sev-info { color: #9fb0c8; }
  .on { color: #7ee2a8; }
  .off { color: #ff9c9c; }
  #msg { min-height: 1.2em; color: #7ee2a8; margin: 0.4em 0; }
  code { background: #0b1321; padding: 0.1em 0.35em; border-radius: 4px; }
</style>
</head>
<body>
<h1>Isolation Bytes — Cloud Worker</h1>
<p class="sub">Service <code>isolation-bytes</code> · Agents, EDR telemetry, alerts, and events (read-only)</p>

<div class="bar">
  <button class="secondary" onclick="refresh()">Refresh</button>
  <span class="meta">Read-only view. Sending commands and receiving agent data still needs the X-Api-Key header.</span>
</div>
<div id="msg"></div>

<div class="grid" id="stats"></div>

<div class="panel">
  <strong>Agents</strong>
  <table>
    <thead><tr><th>Device</th><th>Hostname</th><th>OS</th><th>Status</th><th>Last seen</th><th>Directories</th><th>Monitored files</th><th>Scanned</th><th>Threats</th></tr></thead>
    <tbody id="agents"><tr><td colspan="9" class="meta">Loading agents...</td></tr></tbody>
  </table>
</div>

<div class="panel">
  <strong>Monitored directories</strong>
  <table>
    <thead><tr><th>Device</th><th>Path</th><th>Files</th><th>Subdirectories</th></tr></thead>
    <tbody id="directories"><tr><td colspan="4" class="meta">Loading directories...</td></tr></tbody>
  </table>
</div>

<div class="panel">
  <strong>Alerts</strong>
  <table>
    <thead><tr><th>Time</th><th>Severity</th><th>Module</th><th>Title</th><th>Device</th><th>Action</th></tr></thead>
    <tbody id="alerts"><tr><td colspan="6" class="meta">Loading alerts...</td></tr></tbody>
  </table>
</div>

<div class="panel">
  <strong>Recent events</strong>
  <table>
    <thead><tr><th>Time</th><th>Severity</th><th>Module</th><th>Event</th><th>Device</th><th>MITRE</th></tr></thead>
    <tbody id="events"><tr><td colspan="6" class="meta">Loading events...</td></tr></tbody>
  </table>
</div>

<script>
function esc(v) {
  if (v === null || v === undefined) return '';
  return String(v).replace(/[&<>"']/g, function (c) {
    return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c];
  });
}
function t(ts) {
  if (!ts) return '';
  try { return new Date(ts).toLocaleString(); } catch (e) { return String(ts); }
}
function msg(text, isError) {
  var el = document.getElementById('msg');
  el.textContent = text || '';
  el.style.color = isError ? '#ff9c9c' : '#7ee2a8';
}
async function api(path, options) {
  var opts = Object.assign({ cache: 'no-store' }, options || {});
  opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  var res = await fetch(path, opts);
  var data = await res.json().catch(function () { return {}; });
  if (!res.ok || data.success === false) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}
async function refresh() {
  try {
    var results = await Promise.all([
      api('/api/edr/status'),
      api('/api/edr/agents'),
      api('/api/edr/alerts?limit=100'),
      api('/api/edr/events?limit=100'),
      api('/api/edr/directories')
    ]);
    var status = results[0].status || {};
    document.getElementById('stats').innerHTML = [
      ['Agents', (status.agents_online || 0) + ' / ' + (status.agents_total || 0)],
      ['Directories', status.directories_total || 0],
      ['Monitored files', status.files_monitored || 0],
      ['Events', status.events_total || 0],
      ['Alerts', status.alerts_total || 0],
      ['Critical alerts', status.critical_alerts || 0],
      ['Storage', status.storage || 'memory'],
      ['Origin proxy', status.origin_proxy ? 'enabled' : 'off']
    ].map(function (pair) {
      return '<div class="card"><div class="num">' + esc(pair[1]) + '</div><div class="meta">' + esc(pair[0]) + '</div></div>';
    }).join('');
    renderAgents(results[1].agents || []);
    renderAlerts(results[2].alerts || []);
    renderEvents(results[3].events || []);
    renderDirectories(results[4].directories || []);
    msg('Updated ' + new Date().toLocaleTimeString(), false);
  } catch (err) {
    msg('Load failed: ' + err.message, true);
  }
}
function renderAgents(agents) {
  document.getElementById('agents').innerHTML = agents.map(function (a) {
    return '<tr><td><code>' + esc(a.device_id) + '</code></td><td>' + esc(a.hostname) + '</td><td>' + esc(a.os || '') + '</td>' +
      '<td class="' + (a.online ? 'on' : 'off') + '">' + (a.online ? 'online' : 'offline') + '</td>' +
      '<td>' + esc(t(a.last_seen)) + '</td><td>' + esc(a.monitored_directories || 0) + '</td><td>' + esc(a.monitored_files || 0) + '</td>' +
      '<td>' + esc(a.files_scanned || 0) + '</td><td>' + esc(a.threats_blocked || 0) + '</td>';
  }).join('') || '<tr><td colspan="9" class="meta">No agents registered yet.</td></tr>';
}
function renderDirectories(dirs) {
  document.getElementById('directories').innerHTML = dirs.map(function (d) {
    return '<tr><td>' + esc(d.hostname || d.device_id || '') + '</td><td><code>' + esc(d.path) + '</code></td>' +
      '<td>' + esc(d.files || 0) + '</td><td>' + esc(d.subdirs || 0) + '</td></tr>';
  }).join('') || '<tr><td colspan="4" class="meta">No monitored directories.</td></tr>';
}
function renderAlerts(alerts) {
  document.getElementById('alerts').innerHTML = alerts.map(function (a) {
    return '<tr><td>' + esc(t(a.timestamp)) + '</td><td class="sev-' + esc(a.severity) + '">' + esc(String(a.severity || '').toUpperCase()) + '</td>' +
      '<td>' + esc(a.module) + '</td><td>' + esc(a.title) + '</td><td>' + esc(a.hostname || a.device_id || '') + '</td>' +
      '<td>' + esc(a.action_taken || '') + '</td></tr>';
  }).join('') || '<tr><td colspan="6" class="meta">No alerts.</td></tr>';
}
function renderEvents(events) {
  document.getElementById('events').innerHTML = events.map(function (e) {
    return '<tr><td>' + esc(t(e.timestamp)) + '</td><td class="sev-' + esc(e.severity) + '">' + esc(String(e.severity || '').toUpperCase()) + '</td>' +
      '<td>' + esc(e.module) + '</td><td>' + esc(e.title) + '<div class="meta">' + esc(e.event_type || '') + '</div></td>' +
      '<td>' + esc(e.hostname || e.device_id || '') + '</td><td>' + esc((e.techniques || []).join(', ')) + '</td></tr>';
  }).join('') || '<tr><td colspan="6" class="meta">No events.</td></tr>';
}
refresh();
setInterval(refresh, 10000);
</script>
</body>
</html>`;
}

// ------------------------------------------------------------------- proxy
async function proxyToOrigin(request, env, url) {
  const originBase = cleanString((env && env.ORIGIN_URL) || '', 500).replace(/\/+$/, '');
  if (!originBase) return null;
  const target = originBase + url.pathname + url.search;
  const originHost = (() => { try { return new URL(originBase).host; } catch (e) { return ''; } })();
  const headers = new Headers(request.headers);
  headers.set('x-forwarded-host', url.host);
  headers.set('x-served-by', `${SERVICE_NAME}-worker`);
  const init = { method: request.method, headers, redirect: 'manual' };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    init.body = await request.arrayBuffer();
  }
  try {
    const upstream = await fetch(target, init);
    const responseHeaders = new Headers(upstream.headers);
    responseHeaders.set('x-served-by', `${SERVICE_NAME}-worker`);
    // Keep redirects on the public site instead of leaking the origin host.
    const location = responseHeaders.get('location');
    if (location) {
      for (const base of [originBase, originHost ? `https://${originHost}` : '', originHost ? `http://${originHost}` : '']) {
        if (base && location.startsWith(base)) {
          responseHeaders.set('location', location.slice(base.length) || '/');
          break;
        }
      }
    }
    return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
  } catch (err) {
    return json({ success: false, error: 'origin unavailable', message: String(err && err.message || err) }, 502);
  }
}

// ------------------------------------------------------------------ router
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, '') : '/';
    const method = request.method.toUpperCase();

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const store = createStore(env || {});
    // On the public site (isolation-bytes.com) the Flask app owns the site.
    // The EDR dashboard lives at /edr and EDR data lives under /api/edr/*.
    const onMainSite = !/(^|\.)workers\.dev$/i.test(url.hostname);
    const dashboardRoute = path === '/edr' || (path === '/' && !onMainSite);

    try {
      if (path === '/health' && method === 'GET') {
        return json({
          ok: true, service: SERVICE_NAME, version: WORKER_VERSION,
          storage: store.durable ? 'kv' : 'memory', timestamp: nowIso(),
        });
      }
      if (dashboardRoute && method === 'GET') {
        return new Response(dashboardHtml(), {
          status: 200,
          headers: {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store',
            'x-served-by': `${SERVICE_NAME}-worker`,
          },
        });
      }
      if (path === '/favicon.ico' && !onMainSite) {
        return new Response(null, { status: 204 });
      }

      // On the main site the read-only EDR views come from the Flask server,
      // so the Cloud EDR page shows the same agents and directories as the
      // main dashboard. Keep the Worker KV API for workers.dev and ingest.
      const originReadPaths = ['/api/edr/status', '/api/edr/agents', '/api/edr/events', '/api/edr/alerts', '/api/edr/directories'];
      if (onMainSite && method === 'GET' && originReadPaths.includes(path) && env && env.ORIGIN_URL) {
        const proxiedEdr = await proxyToOrigin(request, env, url);
        if (proxiedEdr) return proxiedEdr;
      }

      // EDR / telemetry API (worker keeps these on every host).
      if (path === '/api/edr/ingest' && method === 'POST') return handleEdrIngest(request, env, store);
      if (path === '/api/edr/events' && method === 'GET') return handleEdrEvents(request, env, store, url);
      if (path === '/api/edr/alerts' && method === 'GET') return handleEdrAlerts(request, env, store, url);
      if (path === '/api/edr/agents' && method === 'GET') return handleEdrAgents(request, env, store);
      if (path === '/api/edr/status' && method === 'GET') return handleEdrStatus(request, env, store);
      if (path === '/api/edr/commands' && (method === 'GET' || method === 'POST')) {
        return handleEdrCommands(request, env, store, url);
      }

      // Agent API — on the public site these belong to the Flask cloud app.
      if (!onMainSite) {
        if (path === '/agent/register' && method === 'POST') return handleRegister(request, env, store);
        if (path === '/agent/heartbeat' && method === 'POST') return handleHeartbeat(request, env, store);
        if (path === '/agent/report' && method === 'POST') return handleReport(request, env, store);
        if (path === '/agent/quarantine-key' && method === 'GET') return handleQuarantineKey(request, env);
        if (path === '/agent/update-check' && method === 'GET') return handleUpdateCheck(request, env);
        if (path === '/cloud/agent/report' && method === 'POST') return handleReport(request, env, store);
      }

      // Optional proxy for everything else (e.g. the existing Flask cloud server).
      if (env && env.ORIGIN_URL) {
        const proxied = await proxyToOrigin(request, env, url);
        if (proxied) return proxied;
      }
      return json({ success: false, error: 'not found', service: SERVICE_NAME, path }, 404);
    } catch (err) {
      console.log('worker error', err && err.stack || err);
      return json({
        success: false,
        error: 'internal error',
        message: String((err && err.message) || err),
      }, 500);
    }
  },
};
