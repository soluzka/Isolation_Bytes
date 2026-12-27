# Isolation Bytes Cloudflare Worker

Edge API for Isolation Bytes agents, the EDR engine, and a small cloud dashboard.
It targets the existing Cloudflare Worker service named `isolation-bytes`.

## What it does

- Agent API (same paths as the Flask cloud server; handled by the Worker only on the `*.workers.dev` address, because on `isolation-bytes.com` these paths are proxied to Flask):
  - `POST /agent/register`
  - `POST /agent/heartbeat` (returns queued commands, auto-queues `block_ip` for flagged or C2 connections)
  - `POST /agent/report` (stores findings as events and alerts)
  - `GET /agent/quarantine-key` (requires `QUARANTINE_AES_KEY` secret)
  - `GET /agent/update-check`
- EDR API:
  - `POST /api/edr/ingest` — send one event or a batch (`{"device_id": "...", "events": [...]}`)
  - `GET /api/edr/events` — filters: `limit`, `severity`, `module`, `device_id`, `search` (read-only, public by default)
  - `GET /api/edr/alerts` — same filters (read-only, public by default)
  - `GET /api/edr/agents` (read-only, public by default)
  - `GET /api/edr/status` (read-only, public by default)
  - `GET /api/edr/commands?device_id=...` (needs API key)
  - `POST /api/edr/commands` — queue a command (`{"device_id": "...", "command": {"action": "scan_now"}}`) (needs API key)
- Public:
  - `GET /health`
  - `GET /` on the `*.workers.dev` address — EDR dashboard. It loads agents, alerts, and events automatically (read-only, no API key prompt).
  - `GET /edr` on `isolation-bytes.com` — the same EDR dashboard, because `/` on the main site is the Flask login page.
- Origin proxy: any route not listed above is proxied to `ORIGIN_URL` when that variable is set. On `isolation-bytes.com` this includes `/`, `/login`, `/dashboard`, `/yara-scanner`, `/yara_scanner.html`, static files, downloads, `/api/user/login`, and `/agent/*`. The site currently depends on the local Flask server and the quick tunnel process on the PC; the value in `wrangler.toml` is a quick tunnel URL that changes when the tunnel restarts.

## Authentication

- All `/agent/*` (on `workers.dev`), `POST /api/edr/ingest`, and `/api/edr/commands` routes require the `X-Api-Key` header (or `Authorization: Bearer <key>`) to match the Worker secret `API_KEY`. Set `API_KEY` to the same value as `CLOUD_API_KEY` in `.env`. Agents that point at `https://isolation-bytes.com` use that same `.env` key for the Flask agent API.
- The dashboard data routes (`GET /api/edr/status`, `/agents`, `/alerts`, `/events`) are public and read-only by default so the page needs no key. Set `PUBLIC_DASHBOARD = "0"` in `wrangler.toml` to require the key for them too.
- This Worker dashboard has no login page. The login page at `isolation-bytes.com` is part of the Flask cloud server, not this Worker. To put a login in front of this Worker without code changes, use Cloudflare Access (Zero Trust) on its URL.

## Deploy from this folder (recommended)

```bash
cd worker
npm install
npx wrangler login
npx wrangler secret put API_KEY              # paste CLOUD_API_KEY
npx wrangler secret put QUARANTINE_AES_KEY   # optional, only for /agent/quarantine-key
npx wrangler deploy
```

Optional durable storage (recommended so state survives isolate restarts):

```bash
npx wrangler kv namespace create EDR_KV
```

Paste the returned `id` into `wrangler.toml` under `[[kv_namespaces]]`
and deploy again. Without KV, data is kept in isolate memory only.

Origin proxy: set `ORIGIN_URL` in `wrangler.toml` to the public URL of the
Flask server. This deployment sets it to the local Cloudflare quick tunnel URL
(the one printed by `cloudflared tunnel --url http://127.0.0.1:8000`).
The quick tunnel URL changes each restart, so update `ORIGIN_URL` and redeploy
the Worker when that happens. On `isolation-bytes.com`, the Worker keeps `/edr`,
`/health`, and `/api/edr/*`; all other routes go to Flask.

## Upload from the Cloudflare dashboard

1. Open the `isolation-bytes` Worker in the Cloudflare dashboard.
2. Go to **Edit code**.
3. Replace the code with the contents of `worker/src/index.js`.
4. Save and deploy.
5. Add secrets under **Settings → Variables and Secrets**:
   - `API_KEY` (required)
   - `QUARANTINE_AES_KEY` (optional)
   - `ORIGIN_URL` (optional, as a plain variable)
6. For durable storage, add a KV namespace binding named `EDR_KV` under **Settings → Bindings**.

## Example requests

```bash
# Ingest EDR events
curl -X POST https://isolation-bytes.<your-subdomain>.workers.dev/api/edr/ingest \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"device_id":"WIN-PC1","events":[{"module":"fileless","event_type":"fileless.encoded_powershell","severity":"critical","title":"Encoded PowerShell execution"}]}'

# List alerts
curl https://isolation-bytes.<your-subdomain>.workers.dev/api/edr/alerts \
  -H "X-Api-Key: $API_KEY"

# Queue a scan for an agent
curl -X POST https://isolation-bytes.<your-subdomain>.workers.dev/api/edr/commands \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"device_id":"WIN-PC1","command":{"action":"scan_now"}}'
```
