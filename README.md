<p>
  <img src="public/logo-192.png" alt="NotifMe" width="56" />
</p>

# NotifMe

Self-hosted, lightweight website inspection and condition-based notification server. Give it any webpage or JSON API URL, pick what to inspect on the page, define a condition, and get notified when that condition becomes true.

## Features

- **Visual Element Picker & Live Inspector**: Preview static HTML in a sandboxed iframe and click any element to auto-fill its CSS selector, or inspect JSON endpoints and test extraction rules before saving.
- **Extraction Modes**:
  - `css_text`, `css_attr`, `css_html`, `css_count` (Cheerio, lazy-loaded only when needed)
  - `json_path` (dot and bracket notation, e.g. `data.items[0].price`)
  - `regex` (returns capture group 1 or full match)
  - `full_text` (normalized page text)
- **Transforms & Conditions**:
  - Transforms: `trim`, `lowercase`, `number` (parses currencies like `$1,299.50` -> `1299.5`), `none`
  - Operators: `contains`, `not_contains`, `equals`, `not_equals`, `gt`, `gte`, `lt`, `lte`, `regex`, `exists`, `not_exists`, `changed`
  - Trigger modes: `on_transition` (false -> true), `always_cooldown`, `on_change`
- **Notification Channels**:
  - **ntfy** (`ntfy.sh` or self-hosted)
  - **Browser Web Push** (VAPID, auto-generated keys stored in SQLite)
  - **Discord**, **Slack**, **Telegram**, **Email (SMTP)**, **Custom Webhook** (with optional HMAC `X-NotifMe-Signature`)
- **Minimal Footprint**: Built on Node.js native `node:sqlite`, Hono, and lazy-loaded optional dependencies (~43 MB memory footprint on macOS).
- **Security**: SSRF protection blocking localhost, private, and cloud metadata IPs (`169.254.169.254`) by default, plus optional `ADMIN_PASSWORD` auth.

---

## Requirements

- **Node.js 22.5+** (uses built-in `node:sqlite`)

---

## Quick Start (Local)

```bash
npm install
npm run build
cp .env.example .env
npm start
```

Open `http://localhost:3000` (or `http://127.0.0.1:3000` depending on `HOST` in `.env`).

For development with auto-reload:

```bash
npm run dev
```

---

## Deployment

### Docker Compose (VPS)

```bash
cp .env.example .env
# Set ADMIN_PASSWORD in .env before exposing publicly
docker compose up -d --build
```

- Data persists in `./data/notifme.db`.
- To enable headless Chromium inside the Docker image for JS-rendered SPAs, set `INSTALL_BROWSER: "true"` in `docker-compose.yml` before building.
- For automatic HTTPS (required for Browser Web Push on public domains), put Caddy in front using [`deploy/Caddyfile`](deploy/Caddyfile).

### Linux VPS (`systemd`)

```bash
npm ci
npm run build
cp .env.example .env
# Edit .env with ADMIN_PASSWORD and production settings
sudo cp deploy/notifme.service /etc/systemd/system/notifme.service
sudo systemctl daemon-reload
sudo systemctl enable --now notifme
```

### Render

Includes [`render.yaml`](render.yaml) configured with a persistent disk at `/app/data`, health check `/api/health`, and auto-generated `ADMIN_PASSWORD` / `SESSION_SECRET`.

### macOS Background Service (`launchd`)

Create `~/Library/LaunchAgents/com.notifme.server.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.notifme.server</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/homebrew/bin/node</string>
    <string>--optimize-for-size</string>
    <string>--max-old-space-size=48</string>
    <string>--env-file=/path/to/notifme/.env</string>
    <string>/path/to/notifme/dist/src/server.js</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/path/to/notifme</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
```

---

## Configuration (`.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP server port |
| `HOST` | `0.0.0.0` | Bind address |
| `DATA_DIR` | `./data` | SQLite storage directory |
| `DB_PATH` | `<DATA_DIR>/notifme.db` | Override SQLite file path |
| `ADMIN_PASSWORD` | unset | Enables dashboard & API login protection |
| `SESSION_SECRET` | `ADMIN_PASSWORD` | Secret for signing session cookies |
| `ALLOW_PRIVATE_NETWORKS` | `false` | Allow inspecting localhost/private IPs |
| `CHECK_TICK_MS` | `10000` | Scheduler poll interval (ms) |
| `MAX_CONCURRENT_CHECKS` | `5` | Max concurrent monitor checks per tick |
| `REQUEST_TIMEOUT_MS` | `15000` | Outbound fetch timeout (ms) |
| `USER_AGENT` | NotifMe UA | Custom User-Agent for outbound checks |
| `BROWSER_WS_ENDPOINT` | unset | Optional remote Playwright WebSocket URL |
| `CRON_SECRET` | unset | Secret for `POST /api/cron/tick` (`x-cron-secret`) |

---

## API Overview

| Method & Path | Description |
| --- | --- |
| `GET /api/health` | Health and monitor count status |
| `POST /api/inspect` | Live-inspect a URL, extract value, test condition, optional HTML preview |
| `GET /api/monitors` | List monitors |
| `POST /api/monitors` | Create a monitor |
| `PATCH /api/monitors/:id` | Update a monitor |
| `DELETE /api/monitors/:id` | Delete a monitor |
| `POST /api/monitors/:id/check` | Run an immediate check |
| `GET /api/monitors/:id/logs` | Recent check history for a monitor |
| `GET /api/channels` | List notification channels |
| `POST /api/channels` | Create a notification channel |
| `POST /api/channels/:id/test` | Send a test alert |
| `GET /api/logs/notifications` | Recent notification dispatch logs |
| `GET /api/events` | Server-Sent Events stream for live dashboard updates |

---

## Testing

```bash
npm run build
npm test
```
