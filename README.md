# NotifMe

Self-hosted, cross-platform website inspection and condition-based notification server (`Node.js 22.5+`, SQLite, Hono). Runs on Linux, macOS, Windows, and Docker.

## Quick Start

```bash
npm install
npm run build
```

Copy `.env.example` to `.env` (optional for local use), then start:

```bash
# Linux / macOS
cp .env.example .env

# Windows PowerShell
Copy-Item .env.example .env

npm start
```

Open `http://127.0.0.1:3000` (or `http://localhost:3000` depending on `HOST` in `.env`).

## Documentation

- [Overview](docs/index.html)
- [Setup & Deployment](docs/setup.html)
- [Extraction & Condition Rules](docs/rules.html)
- [Notification Channels](docs/channels.html)
- [Configuration & API](docs/api.html)

## Tests

```bash
npm run build && npm test
```
