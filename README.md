<p>
  <img src="public/logo-192.png" alt="NotifMe" width="48" />
</p>

# NotifMe

Self-hosted website inspection and condition-based notification server (`Node.js 22.5+`, SQLite, Hono).

## Quick Start

```bash
npm install
npm run build
cp .env.example .env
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
