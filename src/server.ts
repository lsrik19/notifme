import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { NotifMeDB } from './db.js';
import { NotifierService } from './notifier.js';
import { MonitorScheduler } from './scheduler.js';

const config = loadConfig();
const db = new NotifMeDB(config.dbPath);
const notifier = new NotifierService(db, config);
const scheduler = new MonitorScheduler(db, notifier, config);
const app = createApp({ db, notifier, scheduler, config });

const server = serve(
  {
    fetch: app.fetch,
    port: config.port,
    hostname: config.host,
  },
  (info) => {
    console.log(`NotifMe server listening on http://${config.host}:${info.port}`);
    console.log(`Database: ${config.dbPath}`);
    console.log(`Auth protection: ${config.adminPassword ? 'enabled (ADMIN_PASSWORD)' : 'disabled (open)'}`);
    scheduler.start();
  }
);

function shutdown(signal: string): void {
  console.log(`\nReceived ${signal}, shutting down gracefully...`);
  scheduler.stop();
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
