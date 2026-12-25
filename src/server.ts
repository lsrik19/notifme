import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { NotifMeDB } from './db.js';
import { closeSharedBrowser } from './inspector.js';
import { NotifierService } from './notifier.js';
import { MonitorScheduler } from './scheduler.js';

const config = loadConfig();
const db = new NotifMeDB(config.dbPath, config.encryptionSecret);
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

let shuttingDown = false;
async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\nReceived ${signal}, shutting down gracefully...`);
  scheduler.stop();
  await scheduler.drain(8000);
  await closeSharedBrowser();
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
