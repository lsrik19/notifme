import path from 'node:path';

export interface AppConfig {
  port: number;
  host: string;
  dbPath: string;
  adminPassword: string | null;
  sessionSecret: string;
  encryptionSecret: string;
  tokenTtlMs: number;
  allowPrivateNetworks: boolean;
  checkTickMs: number;
  maxConcurrentChecks: number;
  requestTimeoutMs: number;
  userAgent: string;
  browserWsEndpoint: string | null;
  vapidPublicKey: string | null;
  vapidPrivateKey: string | null;
  vapidSubject: string;
  cronSecret: string | null;
}

/** Loads runtime configuration from environment variables with safe defaults. */
export function loadConfig(): AppConfig {
  const port = parseInt(process.env.PORT || '3000', 10);
  const dataDir = process.env.DATA_DIR || path.resolve(process.cwd(), 'data');
  const dbPath = process.env.DB_PATH || path.join(dataDir, 'notifme.db');
  const adminPassword = process.env.ADMIN_PASSWORD?.trim() || null;
  const sessionSecret = process.env.SESSION_SECRET || adminPassword || 'notifme-local-secret';

  return {
    port: Number.isFinite(port) ? port : 3000,
    host: process.env.HOST || '0.0.0.0',
    dbPath,
    adminPassword,
    sessionSecret,
    encryptionSecret: process.env.ENCRYPTION_KEY?.trim() || sessionSecret,
    tokenTtlMs: Math.max(
      60_000,
      parseInt(process.env.TOKEN_TTL_MS || String(14 * 24 * 60 * 60 * 1000), 10) ||
        14 * 24 * 60 * 60 * 1000
    ),
    allowPrivateNetworks: process.env.ALLOW_PRIVATE_NETWORKS === 'true',
    checkTickMs: Math.max(2000, parseInt(process.env.CHECK_TICK_MS || '10000', 10) || 10000),
    maxConcurrentChecks: Math.max(1, parseInt(process.env.MAX_CONCURRENT_CHECKS || '5', 10) || 5),
    requestTimeoutMs: Math.max(2000, parseInt(process.env.REQUEST_TIMEOUT_MS || '15000', 10) || 15000),
    userAgent:
      process.env.USER_AGENT ||
      'Mozilla/5.0 (compatible; NotifMe/1.0; +https://github.com/notifme)',
    browserWsEndpoint: process.env.BROWSER_WS_ENDPOINT?.trim() || null,
    vapidPublicKey: process.env.VAPID_PUBLIC_KEY?.trim() || null,
    vapidPrivateKey: process.env.VAPID_PRIVATE_KEY?.trim() || null,
    vapidSubject: process.env.VAPID_SUBJECT?.trim() || 'mailto:alerts@notifme.local',
    cronSecret: process.env.CRON_SECRET?.trim() || null,
  };
}
