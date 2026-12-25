import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { streamSSE } from 'hono/streaming';
import { z } from 'zod';
import type { AppConfig } from './config.js';
import type { NotifMeDB } from './db.js';
import { eventBus } from './events.js';
import { inspectUrl, validateMonitorRulesInput } from './inspector.js';
import type { NotifierService } from './notifier.js';
import type { MonitorScheduler } from './scheduler.js';
import { safeCompare, signAuthToken, verifyAuthToken } from './security.js';
import type { ChannelType } from './types.js';

const AUTH_COOKIE = 'notifme_session';

const extractModeEnum = z.enum([
  'css_text',
  'css_all_text',
  'css_html',
  'css_attr',
  'css_count',
  'script_json',
  'json_path',
  'regex',
  'full_text',
]);

const transformEnum = z.enum(['none', 'trim', 'lowercase', 'number']);

const conditionOpEnum = z.enum([
  'equals',
  'not_equals',
  'contains',
  'not_contains',
  'regex',
  'gt',
  'gte',
  'lt',
  'lte',
  'exists',
  'not_exists',
  'changed',
]);

const monitorRuleSchema = z.object({
  label: z.string().trim().max(60).optional(),
  extractMode: extractModeEnum.default('css_text'),
  selector: z.string().default(''),
  attrName: z.string().nullable().optional().default(null),
  regexPattern: z.string().nullable().optional().default(null),
  transform: transformEnum.default('trim'),
  conditionOp: conditionOpEnum.default('contains'),
  conditionValue: z.string().default(''),
  caseSensitive: z.boolean().optional().default(false),
});

const monitorSchema = z.object({
  name: z.string().trim().min(1).max(160),
  url: z.string().trim().url(),
  method: z.enum(['GET', 'POST']).optional().default('GET'),
  headers: z.record(z.string()).optional().default({}),
  body: z.string().nullable().optional().default(null),
  fetchMode: z.enum(['http', 'browser']).optional().default('http'),
  extractMode: extractModeEnum.optional().default('css_text'),
  selector: z.string().optional().default(''),
  attrName: z.string().nullable().optional().default(null),
  regexPattern: z.string().nullable().optional().default(null),
  transform: transformEnum.optional().default('trim'),
  conditionOp: conditionOpEnum.optional().default('contains'),
  conditionValue: z.string().optional().default(''),
  caseSensitive: z.boolean().optional().default(false),
  extraRules: z.array(monitorRuleSchema).max(20).optional().default([]),
  rulesLogic: z.enum(['AND', 'OR']).optional().default('AND'),
  triggerMode: z
    .enum(['on_transition', 'always_cooldown', 'on_change'])
    .optional()
    .default('on_transition'),
  cooldownMinutes: z.number().int().min(0).max(10080).optional().default(60),
  intervalSeconds: z.number().int().min(10).max(86400).optional().default(300),
  notifyOnRecovery: z.boolean().optional().default(false),
  allowHttpError: z.boolean().optional().default(false),
  enabled: z.boolean().optional().default(true),
  channelIds: z.array(z.string()).optional().default([]),
  messageTemplate: z.string().nullable().optional().default(null),
});

const channelSchema = z.object({
  name: z.string().trim().min(1).max(120),
  type: z.enum(['ntfy', 'discord', 'slack', 'telegram', 'webhook', 'email', 'web_push']),
  config: z.record(z.unknown()).optional().default({}),
  enabled: z.boolean().optional().default(true),
});

const inspectSchema = z.object({
  url: z.string().trim().url(),
  method: z.enum(['GET', 'POST']).optional().default('GET'),
  headers: z.record(z.string()).optional().default({}),
  body: z.string().nullable().optional().default(null),
  fetchMode: z.enum(['http', 'browser']).optional().default('http'),
  extractMode: extractModeEnum.optional().default('css_text'),
  selector: z.string().optional().default(''),
  attrName: z.string().nullable().optional().default(null),
  regexPattern: z.string().nullable().optional().default(null),
  transform: transformEnum.optional().default('trim'),
  conditionOp: conditionOpEnum.optional(),
  conditionValue: z.string().optional().default(''),
  caseSensitive: z.boolean().optional().default(false),
  extraRules: z.array(monitorRuleSchema).max(20).optional().default([]),
  rulesLogic: z.enum(['AND', 'OR']).optional().default('AND'),
  allowHttpError: z.boolean().optional().default(false),
  includePreview: z.boolean().optional().default(false),
});

export interface AppDependencies {
  db: NotifMeDB;
  notifier: NotifierService;
  scheduler: MonitorScheduler;
  config: AppConfig;
  publicDir?: string;
}

/** Creates the Hono HTTP application serving the REST API, SSE stream, and static UI. */
export function createApp(deps: AppDependencies): Hono {
  const { db, notifier, scheduler, config } = deps;
  const publicDir = deps.publicDir || path.resolve(process.cwd(), 'public');
  const app = new Hono();
  const startedAt = Date.now();

  const isAuthenticated = (c: Parameters<Parameters<Hono['use']>[1]>[0]): boolean => {
    if (!config.adminPassword) return true;
    const authHeader = c.req.header('authorization');
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (safeCompare(token, config.adminPassword)) return true;
      if (verifyAuthToken(token, config.adminPassword, config.sessionSecret)) return true;
    }
    const cookieToken = getCookie(c, AUTH_COOKIE);
    if (cookieToken && verifyAuthToken(cookieToken, config.adminPassword, config.sessionSecret)) {
      return true;
    }
    return false;
  };

  // Public health endpoint for Render / AWS ALB / Uptime checks
  app.get('/api/health', (c) => {
    const stats = db.getMonitorStats();
    return c.json({
      status: 'ok',
      uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
      monitorCount: stats.total,
      enabledMonitors: stats.enabled,
      authRequired: Boolean(config.adminPassword),
    });
  });

  // Auth endpoints
  app.get('/api/auth/status', (c) => {
    return c.json({
      authRequired: Boolean(config.adminPassword),
      authenticated: isAuthenticated(c),
    });
  });

  app.post('/api/auth/login', async (c) => {
    if (!config.adminPassword) {
      return c.json({ ok: true, authenticated: true });
    }
    const body = await c.req.json().catch(() => ({}));
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!safeCompare(password, config.adminPassword)) {
      return c.json({ error: 'Invalid password' }, 401);
    }
    const token = signAuthToken(config.adminPassword, config.sessionSecret);
    setCookie(c, AUTH_COOKIE, token, {
      httpOnly: true,
      sameSite: 'Lax',
      path: '/',
      maxAge: 60 * 60 * 24 * 14,
    });
    return c.json({ ok: true, authenticated: true });
  });

  app.post('/api/auth/logout', (c) => {
    deleteCookie(c, AUTH_COOKIE, { path: '/' });
    return c.json({ ok: true });
  });

  // Optional external cron trigger
  app.post('/api/cron/tick', async (c) => {
    const cronHeader = c.req.header('x-cron-secret') || '';
    const authorizedByCron = Boolean(config.cronSecret && safeCompare(cronHeader, config.cronSecret));
    if (!authorizedByCron && !isAuthenticated(c)) {
      return c.json({ error: 'Unauthorized' }, 401);
    }
    const ran = await scheduler.tick();
    return c.json({ ok: true, checkedCount: ran });
  });

  // Protect remaining /api/* endpoints
  app.use('/api/*', async (c, next) => {
    const reqPath = c.req.path;
    if (
      reqPath === '/api/health' ||
      reqPath.startsWith('/api/auth/') ||
      reqPath === '/api/cron/tick'
    ) {
      return next();
    }
    if (!isAuthenticated(c)) {
      return c.json({ error: 'Authentication required' }, 401);
    }
    return next();
  });

  // Live Inspect / Preview endpoint
  app.post('/api/inspect', async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = inspectSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid request', details: parsed.error.flatten() }, 400);
    }
    try {
      const result = await inspectUrl(parsed.data, config);
      return c.json(result);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  // Monitors CRUD
  app.get('/api/monitors', (c) => {
    return c.json({ monitors: db.listMonitors() });
  });

  app.post('/api/monitors', async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = monitorSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid monitor payload', details: parsed.error.flatten() }, 400);
    }
    try {
      validateMonitorRulesInput(parsed.data);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
    const monitor = db.createMonitor(parsed.data);
    eventBus.publish('monitor_changed', { action: 'created', monitorId: monitor.id });
    return c.json({ monitor }, 201);
  });

  app.patch('/api/monitors/:id', async (c) => {
    const id = c.req.param('id');
    const existing = db.getMonitor(id);
    if (!existing) return c.json({ error: 'Monitor not found' }, 404);
    const raw = await c.req.json().catch(() => null);
    const parsed = monitorSchema.partial().safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid update payload', details: parsed.error.flatten() }, 400);
    }
    const mergedForValidation = {
      extractMode: parsed.data.extractMode ?? existing.extractMode,
      selector: parsed.data.selector ?? existing.selector,
      attrName: parsed.data.attrName !== undefined ? parsed.data.attrName : existing.attrName,
      regexPattern:
        parsed.data.regexPattern !== undefined ? parsed.data.regexPattern : existing.regexPattern,
      conditionOp: parsed.data.conditionOp ?? existing.conditionOp,
      conditionValue: parsed.data.conditionValue ?? existing.conditionValue,
      caseSensitive: parsed.data.caseSensitive ?? existing.caseSensitive,
      extraRules: parsed.data.extraRules ?? existing.extraRules,
    };
    try {
      validateMonitorRulesInput(mergedForValidation);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
    const monitor = db.updateMonitor(id, parsed.data);
    if (!monitor) return c.json({ error: 'Monitor not found' }, 404);
    eventBus.publish('monitor_changed', { action: 'updated', monitorId: monitor.id });
    return c.json({ monitor });
  });

  app.delete('/api/monitors/:id', (c) => {
    const id = c.req.param('id');
    const deleted = db.deleteMonitor(id);
    if (!deleted) return c.json({ error: 'Monitor not found' }, 404);
    eventBus.publish('monitor_changed', { action: 'deleted', monitorId: id });
    return c.json({ ok: true });
  });

  app.post('/api/monitors/:id/check', async (c) => {
    const id = c.req.param('id');
    const body = await c.req.json().catch(() => ({}));
    const forceNotify = Boolean(body?.forceNotify);
    try {
      const result = await scheduler.runMonitorCheck(id, forceNotify);
      return c.json(result);
    } catch (err) {
      const message = (err as Error).message;
      const status = message === 'Monitor not found' ? 404 : 400;
      return c.json({ error: message }, status);
    }
  });

  app.get('/api/monitors/:id/logs', (c) => {
    const id = c.req.param('id');
    const monitor = db.getMonitor(id);
    if (!monitor) return c.json({ error: 'Monitor not found' }, 404);
    return c.json({ logs: db.listCheckLogs(id, 50) });
  });

  app.post('/api/monitors/:id/clone', (c) => {
    const id = c.req.param('id');
    const existing = db.getMonitor(id);
    if (!existing) return c.json({ error: 'Monitor not found' }, 404);
    const cloned = db.createMonitor({
      name: `${existing.name} (Copy)`,
      url: existing.url,
      method: existing.method,
      headers: existing.headers,
      body: existing.body,
      fetchMode: existing.fetchMode,
      extractMode: existing.extractMode,
      selector: existing.selector,
      attrName: existing.attrName,
      regexPattern: existing.regexPattern,
      transform: existing.transform,
      conditionOp: existing.conditionOp,
      conditionValue: existing.conditionValue,
      caseSensitive: existing.caseSensitive,
      extraRules: existing.extraRules,
      rulesLogic: existing.rulesLogic,
      triggerMode: existing.triggerMode,
      cooldownMinutes: existing.cooldownMinutes,
      intervalSeconds: existing.intervalSeconds,
      notifyOnRecovery: existing.notifyOnRecovery,
      allowHttpError: existing.allowHttpError,
      enabled: false,
      channelIds: existing.channelIds,
      messageTemplate: existing.messageTemplate,
    });
    eventBus.publish('monitor_changed', { action: 'created', monitorId: cloned.id });
    return c.json({ monitor: cloned }, 201);
  });

  app.post('/api/monitors/check-all', async (c) => {
    const result = await scheduler.checkAllEnabled();
    return c.json({ ok: true, ...result });
  });

  // Export & Import configuration (channels + monitors)
  app.get('/api/export', (c) => {
    return c.json({
      version: 1,
      exportedAt: new Date().toISOString(),
      channels: db.listChannels(),
      monitors: db.listMonitors(),
    });
  });

  app.post('/api/import', async (c) => {
    const raw = await c.req.json().catch(() => null);
    if (!raw || typeof raw !== 'object') {
      return c.json({ error: 'Invalid JSON backup payload' }, 400);
    }

    const rawChannels = Array.isArray(raw.channels) ? raw.channels : [];
    const rawMonitors = Array.isArray(raw.monitors) ? raw.monitors : [];
    const channelIdMap = new Map<string, string>();
    let importedChannels = 0;
    let importedMonitors = 0;

    for (const ch of rawChannels) {
      const parsed = channelSchema.safeParse(ch);
      if (!parsed.success) continue;
      const created = db.createChannel({
        name: parsed.data.name,
        type: parsed.data.type as ChannelType,
        config: parsed.data.config,
        enabled: parsed.data.enabled,
      });
      if (typeof ch.id === 'string') {
        channelIdMap.set(ch.id, created.id);
      }
      importedChannels++;
    }

    for (const mon of rawMonitors) {
      const parsed = monitorSchema.safeParse(mon);
      if (!parsed.success) continue;
      try {
        validateMonitorRulesInput(parsed.data);
      } catch {
        continue;
      }
      const mappedChannels = parsed.data.channelIds
        .map((oldId) => channelIdMap.get(oldId) ?? (db.getChannel(oldId) ? oldId : null))
        .filter((v): v is string => Boolean(v));
      db.createMonitor({
        ...parsed.data,
        channelIds: mappedChannels,
      });
      importedMonitors++;
    }

    eventBus.publish('monitor_changed', { action: 'imported' });
    eventBus.publish('channel_changed', { action: 'imported' });
    return c.json({ ok: true, importedChannels, importedMonitors });
  });

  // Channels CRUD + Test
  app.get('/api/channels', (c) => {
    return c.json({ channels: db.listChannels() });
  });

  app.post('/api/channels', async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = channelSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid channel payload', details: parsed.error.flatten() }, 400);
    }
    const channel = db.createChannel({
      name: parsed.data.name,
      type: parsed.data.type as ChannelType,
      config: parsed.data.config,
      enabled: parsed.data.enabled,
    });
    eventBus.publish('channel_changed', { action: 'created', channelId: channel.id });
    return c.json({ channel }, 201);
  });

  app.patch('/api/channels/:id', async (c) => {
    const id = c.req.param('id');
    const raw = await c.req.json().catch(() => null);
    const parsed = channelSchema.partial().safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid channel update', details: parsed.error.flatten() }, 400);
    }
    const channel = db.updateChannel(id, parsed.data);
    if (!channel) return c.json({ error: 'Channel not found' }, 404);
    eventBus.publish('channel_changed', { action: 'updated', channelId: channel.id });
    return c.json({ channel });
  });

  app.delete('/api/channels/:id', (c) => {
    const id = c.req.param('id');
    const deleted = db.deleteChannel(id);
    if (!deleted) return c.json({ error: 'Channel not found' }, 404);
    eventBus.publish('channel_changed', { action: 'deleted', channelId: id });
    return c.json({ ok: true });
  });

  app.post('/api/channels/:id/test', async (c) => {
    const id = c.req.param('id');
    const channel = db.getChannel(id);
    if (!channel) return c.json({ error: 'Channel not found' }, 404);

    const now = new Date().toISOString();
    const res = await notifier.sendToChannel(channel, {
      monitorId: 'test',
      monitorName: 'Test Monitor',
      url: 'https://example.com',
      title: 'NotifMe Test Notification',
      message: `This is a test alert sent to "${channel.name}" (${channel.type}) at ${now}.`,
      extractedValue: 'TEST_OK',
      previousValue: null,
      conditionSummary: 'Test alert',
      triggeredAt: now,
    });

    if (!res.success) {
      return c.json({ ok: false, error: res.error }, 400);
    }
    return c.json({ ok: true });
  });

  // Web Push endpoints
  app.get('/api/push/vapid-public-key', async (c) => {
    return c.json({ publicKey: await notifier.getVapidPublicKey() });
  });

  app.post('/api/push/subscribe', async (c) => {
    const body = await c.req.json().catch(() => null);
    if (!body?.endpoint || !body?.keys?.p256dh || !body?.keys?.auth) {
      return c.json({ error: 'Invalid PushSubscription object' }, 400);
    }

    const sub = db.savePushSubscription({
      endpoint: String(body.endpoint),
      keys: {
        p256dh: String(body.keys.p256dh),
        auth: String(body.keys.auth),
      },
      userAgent: c.req.header('user-agent') || null,
    });

    // Auto-create a Browser Push channel if none exists yet
    const existingWebPush = db.listChannels().find((ch) => ch.type === 'web_push');
    const channel =
      existingWebPush ??
      db.createChannel({
        name: 'Browser Push (Web)',
        type: 'web_push',
        config: {},
        enabled: true,
      });

    return c.json({ subscription: sub, channel }, 201);
  });

  // Notification logs
  app.get('/api/logs/notifications', (c) => {
    return c.json({ logs: db.listNotificationLogs(100) });
  });

  // Real-time Server-Sent Events stream
  app.get('/api/events', (c) => {
    return streamSSE(c, async (stream) => {
      let closed = false;
      const onEvent = (evt: unknown) => {
        if (closed) return;
        void stream.writeSSE({
          event: 'update',
          data: JSON.stringify(evt),
        });
      };

      eventBus.on('app_event', onEvent);

      const keepAlive = setInterval(() => {
        if (!closed) {
          void stream.writeSSE({ event: 'ping', data: '{}' });
        }
      }, 20000);

      stream.onAbort(() => {
        closed = true;
        clearInterval(keepAlive);
        eventBus.off('app_event', onEvent);
      });

      await stream.writeSSE({
        event: 'connected',
        data: JSON.stringify({ timestamp: new Date().toISOString() }),
      });

      // Keep stream open until client disconnects
      await new Promise<void>((resolve) => {
        stream.onAbort(() => resolve());
      });
    });
  });

  // Async static frontend assets from public/ with in-memory mtime cache + ETag
  const staticCache = new Map<string, { body: Buffer; mtimeMs: number; etag: string; mime: string }>();
  const mimeTypes: Record<string, string> = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
  };

  const resolvedPublicDir = path.resolve(publicDir);

  app.get('*', async (c) => {
    const reqPath = c.req.path === '/' ? '/index.html' : c.req.path;
    const safeRel = path.normalize(reqPath.replace(/^[/\\]+/, '')).replace(/^(\.\.(\/|\\|$))+/, '');
    let filePath = path.resolve(resolvedPublicDir, safeRel);
    let stat = filePath.startsWith(resolvedPublicDir + path.sep)
      ? await fs.stat(filePath).catch(() => null)
      : null;

    if (!stat || stat.isDirectory()) {
      filePath = path.join(resolvedPublicDir, 'index.html');
      stat = await fs.stat(filePath).catch(() => null);
    }

    if (!stat) {
      return c.text('NotifMe UI not found', 404);
    }

    let cached = staticCache.get(filePath);
    if (!cached || cached.mtimeMs !== stat.mtimeMs) {
      const body = await fs.readFile(filePath);
      const etag = `"${crypto.createHash('sha1').update(body).digest('hex').slice(0, 16)}"`;
      const ext = path.extname(filePath).toLowerCase();
      cached = {
        body,
        mtimeMs: stat.mtimeMs,
        etag,
        mime: mimeTypes[ext] || 'application/octet-stream',
      };
      staticCache.set(filePath, cached);
    }

    const baseName = path.basename(filePath);
    c.header('Content-Type', cached.mime);
    c.header('ETag', cached.etag);
    if (baseName === 'sw.js') {
      c.header('Service-Worker-Allowed', '/');
      c.header('Cache-Control', 'no-cache');
    } else if (baseName === 'index.html') {
      c.header('Cache-Control', 'no-cache');
    } else {
      c.header('Cache-Control', 'public, max-age=3600');
    }

    if (c.req.header('if-none-match') === cached.etag) {
      return c.body(null, 304);
    }
    return c.body(new Uint8Array(cached.body));
  });

  return app;
}
