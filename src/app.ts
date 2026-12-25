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
import {
  LoginRateLimiter,
  mergeRedactedChannelConfig,
  mergeRedactedMonitorHeaders,
  redactChannelConfig,
  redactMonitorHeaders,
  REDACTED_MASK,
  safeCompare,
  signAuthToken,
  verifyAuthToken,
} from './security.js';
import type { Channel, ChannelType, Monitor } from './types.js';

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

const browserStepSchema = z.object({
  action: z.enum(['wait_selector', 'wait_ms', 'click', 'fill', 'scroll']),
  selector: z.string().max(400).optional(),
  value: z.string().max(1000).optional(),
  timeoutMs: z.number().int().min(50).max(15000).optional(),
});

const monitorSchema = z.object({
  name: z.string().trim().min(1).max(160),
  url: z.string().trim().url(),
  method: z.enum(['GET', 'POST']).optional().default('GET'),
  headers: z.record(z.string()).optional().default({}),
  body: z.string().nullable().optional().default(null),
  fetchMode: z.enum(['http', 'browser', 'agent']).optional().default('http'),
  browserSteps: z.array(browserStepSchema).max(20).optional().default([]),
  interceptUrlPattern: z.string().max(300).nullable().optional().default(null),
  proxyUrl: z.string().trim().max(400).nullable().optional().default(null),
  useConditionalGet: z.boolean().optional().default(false),
  jitterPercent: z.number().int().min(0).max(50).optional().default(10),
  quietHoursStart: z.string().nullable().optional().default(null),
  quietHoursEnd: z.string().nullable().optional().default(null),
  warnOnMissingSelector: z.boolean().optional().default(false),
  extractMode: extractModeEnum.optional().default('css_text'),
  selector: z.string().optional().default(''),
  selectorFallbacks: z.array(z.string().max(400)).max(10).optional().default([]),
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

function validateChannelConfig(type: ChannelType, config: Record<string, unknown>): void {
  switch (type) {
    case 'ntfy': {
      const schema = z.object({
        server: z.string().trim().url().optional().default('https://ntfy.sh'),
        topic: z.string().trim().min(1, 'ntfy topic is required').max(128),
        token: z.string().optional(),
      });
      const res = schema.safeParse(config);
      if (!res.success) throw new Error(res.error.errors[0]?.message || 'Invalid ntfy config');
      break;
    }
    case 'discord':
    case 'slack': {
      const schema = z.object({
        webhookUrl: z.string().trim().url(`${type} webhookUrl must be a valid URL`),
      });
      const res = schema.safeParse(config);
      if (!res.success) throw new Error(res.error.errors[0]?.message || `Invalid ${type} config`);
      break;
    }
    case 'telegram': {
      const schema = z.object({
        botToken: z.string().trim().min(5, 'Telegram botToken is required'),
        chatId: z.union([z.string().trim().min(1), z.number()]),
      });
      const res = schema.safeParse(config);
      if (!res.success) throw new Error(res.error.errors[0]?.message || 'Invalid telegram config');
      break;
    }
    case 'webhook': {
      const schema = z.object({
        url: z.string().trim().url('Webhook url must be a valid URL'),
        secret: z.string().optional(),
      });
      const res = schema.safeParse(config);
      if (!res.success) throw new Error(res.error.errors[0]?.message || 'Invalid webhook config');
      break;
    }
    case 'email': {
      const schema = z.object({
        host: z.string().trim().min(1, 'SMTP host is required'),
        port: z.coerce.number().int().min(1).max(65535).optional().default(587),
        from: z.string().trim().min(1, 'SMTP from address is required'),
        to: z.string().trim().min(1, 'SMTP to address is required'),
        user: z.string().optional(),
        pass: z.string().optional(),
        secure: z.boolean().optional(),
      });
      const res = schema.safeParse(config);
      if (!res.success) throw new Error(res.error.errors[0]?.message || 'Invalid email config');
      break;
    }
    case 'web_push':
      break;
  }
}

function sanitizeChannel(ch: Channel): Channel {
  return {
    ...ch,
    config: redactChannelConfig(ch.config),
  };
}

function sanitizeMonitor(m: Monitor): Monitor {
  let proxyUrl = m.proxyUrl;
  if (proxyUrl) {
    try {
      const u = new URL(proxyUrl);
      if (u.password) {
        u.password = REDACTED_MASK;
        proxyUrl = u.toString();
      }
    } catch {
      proxyUrl = REDACTED_MASK;
    }
  }
  return {
    ...m,
    headers: redactMonitorHeaders(m.headers),
    proxyUrl,
  };
}

const inspectSchema = z.object({
  url: z.string().trim().url(),
  method: z.enum(['GET', 'POST']).optional().default('GET'),
  headers: z.record(z.string()).optional().default({}),
  body: z.string().nullable().optional().default(null),
  fetchMode: z.enum(['http', 'browser', 'agent']).optional().default('http'),
  browserSteps: z.array(browserStepSchema).max(20).optional().default([]),
  interceptUrlPattern: z.string().max(300).nullable().optional().default(null),
  proxyUrl: z.string().trim().max(400).nullable().optional().default(null),
  extractMode: extractModeEnum.optional().default('css_text'),
  selector: z.string().optional().default(''),
  selectorFallbacks: z.array(z.string().max(400)).max(10).optional().default([]),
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
  const loginLimiter = new LoginRateLimiter();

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
    const clientIp =
      c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
      c.req.header('x-real-ip') ||
      'local';
    const check = loginLimiter.checkBlocked(clientIp);
    if (check.blocked) {
      c.header('Retry-After', String(check.retryAfterSec));
      return c.json(
        { error: `Too many failed attempts. Retry in ${check.retryAfterSec}s.` },
        429
      );
    }

    const body = await c.req.json().catch(() => ({}));
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!safeCompare(password, config.adminPassword)) {
      loginLimiter.recordFailure(clientIp);
      return c.json({ error: 'Invalid password' }, 401);
    }
    loginLimiter.reset(clientIp);
    const token = signAuthToken(config.adminPassword, config.sessionSecret, config.tokenTtlMs);
    const isHttps =
      c.req.header('x-forwarded-proto') === 'https' || c.req.url.startsWith('https://');
    setCookie(c, AUTH_COOKIE, token, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: isHttps,
      path: '/',
      maxAge: Math.floor(config.tokenTtlMs / 1000),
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
    return c.json({ monitors: db.listMonitors().map(sanitizeMonitor) });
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
    return c.json({ monitor: sanitizeMonitor(monitor) }, 201);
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

    const updateData = { ...parsed.data };
    if (updateData.headers) {
      updateData.headers = mergeRedactedMonitorHeaders(updateData.headers, existing.headers);
    }
    if (updateData.proxyUrl && existing.proxyUrl) {
      try {
        const incomingUrl = new URL(updateData.proxyUrl);
        if (decodeURIComponent(incomingUrl.password) === REDACTED_MASK || incomingUrl.password === REDACTED_MASK) {
          updateData.proxyUrl = existing.proxyUrl;
        }
      } catch {
        if (updateData.proxyUrl === REDACTED_MASK) {
          updateData.proxyUrl = existing.proxyUrl;
        }
      }
    }

    const mergedForValidation = {
      extractMode: updateData.extractMode ?? existing.extractMode,
      selector: updateData.selector ?? existing.selector,
      selectorFallbacks: updateData.selectorFallbacks ?? existing.selectorFallbacks,
      attrName: updateData.attrName !== undefined ? updateData.attrName : existing.attrName,
      regexPattern:
        updateData.regexPattern !== undefined ? updateData.regexPattern : existing.regexPattern,
      conditionOp: updateData.conditionOp ?? existing.conditionOp,
      conditionValue: updateData.conditionValue ?? existing.conditionValue,
      caseSensitive: updateData.caseSensitive ?? existing.caseSensitive,
      extraRules: updateData.extraRules ?? existing.extraRules,
      proxyUrl: updateData.proxyUrl !== undefined ? updateData.proxyUrl : existing.proxyUrl,
      quietHoursStart:
        updateData.quietHoursStart !== undefined
          ? updateData.quietHoursStart
          : existing.quietHoursStart,
      quietHoursEnd:
        updateData.quietHoursEnd !== undefined ? updateData.quietHoursEnd : existing.quietHoursEnd,
    };
    try {
      validateMonitorRulesInput(mergedForValidation);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
    const monitor = db.updateMonitor(id, updateData);
    if (!monitor) return c.json({ error: 'Monitor not found' }, 404);
    eventBus.publish('monitor_changed', { action: 'updated', monitorId: monitor.id });
    return c.json({ monitor: sanitizeMonitor(monitor) });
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
      return c.json({ ...result, monitor: sanitizeMonitor(result.monitor) });
    } catch (err) {
      const message = (err as Error).message;
      const status = message === 'Monitor not found' ? 404 : 400;
      return c.json({ error: message }, status);
    }
  });

  // External agent / browser-extension push ingestion endpoint
  app.post('/api/monitors/:id/ingest', async (c) => {
    const id = c.req.param('id');
    const raw = await c.req.json().catch(() => null);
    if (!raw || typeof raw !== 'object') {
      return c.json({ error: 'Invalid ingest JSON payload' }, 400);
    }
    try {
      const result = await scheduler.processIngest(id, {
        body: typeof raw.body === 'string' ? raw.body : undefined,
        contentType: typeof raw.contentType === 'string' ? raw.contentType : undefined,
        statusCode: typeof raw.statusCode === 'number' ? raw.statusCode : undefined,
        extractedValue: typeof raw.extractedValue === 'string' ? raw.extractedValue : undefined,
      });
      return c.json({ ...result, monitor: sanitizeMonitor(result.monitor) });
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
      browserSteps: existing.browserSteps,
      interceptUrlPattern: existing.interceptUrlPattern,
      proxyUrl: existing.proxyUrl,
      useConditionalGet: existing.useConditionalGet,
      jitterPercent: existing.jitterPercent,
      quietHoursStart: existing.quietHoursStart,
      quietHoursEnd: existing.quietHoursEnd,
      warnOnMissingSelector: existing.warnOnMissingSelector,
      extractMode: existing.extractMode,
      selector: existing.selector,
      selectorFallbacks: existing.selectorFallbacks,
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
    return c.json({ monitor: sanitizeMonitor(cloned) }, 201);
  });

  app.post('/api/monitors/check-all', async (c) => {
    const result = await scheduler.checkAllEnabled();
    return c.json({ ok: true, ...result });
  });

  // Export & Import configuration (channels + monitors, secrets redacted)
  app.get('/api/export', (c) => {
    return c.json({
      version: 1,
      exportedAt: new Date().toISOString(),
      channels: db.listChannels().map(sanitizeChannel),
      monitors: db.listMonitors().map(sanitizeMonitor),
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
      try {
        validateChannelConfig(parsed.data.type as ChannelType, parsed.data.config);
      } catch {
        continue;
      }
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
    return c.json({ channels: db.listChannels().map(sanitizeChannel) });
  });

  app.post('/api/channels', async (c) => {
    const raw = await c.req.json().catch(() => null);
    const parsed = channelSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid channel payload', details: parsed.error.flatten() }, 400);
    }
    try {
      validateChannelConfig(parsed.data.type as ChannelType, parsed.data.config);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
    const channel = db.createChannel({
      name: parsed.data.name,
      type: parsed.data.type as ChannelType,
      config: parsed.data.config,
      enabled: parsed.data.enabled,
    });
    eventBus.publish('channel_changed', { action: 'created', channelId: channel.id });
    return c.json({ channel: sanitizeChannel(channel) }, 201);
  });

  app.patch('/api/channels/:id', async (c) => {
    const id = c.req.param('id');
    const existing = db.getChannel(id);
    if (!existing) return c.json({ error: 'Channel not found' }, 404);
    const raw = await c.req.json().catch(() => null);
    const parsed = channelSchema.partial().safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'Invalid channel update', details: parsed.error.flatten() }, 400);
    }
    const nextType = (parsed.data.type ?? existing.type) as ChannelType;
    const mergedConfig = parsed.data.config
      ? mergeRedactedChannelConfig(parsed.data.config, existing.config)
      : existing.config;
    try {
      validateChannelConfig(nextType, mergedConfig);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
    const channel = db.updateChannel(id, { ...parsed.data, config: mergedConfig });
    if (!channel) return c.json({ error: 'Channel not found' }, 404);
    eventBus.publish('channel_changed', { action: 'updated', channelId: channel.id });
    return c.json({ channel: sanitizeChannel(channel) });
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
