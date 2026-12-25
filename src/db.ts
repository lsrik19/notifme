import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  decryptChannelConfig,
  decryptMonitorHeaders,
  decryptValue,
  encryptChannelConfig,
  encryptMonitorHeaders,
  encryptValue,
} from './security.js';
import type {
  BrowserStep,
  Channel,
  ChannelType,
  CheckLog,
  ConditionOperator,
  ExtractMode,
  FetchMode,
  Monitor,
  MonitorInput,
  MonitorRule,
  NotificationLog,
  PushSubscriptionRecord,
  RulesLogic,
  TriggerMode,
  ValueTransform,
} from './types.js';

/** SQLite persistence layer backed by Node's built-in `node:sqlite`. */
export class NotifMeDB {
  private db: DatabaseSync;
  private checkLogInsertCount = 0;
  private notifLogInsertCount = 0;
  private encryptionSecret: string;

  constructor(dbPath: string, encryptionSecret = 'notifme-local-secret') {
    this.encryptionSecret = encryptionSecret;
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS monitors (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        url TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        headers_json TEXT NOT NULL DEFAULT '{}',
        body TEXT,
        fetch_mode TEXT NOT NULL DEFAULT 'http',
        extract_mode TEXT NOT NULL DEFAULT 'css_text',
        selector TEXT NOT NULL DEFAULT '',
        attr_name TEXT,
        regex_pattern TEXT,
        transform TEXT NOT NULL DEFAULT 'trim',
        condition_op TEXT NOT NULL DEFAULT 'contains',
        condition_value TEXT NOT NULL DEFAULT '',
        case_sensitive INTEGER NOT NULL DEFAULT 0,
        trigger_mode TEXT NOT NULL DEFAULT 'on_transition',
        cooldown_minutes INTEGER NOT NULL DEFAULT 60,
        interval_seconds INTEGER NOT NULL DEFAULT 300,
        enabled INTEGER NOT NULL DEFAULT 1,
        channel_ids_json TEXT NOT NULL DEFAULT '[]',
        message_template TEXT,
        last_value TEXT,
        last_raw_value TEXT,
        last_condition_met INTEGER,
        last_notified_at TEXT,
        last_checked_at TEXT,
        next_check_at TEXT,
        last_error TEXT,
        last_status_code INTEGER,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS channels (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        config_json TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS push_subscriptions (
        id TEXT PRIMARY KEY,
        endpoint TEXT NOT NULL UNIQUE,
        keys_json TEXT NOT NULL,
        user_agent TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS check_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        monitor_id TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        duration_ms INTEGER NOT NULL,
        status_code INTEGER,
        extracted_value TEXT,
        condition_met INTEGER NOT NULL,
        notified INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_check_logs_monitor_id ON check_logs(monitor_id, id DESC);

      CREATE TABLE IF NOT EXISTS notification_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        monitor_id TEXT NOT NULL,
        monitor_name TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        channel_name TEXT NOT NULL,
        channel_type TEXT NOT NULL,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        extracted_value TEXT,
        success INTEGER NOT NULL,
        error TEXT,
        sent_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_notification_logs_id ON notification_logs(id DESC);

      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);

    this.ensureColumns('monitors', [
      ['extra_rules_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['rules_logic', "TEXT NOT NULL DEFAULT 'AND'"],
      ['notify_on_recovery', 'INTEGER NOT NULL DEFAULT 0'],
      ['allow_http_error', 'INTEGER NOT NULL DEFAULT 0'],
      ['last_rule_values_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['consecutive_errors', 'INTEGER NOT NULL DEFAULT 0'],
      ['browser_steps_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['intercept_url_pattern', 'TEXT'],
      ['proxy_url', 'TEXT'],
      ['use_conditional_get', 'INTEGER NOT NULL DEFAULT 0'],
      ['jitter_percent', 'INTEGER NOT NULL DEFAULT 10'],
      ['quiet_hours_start', 'TEXT'],
      ['quiet_hours_end', 'TEXT'],
      ['warn_on_missing_selector', 'INTEGER NOT NULL DEFAULT 0'],
      ['selector_fallbacks_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['last_etag', 'TEXT'],
      ['last_modified', 'TEXT'],
    ]);
  }

  private ensureColumns(table: string, columns: Array<[string, string]>): void {
    const existingRows = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
    const existing = new Set(existingRows.map((r) => r.name));
    for (const [name, definition] of columns) {
      if (!existing.has(name)) {
        this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition};`);
      }
    }
  }

  close(): void {
    this.db.close();
  }

  getSetting(key: string): string | null {
    const row = this.db.prepare('SELECT value FROM settings WHERE key = ?').get(key) as
      | { value: string }
      | undefined;
    return row ? row.value : null;
  }

  setSetting(key: string, value: string): void {
    this.db
      .prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, value);
  }

  private mapMonitor(row: Record<string, unknown>): Monitor {
    const rawHeaders = safeParseJson<Record<string, string>>(row.headers_json, {});
    const rawProxy = row.proxy_url != null ? String(row.proxy_url) : null;

    return {
      id: String(row.id),
      name: String(row.name),
      url: String(row.url),
      method: row.method === 'POST' ? 'POST' : 'GET',
      headers: decryptMonitorHeaders(rawHeaders, this.encryptionSecret),
      body: row.body != null ? String(row.body) : null,
      fetchMode: (row.fetch_mode as FetchMode) || 'http',
      browserSteps: safeParseJson<BrowserStep[]>(row.browser_steps_json, []),
      interceptUrlPattern:
        row.intercept_url_pattern != null ? String(row.intercept_url_pattern) : null,
      proxyUrl: rawProxy ? decryptValue(rawProxy, this.encryptionSecret) : null,
      useConditionalGet: Boolean(row.use_conditional_get),
      jitterPercent: Number(row.jitter_percent ?? 10),
      quietHoursStart: row.quiet_hours_start != null ? String(row.quiet_hours_start) : null,
      quietHoursEnd: row.quiet_hours_end != null ? String(row.quiet_hours_end) : null,
      warnOnMissingSelector: Boolean(row.warn_on_missing_selector),
      extractMode: (row.extract_mode as ExtractMode) || 'css_text',
      selector: String(row.selector ?? ''),
      selectorFallbacks: safeParseJson<string[]>(row.selector_fallbacks_json, []),
      attrName: row.attr_name != null ? String(row.attr_name) : null,
      regexPattern: row.regex_pattern != null ? String(row.regex_pattern) : null,
      transform: (row.transform as ValueTransform) || 'trim',
      conditionOp: (row.condition_op as ConditionOperator) || 'contains',
      conditionValue: String(row.condition_value ?? ''),
      caseSensitive: Boolean(row.case_sensitive),
      extraRules: safeParseJson<MonitorRule[]>(row.extra_rules_json, []),
      rulesLogic: row.rules_logic === 'OR' ? 'OR' : ('AND' as RulesLogic),
      triggerMode: (row.trigger_mode as TriggerMode) || 'on_transition',
      cooldownMinutes: Number(row.cooldown_minutes ?? 60),
      intervalSeconds: Number(row.interval_seconds ?? 300),
      notifyOnRecovery: Boolean(row.notify_on_recovery),
      allowHttpError: Boolean(row.allow_http_error),
      enabled: Boolean(row.enabled),
      channelIds: safeParseJson<string[]>(row.channel_ids_json, []),
      messageTemplate: row.message_template != null ? String(row.message_template) : null,
      lastValue: row.last_value != null ? String(row.last_value) : null,
      lastRawValue: row.last_raw_value != null ? String(row.last_raw_value) : null,
      lastRuleValues: safeParseJson<Array<string | null>>(row.last_rule_values_json, []),
      lastConditionMet:
        row.last_condition_met === null || row.last_condition_met === undefined
          ? null
          : Boolean(row.last_condition_met),
      lastNotifiedAt: row.last_notified_at != null ? String(row.last_notified_at) : null,
      lastCheckedAt: row.last_checked_at != null ? String(row.last_checked_at) : null,
      nextCheckAt: row.next_check_at != null ? String(row.next_check_at) : null,
      lastError: row.last_error != null ? String(row.last_error) : null,
      lastStatusCode: row.last_status_code != null ? Number(row.last_status_code) : null,
      lastEtag: row.last_etag != null ? String(row.last_etag) : null,
      lastModified: row.last_modified != null ? String(row.last_modified) : null,
      consecutiveErrors: Number(row.consecutive_errors ?? 0),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  getMonitorStats(): { total: number; enabled: number } {
    const row = this.db
      .prepare('SELECT COUNT(*) AS total, COALESCE(SUM(enabled), 0) AS enabled FROM monitors')
      .get() as { total: number; enabled: number };
    return {
      total: Number(row?.total ?? 0),
      enabled: Number(row?.enabled ?? 0),
    };
  }

  listMonitors(): Monitor[] {
    const rows = this.db.prepare('SELECT * FROM monitors ORDER BY created_at DESC').all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => this.mapMonitor(r));
  }

  listDueMonitors(nowIso: string): Monitor[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM monitors
         WHERE enabled = 1 AND fetch_mode != 'agent' AND (next_check_at IS NULL OR next_check_at <= ?)
         ORDER BY COALESCE(next_check_at, '') ASC`
      )
      .all(nowIso) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapMonitor(r));
  }

  getMonitor(id: string): Monitor | null {
    const row = this.db.prepare('SELECT * FROM monitors WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapMonitor(row) : null;
  }

  createMonitor(input: MonitorInput): Monitor {
    const now = new Date().toISOString();
    const id = crypto.randomUUID();
    const enabled = input.enabled ?? true;
    const fetchMode = input.fetchMode ?? 'http';
    const nextCheckAt = enabled && fetchMode !== 'agent' ? now : null;
    const encHeaders = encryptMonitorHeaders(input.headers ?? {}, this.encryptionSecret);
    const encProxy = input.proxyUrl ? encryptValue(input.proxyUrl, this.encryptionSecret) : null;

    this.db
      .prepare(
        `INSERT INTO monitors (
          id, name, url, method, headers_json, body, fetch_mode,
          browser_steps_json, intercept_url_pattern, proxy_url, use_conditional_get,
          jitter_percent, quiet_hours_start, quiet_hours_end, warn_on_missing_selector,
          extract_mode, selector, selector_fallbacks_json, attr_name, regex_pattern, transform,
          condition_op, condition_value, case_sensitive, extra_rules_json, rules_logic,
          trigger_mode, cooldown_minutes, interval_seconds, notify_on_recovery, allow_http_error,
          enabled, channel_ids_json, message_template, next_check_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.name,
        input.url,
        input.method ?? 'GET',
        JSON.stringify(encHeaders),
        input.body ?? null,
        fetchMode,
        JSON.stringify(input.browserSteps ?? []),
        input.interceptUrlPattern ?? null,
        encProxy,
        input.useConditionalGet ? 1 : 0,
        Math.min(50, Math.max(0, input.jitterPercent ?? 10)),
        input.quietHoursStart ?? null,
        input.quietHoursEnd ?? null,
        input.warnOnMissingSelector ? 1 : 0,
        input.extractMode ?? 'css_text',
        input.selector ?? '',
        JSON.stringify(input.selectorFallbacks ?? []),
        input.attrName ?? null,
        input.regexPattern ?? null,
        input.transform ?? 'trim',
        input.conditionOp ?? 'contains',
        input.conditionValue ?? '',
        input.caseSensitive ? 1 : 0,
        JSON.stringify(input.extraRules ?? []),
        input.rulesLogic ?? 'AND',
        input.triggerMode ?? 'on_transition',
        input.cooldownMinutes ?? 60,
        Math.max(10, input.intervalSeconds ?? 300),
        input.notifyOnRecovery ? 1 : 0,
        input.allowHttpError ? 1 : 0,
        enabled ? 1 : 0,
        JSON.stringify(input.channelIds ?? []),
        input.messageTemplate ?? null,
        nextCheckAt,
        now,
        now
      );

    return this.getMonitor(id)!;
  }

  updateMonitor(id: string, input: Partial<MonitorInput>): Monitor | null {
    const existing = this.getMonitor(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    const enabled = input.enabled !== undefined ? input.enabled : existing.enabled;
    const fetchMode = input.fetchMode ?? existing.fetchMode;
    const intervalSeconds = Math.max(10, input.intervalSeconds ?? existing.intervalSeconds);
    const nextCheckAt = enabled && fetchMode !== 'agent' ? existing.nextCheckAt ?? now : null;
    const encHeaders = encryptMonitorHeaders(input.headers ?? existing.headers, this.encryptionSecret);
    const nextProxy = input.proxyUrl !== undefined ? input.proxyUrl : existing.proxyUrl;
    const encProxy = nextProxy ? encryptValue(nextProxy, this.encryptionSecret) : null;

    this.db
      .prepare(
        `UPDATE monitors SET
          name = ?, url = ?, method = ?, headers_json = ?, body = ?, fetch_mode = ?,
          browser_steps_json = ?, intercept_url_pattern = ?, proxy_url = ?, use_conditional_get = ?,
          jitter_percent = ?, quiet_hours_start = ?, quiet_hours_end = ?, warn_on_missing_selector = ?,
          extract_mode = ?, selector = ?, selector_fallbacks_json = ?, attr_name = ?,
          regex_pattern = ?, transform = ?, condition_op = ?, condition_value = ?,
          case_sensitive = ?, extra_rules_json = ?, rules_logic = ?,
          trigger_mode = ?, cooldown_minutes = ?, interval_seconds = ?,
          notify_on_recovery = ?, allow_http_error = ?, enabled = ?, channel_ids_json = ?,
          message_template = ?, next_check_at = ?, updated_at = ?
        WHERE id = ?`
      )
      .run(
        input.name ?? existing.name,
        input.url ?? existing.url,
        input.method ?? existing.method,
        JSON.stringify(encHeaders),
        input.body !== undefined ? input.body : existing.body,
        fetchMode,
        JSON.stringify(input.browserSteps ?? existing.browserSteps),
        input.interceptUrlPattern !== undefined
          ? input.interceptUrlPattern
          : existing.interceptUrlPattern,
        encProxy,
        (input.useConditionalGet ?? existing.useConditionalGet) ? 1 : 0,
        Math.min(50, Math.max(0, input.jitterPercent ?? existing.jitterPercent)),
        input.quietHoursStart !== undefined ? input.quietHoursStart : existing.quietHoursStart,
        input.quietHoursEnd !== undefined ? input.quietHoursEnd : existing.quietHoursEnd,
        (input.warnOnMissingSelector ?? existing.warnOnMissingSelector) ? 1 : 0,
        input.extractMode ?? existing.extractMode,
        input.selector ?? existing.selector,
        JSON.stringify(input.selectorFallbacks ?? existing.selectorFallbacks),
        input.attrName !== undefined ? input.attrName : existing.attrName,
        input.regexPattern !== undefined ? input.regexPattern : existing.regexPattern,
        input.transform ?? existing.transform,
        input.conditionOp ?? existing.conditionOp,
        input.conditionValue ?? existing.conditionValue,
        (input.caseSensitive ?? existing.caseSensitive) ? 1 : 0,
        JSON.stringify(input.extraRules ?? existing.extraRules),
        input.rulesLogic ?? existing.rulesLogic,
        input.triggerMode ?? existing.triggerMode,
        input.cooldownMinutes ?? existing.cooldownMinutes,
        intervalSeconds,
        (input.notifyOnRecovery ?? existing.notifyOnRecovery) ? 1 : 0,
        (input.allowHttpError ?? existing.allowHttpError) ? 1 : 0,
        enabled ? 1 : 0,
        JSON.stringify(input.channelIds ?? existing.channelIds),
        input.messageTemplate !== undefined ? input.messageTemplate : existing.messageTemplate,
        nextCheckAt,
        now,
        id
      );

    return this.getMonitor(id);
  }

  updateMonitorRuntimeState(
    id: string,
    state: {
      lastValue: string | null;
      lastRawValue: string | null;
      lastRuleValues?: Array<string | null>;
      lastConditionMet: boolean | null;
      lastNotifiedAt: string | null;
      lastCheckedAt: string;
      nextCheckAt: string | null;
      lastError: string | null;
      lastStatusCode: number | null;
      lastEtag?: string | null;
      lastModified?: string | null;
      consecutiveErrors?: number;
    }
  ): void {
    this.db
      .prepare(
        `UPDATE monitors SET
          last_value = ?,
          last_raw_value = ?,
          last_rule_values_json = ?,
          last_condition_met = ?,
          last_notified_at = ?,
          last_checked_at = ?,
          next_check_at = ?,
          last_error = ?,
          last_status_code = ?,
          last_etag = COALESCE(?, last_etag),
          last_modified = COALESCE(?, last_modified),
          consecutive_errors = ?,
          updated_at = ?
        WHERE id = ?`
      )
      .run(
        state.lastValue,
        state.lastRawValue,
        JSON.stringify(state.lastRuleValues ?? []),
        state.lastConditionMet === null ? null : state.lastConditionMet ? 1 : 0,
        state.lastNotifiedAt,
        state.lastCheckedAt,
        state.nextCheckAt,
        state.lastError,
        state.lastStatusCode,
        state.lastEtag ?? null,
        state.lastModified ?? null,
        state.consecutiveErrors ?? 0,
        state.lastCheckedAt,
        id
      );
  }

  deleteMonitor(id: string): boolean {
    const res = this.db.prepare('DELETE FROM monitors WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  addCheckLog(entry: Omit<CheckLog, 'id'>): void {
    this.db
      .prepare(
        `INSERT INTO check_logs (
          monitor_id, checked_at, duration_ms, status_code, extracted_value, condition_met, notified, error
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        entry.monitorId,
        entry.checkedAt,
        entry.durationMs,
        entry.statusCode,
        entry.extractedValue,
        entry.conditionMet ? 1 : 0,
        entry.notified ? 1 : 0,
        entry.error
      );

    this.checkLogInsertCount++;
    if (this.checkLogInsertCount % 20 === 0) {
      this.db
        .prepare(
          `DELETE FROM check_logs
           WHERE monitor_id = ? AND id NOT IN (
             SELECT id FROM check_logs WHERE monitor_id = ? ORDER BY id DESC LIMIT 100
           )`
        )
        .run(entry.monitorId, entry.monitorId);
    }
  }

  listCheckLogs(monitorId: string, limit = 50): CheckLog[] {
    const rows = this.db
      .prepare('SELECT * FROM check_logs WHERE monitor_id = ? ORDER BY id DESC LIMIT ?')
      .all(monitorId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: Number(r.id),
      monitorId: String(r.monitor_id),
      checkedAt: String(r.checked_at),
      durationMs: Number(r.duration_ms),
      statusCode: r.status_code != null ? Number(r.status_code) : null,
      extractedValue: r.extracted_value != null ? String(r.extracted_value) : null,
      conditionMet: Boolean(r.condition_met),
      notified: Boolean(r.notified),
      error: r.error != null ? String(r.error) : null,
    }));
  }

  listChannels(): Channel[] {
    const rows = this.db.prepare('SELECT * FROM channels ORDER BY created_at DESC').all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      type: r.type as ChannelType,
      config: decryptChannelConfig(
        safeParseJson<Record<string, unknown>>(r.config_json, {}),
        this.encryptionSecret
      ),
      enabled: Boolean(r.enabled),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  getChannel(id: string): Channel | null {
    const row = this.db.prepare('SELECT * FROM channels WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      name: String(row.name),
      type: row.type as ChannelType,
      config: decryptChannelConfig(
        safeParseJson<Record<string, unknown>>(row.config_json, {}),
        this.encryptionSecret
      ),
      enabled: Boolean(row.enabled),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  createChannel(input: {
    name: string;
    type: ChannelType;
    config: Record<string, unknown>;
    enabled?: boolean;
  }): Channel {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const encCfg = encryptChannelConfig(input.config ?? {}, this.encryptionSecret);
    this.db
      .prepare(
        `INSERT INTO channels (id, name, type, config_json, enabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, input.name, input.type, JSON.stringify(encCfg), input.enabled ?? true ? 1 : 0, now, now);
    return this.getChannel(id)!;
  }

  updateChannel(
    id: string,
    input: Partial<{ name: string; type: ChannelType; config: Record<string, unknown>; enabled: boolean }>
  ): Channel | null {
    const existing = this.getChannel(id);
    if (!existing) return null;
    const now = new Date().toISOString();
    const encCfg = encryptChannelConfig(input.config ?? existing.config, this.encryptionSecret);
    this.db
      .prepare(
        `UPDATE channels SET name = ?, type = ?, config_json = ?, enabled = ?, updated_at = ? WHERE id = ?`
      )
      .run(
        input.name ?? existing.name,
        input.type ?? existing.type,
        JSON.stringify(encCfg),
        (input.enabled ?? existing.enabled) ? 1 : 0,
        now,
        id
      );
    return this.getChannel(id);
  }

  deleteChannel(id: string): boolean {
    const res = this.db.prepare('DELETE FROM channels WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  savePushSubscription(sub: {
    endpoint: string;
    keys: { p256dh: string; auth: string };
    userAgent?: string | null;
  }): PushSubscriptionRecord {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO push_subscriptions (id, endpoint, keys_json, user_agent, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(endpoint) DO UPDATE SET keys_json = excluded.keys_json, user_agent = excluded.user_agent`
      )
      .run(id, sub.endpoint, JSON.stringify(sub.keys), sub.userAgent ?? null, now);

    const row = this.db
      .prepare('SELECT * FROM push_subscriptions WHERE endpoint = ?')
      .get(sub.endpoint) as Record<string, unknown>;
    return {
      id: String(row.id),
      endpoint: String(row.endpoint),
      keys: safeParseJson<{ p256dh: string; auth: string }>(row.keys_json, { p256dh: '', auth: '' }),
      userAgent: row.user_agent != null ? String(row.user_agent) : null,
      createdAt: String(row.created_at),
    };
  }

  listPushSubscriptions(): PushSubscriptionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM push_subscriptions ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      id: String(row.id),
      endpoint: String(row.endpoint),
      keys: safeParseJson<{ p256dh: string; auth: string }>(row.keys_json, { p256dh: '', auth: '' }),
      userAgent: row.user_agent != null ? String(row.user_agent) : null,
      createdAt: String(row.created_at),
    }));
  }

  deletePushSubscriptionByEndpoint(endpoint: string): void {
    this.db.prepare('DELETE FROM push_subscriptions WHERE endpoint = ?').run(endpoint);
  }

  addNotificationLog(entry: Omit<NotificationLog, 'id'>): void {
    this.db
      .prepare(
        `INSERT INTO notification_logs (
          monitor_id, monitor_name, channel_id, channel_name, channel_type,
          title, message, extracted_value, success, error, sent_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        entry.monitorId,
        entry.monitorName,
        entry.channelId,
        entry.channelName,
        entry.channelType,
        entry.title,
        entry.message,
        entry.extractedValue,
        entry.success ? 1 : 0,
        entry.error,
        entry.sentAt
      );

    this.notifLogInsertCount++;
    if (this.notifLogInsertCount % 20 === 0) {
      this.db
        .prepare(
          `DELETE FROM notification_logs WHERE id NOT IN (
            SELECT id FROM notification_logs ORDER BY id DESC LIMIT 500
          )`
        )
        .run();
    }
  }

  listNotificationLogs(limit = 100): NotificationLog[] {
    const rows = this.db
      .prepare('SELECT * FROM notification_logs ORDER BY id DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: Number(r.id),
      monitorId: String(r.monitor_id),
      monitorName: String(r.monitor_name),
      channelId: String(r.channel_id),
      channelName: String(r.channel_name),
      channelType: r.channel_type as ChannelType,
      title: String(r.title),
      message: String(r.message),
      extractedValue: r.extracted_value != null ? String(r.extracted_value) : null,
      success: Boolean(r.success),
      error: r.error != null ? String(r.error) : null,
      sentAt: String(r.sent_at),
    }));
  }
}

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}
