import { shouldTriggerNotification } from './condition.js';
import type { AppConfig } from './config.js';
import type { NotifMeDB } from './db.js';
import { eventBus } from './events.js';
import { evaluateMonitorRules, fetchPage, HttpStatusError, type FetchedPage } from './inspector.js';
import type { NotifierService } from './notifier.js';
import type { Monitor, MonitorRule } from './types.js';

export interface RunCheckResult {
  monitor: Monitor;
  conditionMet: boolean;
  conditionReason: string;
  extractedValue: string | null;
  notified: boolean;
  error: string | null;
  durationMs: number;
}

/** Computes exponential backoff delay (capped at 1h or base interval if longer). */
export function computeBackoffSeconds(baseIntervalSeconds: number, consecutiveErrors: number): number {
  if (consecutiveErrors <= 0) return baseIntervalSeconds;
  const maxBackoff = Math.max(baseIntervalSeconds, 3600);
  const multiplier = Math.pow(2, Math.min(consecutiveErrors - 1, 6));
  return Math.min(maxBackoff, baseIntervalSeconds * multiplier);
}

/** Applies ±jitterPercent randomization to intervalSeconds (never below 10s). */
export function computeJitteredSeconds(baseSeconds: number, jitterPercent: number): number {
  if (jitterPercent <= 0) return Math.max(10, baseSeconds);
  const frac = Math.min(50, Math.max(0, jitterPercent)) / 100;
  const offset = (Math.random() * 2 - 1) * frac;
  return Math.max(10, Math.round(baseSeconds * (1 + offset)));
}

/** Checks whether `now` falls inside a HH:MM-HH:MM quiet hours window (supports overnight spans). */
export function isInQuietHours(
  start: string | null,
  end: string | null,
  now = new Date()
): boolean {
  if (!start || !end) return false;
  const parseMinutes = (hhmm: string): number | null => {
    const m = hhmm.match(/^([01]\d|2[0-3]):([0-5]\d)$/);
    return m ? Number(m[1]) * 60 + Number(m[2]) : null;
  };
  const s = parseMinutes(start);
  const e = parseMinutes(end);
  if (s === null || e === null || s === e) return false;
  const cur = now.getHours() * 60 + now.getMinutes();
  return s < e ? cur >= s && cur < e : cur >= s || cur < e;
}

/** Periodically polls due monitors with bounded concurrency and records check/alert logs. */
export class MonitorScheduler {
  private timer: NodeJS.Timeout | null = null;
  private bootTimer: NodeJS.Timeout | null = null;
  private inFlight = new Set<string>();
  private ticking = false;
  private stopping = false;

  constructor(
    private db: NotifMeDB,
    private notifier: NotifierService,
    private config: AppConfig
  ) {}

  start(): void {
    this.stopping = false;
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick();
    }, this.config.checkTickMs);
    this.bootTimer = setTimeout(() => {
      this.bootTimer = null;
      void this.tick();
    }, 1500);
  }

  stop(): void {
    this.stopping = true;
    if (this.bootTimer) {
      clearTimeout(this.bootTimer);
      this.bootTimer = null;
    }
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  /** Waits for any currently running monitor checks to complete before shutdown. */
  async drain(timeoutMs = 8000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (this.inFlight.size > 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }

  async tick(): Promise<number> {
    if (this.stopping || this.ticking) return 0;
    this.ticking = true;
    try {
      const nowIso = new Date().toISOString();
      const due = this.db
        .listDueMonitors(nowIso)
        .filter((m) => !this.inFlight.has(m.id));

      if (due.length === 0) return 0;

      // Share identical page fetches within the same tick and drain via bounded worker pool
      const fetchCache = new Map<string, Promise<FetchedPage>>();
      await runWithConcurrency(due, this.config.maxConcurrentChecks, (m) =>
        this.runMonitorCheck(m.id, false, fetchCache)
      );
      return due.length;
    } finally {
      this.ticking = false;
    }
  }

  /** Runs all enabled monitors using the scheduler's concurrency limit and shared fetch cache. */
  async checkAllEnabled(): Promise<{ checked: number; skipped: number; total: number }> {
    const enabled = this.db.listMonitors().filter((m) => m.enabled);
    const runnable = enabled.filter((m) => !this.inFlight.has(m.id));
    const skipped = enabled.length - runnable.length;

    if (runnable.length === 0) {
      return { checked: 0, skipped, total: enabled.length };
    }

    const fetchCache = new Map<string, Promise<FetchedPage>>();
    const results = await runWithConcurrency(runnable, this.config.maxConcurrentChecks, (m) =>
      this.runMonitorCheck(m.id, false, fetchCache)
    );
    const checked = results.filter((r) => r.status === 'fulfilled').length;
    return { checked, skipped, total: enabled.length };
  }

  async runMonitorCheck(
    monitorId: string,
    forceTest = false,
    fetchCache?: Map<string, Promise<FetchedPage>>
  ): Promise<RunCheckResult> {
    const monitor = this.db.getMonitor(monitorId);
    if (!monitor) {
      throw new Error('Monitor not found');
    }

    if (this.inFlight.has(monitorId)) {
      throw new Error('Monitor check is already in progress');
    }

    this.inFlight.add(monitorId);
    const start = Date.now();
    const checkedAt = new Date();
    const checkedAtIso = checkedAt.toISOString();
    const nextSeconds = computeJitteredSeconds(monitor.intervalSeconds, monitor.jitterPercent);
    const nextCheckAt =
      monitor.enabled && monitor.fetchMode !== 'agent'
        ? new Date(checkedAt.getTime() + nextSeconds * 1000).toISOString()
        : null;

    try {
      const fetched = await this.fetchWithOptionalCache(monitor, fetchCache);
      return await this.evaluateFetchedAndPersist(monitor, fetched, {
        checkedAt,
        checkedAtIso,
        nextCheckAt,
        durationMs: Date.now() - start,
        forceTest,
      });
    } catch (err) {
      const errorMsg = (err as Error).message || 'Unknown check error';
      const statusCode = err instanceof HttpStatusError ? err.statusCode : null;
      const durationMs = Date.now() - start;
      const nextConsecutiveErrors = (monitor.consecutiveErrors ?? 0) + 1;
      const backoffSeconds = computeBackoffSeconds(monitor.intervalSeconds, nextConsecutiveErrors);
      const retryNextCheckAt =
        monitor.enabled && monitor.fetchMode !== 'agent'
          ? new Date(checkedAt.getTime() + backoffSeconds * 1000).toISOString()
          : null;

      this.db.updateMonitorRuntimeState(monitor.id, {
        lastValue: monitor.lastValue,
        lastRawValue: monitor.lastRawValue,
        lastRuleValues: monitor.lastRuleValues,
        lastConditionMet: monitor.lastConditionMet,
        lastNotifiedAt: monitor.lastNotifiedAt,
        lastCheckedAt: checkedAtIso,
        nextCheckAt: retryNextCheckAt,
        lastError: errorMsg,
        lastStatusCode: statusCode,
        consecutiveErrors: nextConsecutiveErrors,
      });

      this.db.addCheckLog({
        monitorId: monitor.id,
        checkedAt: checkedAtIso,
        durationMs,
        statusCode,
        extractedValue: null,
        conditionMet: false,
        notified: false,
        error: errorMsg,
      });

      const updated = this.db.getMonitor(monitor.id)!;
      eventBus.publish('monitor_checked', {
        monitorId: monitor.id,
        conditionMet: false,
        statusCode,
        error: errorMsg,
      });

      return {
        monitor: updated,
        conditionMet: false,
        conditionReason: errorMsg,
        extractedValue: null,
        notified: false,
        error: errorMsg,
        durationMs,
      };
    } finally {
      this.inFlight.delete(monitorId);
    }
  }

  /** Evaluates a payload pushed by an external agent / browser extension against monitor rules. */
  async processIngest(
    monitorId: string,
    payload: { body?: string; contentType?: string; statusCode?: number; extractedValue?: string }
  ): Promise<RunCheckResult> {
    const monitor = this.db.getMonitor(monitorId);
    if (!monitor) {
      throw new Error('Monitor not found');
    }

    const start = Date.now();
    const checkedAt = new Date();
    const checkedAtIso = checkedAt.toISOString();
    const statusCode = payload.statusCode ?? 200;

    if (!monitor.allowHttpError && statusCode >= 400) {
      throw new HttpStatusError(statusCode);
    }

    const body =
      payload.body !== undefined
        ? payload.body
        : payload.extractedValue !== undefined
          ? payload.extractedValue
          : '';
    const contentType = payload.contentType || 'text/html';

    // If caller pushed a pre-extracted value directly, temporarily evaluate against full_text
    const effectiveMonitor: Monitor =
      payload.body === undefined && payload.extractedValue !== undefined
        ? { ...monitor, extractMode: 'full_text', extraRules: [], selectorFallbacks: [] }
        : monitor;

    return this.evaluateFetchedAndPersist(
      effectiveMonitor,
      {
        finalUrl: monitor.url,
        statusCode,
        contentType,
        body,
        durationMs: Date.now() - start,
      },
      {
        checkedAt,
        checkedAtIso,
        nextCheckAt: null,
        durationMs: Date.now() - start,
        forceTest: false,
      }
    );
  }

  private async evaluateFetchedAndPersist(
    monitor: Monitor,
    fetched: FetchedPage,
    meta: {
      checkedAt: Date;
      checkedAtIso: string;
      nextCheckAt: string | null;
      durationMs: number;
      forceTest: boolean;
    }
  ): Promise<RunCheckResult> {
    const { checkedAt, checkedAtIso, nextCheckAt, durationMs, forceTest } = meta;

    if (fetched.notModified) {
      this.db.updateMonitorRuntimeState(monitor.id, {
        lastValue: monitor.lastValue,
        lastRawValue: monitor.lastRawValue,
        lastRuleValues: monitor.lastRuleValues,
        lastConditionMet: monitor.lastConditionMet,
        lastNotifiedAt: monitor.lastNotifiedAt,
        lastCheckedAt: checkedAtIso,
        nextCheckAt,
        lastError: null,
        lastStatusCode: 304,
        lastEtag: fetched.etag,
        lastModified: fetched.lastModified,
        consecutiveErrors: 0,
      });

      this.db.addCheckLog({
        monitorId: monitor.id,
        checkedAt: checkedAtIso,
        durationMs,
        statusCode: 304,
        extractedValue: monitor.lastValue,
        conditionMet: Boolean(monitor.lastConditionMet),
        notified: false,
        error: null,
      });

      const updated = this.db.getMonitor(monitor.id)!;
      eventBus.publish('monitor_checked', {
        monitorId: monitor.id,
        conditionMet: Boolean(monitor.lastConditionMet),
        extractedValue: monitor.lastValue,
        notified: false,
        statusCode: 304,
      });

      return {
        monitor: updated,
        conditionMet: Boolean(monitor.lastConditionMet),
        conditionReason: 'HTTP 304 Not Modified',
        extractedValue: monitor.lastValue,
        notified: false,
        error: null,
        durationMs,
      };
    }

    if (!monitor.allowHttpError && fetched.statusCode >= 400) {
      throw new HttpStatusError(fetched.statusCode);
    }

    const primaryRule: MonitorRule = {
      label: monitor.extraRules.length > 0 ? 'Rule 1' : undefined,
      extractMode: monitor.extractMode,
      selector: monitor.selector,
      attrName: monitor.attrName,
      regexPattern: monitor.regexPattern,
      transform: monitor.transform,
      conditionOp: monitor.conditionOp,
      conditionValue: monitor.conditionValue,
      caseSensitive: monitor.caseSensitive,
    };
    const allRules = [primaryRule, ...monitor.extraRules];

    const previousRuleValues =
      monitor.lastRuleValues.length > 0
        ? monitor.lastRuleValues
        : monitor.lastValue !== null
          ? [monitor.lastValue]
          : [];

    const evaluated = evaluateMonitorRules({
      body: fetched.body,
      contentType: fetched.contentType,
      rules: allRules,
      rulesLogic: monitor.rulesLogic,
      primaryFallbacks: monitor.selectorFallbacks,
      previousRuleValues,
    });

    const missingSelectorWarning =
      monitor.warnOnMissingSelector && !evaluated.exists ? 'Selector matched 0 elements' : null;

    const triggerDecision = forceTest
      ? { notify: evaluated.conditionMet, isRecovery: false, reason: 'Manual check' }
      : shouldTriggerNotification({
          monitor,
          conditionMet: evaluated.conditionMet,
          currentValue: evaluated.extractedValue,
          now: checkedAt,
        });

    const inQuietHours =
      !forceTest && isInQuietHours(monitor.quietHoursStart, monitor.quietHoursEnd, checkedAt);

    let notified = false;
    let lastNotifiedAt = monitor.lastNotifiedAt;
    let allEnabledDeliveriesFailed = false;

    if (triggerDecision.notify && !inQuietHours && monitor.channelIds.length > 0) {
      const enabledChannels = monitor.channelIds
        .map((id) => this.db.getChannel(id))
        .filter((ch): ch is NonNullable<typeof ch> => Boolean(ch && ch.enabled));

      if (enabledChannels.length > 0) {
        const payload = this.notifier.buildPayload(
          monitor,
          evaluated.extractedValue,
          evaluated.conditionReason,
          checkedAtIso,
          triggerDecision.isRecovery
        );

        for (const channel of enabledChannels) {
          const sendResult = await this.notifier.sendToChannelWithRetry(channel, payload, 1, 1500);
          this.db.addNotificationLog({
            monitorId: monitor.id,
            monitorName: monitor.name,
            channelId: channel.id,
            channelName: channel.name,
            channelType: channel.type,
            title: payload.title,
            message: payload.message,
            extractedValue: evaluated.extractedValue,
            success: sendResult.success,
            error: sendResult.error,
            sentAt: checkedAtIso,
          });

          if (sendResult.success) {
            notified = true;
            lastNotifiedAt = checkedAtIso;
          }

          eventBus.publish('notification_sent', {
            monitorId: monitor.id,
            monitorName: monitor.name,
            channelName: channel.name,
            channelType: channel.type,
            success: sendResult.success,
            error: sendResult.error,
            title: payload.title,
            extractedValue: evaluated.extractedValue,
          });
        }

        if (!notified) {
          allEnabledDeliveriesFailed = true;
        }
      }
    }

    const persistedConditionMet = allEnabledDeliveriesFailed
      ? monitor.lastConditionMet
      : evaluated.conditionMet;

    const finalError = allEnabledDeliveriesFailed
      ? 'Notification delivery failed; will retry'
      : missingSelectorWarning;

    this.db.updateMonitorRuntimeState(monitor.id, {
      lastValue: evaluated.extractedValue,
      lastRawValue: evaluated.rawValue,
      lastRuleValues: evaluated.ruleValues,
      lastConditionMet: persistedConditionMet,
      lastNotifiedAt,
      lastCheckedAt: checkedAtIso,
      nextCheckAt,
      lastError: finalError,
      lastStatusCode: fetched.statusCode,
      lastEtag: fetched.etag,
      lastModified: fetched.lastModified,
      consecutiveErrors: 0,
    });

    this.db.addCheckLog({
      monitorId: monitor.id,
      checkedAt: checkedAtIso,
      durationMs,
      statusCode: fetched.statusCode,
      extractedValue: evaluated.extractedValue,
      conditionMet: evaluated.conditionMet,
      notified,
      error: finalError,
    });

    const updated = this.db.getMonitor(monitor.id)!;
    eventBus.publish('monitor_checked', {
      monitorId: monitor.id,
      conditionMet: evaluated.conditionMet,
      extractedValue: evaluated.extractedValue,
      notified,
      statusCode: fetched.statusCode,
    });

    return {
      monitor: updated,
      conditionMet: evaluated.conditionMet,
      conditionReason: evaluated.conditionReason,
      extractedValue: evaluated.extractedValue,
      notified,
      error: null,
      durationMs,
    };
  }

  private async fetchWithOptionalCache(
    monitor: Monitor,
    fetchCache?: Map<string, Promise<FetchedPage>>
  ): Promise<FetchedPage> {
    const doFetch = () =>
      fetchPage(
        monitor.url,
        {
          method: monitor.method,
          headers: monitor.headers,
          body: monitor.body,
          fetchMode: monitor.fetchMode,
          browserSteps: monitor.browserSteps,
          interceptUrlPattern: monitor.interceptUrlPattern,
          proxyUrl: monitor.proxyUrl,
          etag: monitor.useConditionalGet ? monitor.lastEtag : null,
          lastModified: monitor.useConditionalGet ? monitor.lastModified : null,
        },
        this.config
      );

    if (!fetchCache || monitor.useConditionalGet) {
      return doFetch();
    }

    const cacheKey = `${monitor.fetchMode}:${monitor.method}:${monitor.url}:${JSON.stringify(monitor.headers)}:${monitor.body ?? ''}:${monitor.proxyUrl ?? ''}:${JSON.stringify(monitor.browserSteps)}:${monitor.interceptUrlPattern ?? ''}`;
    let pending = fetchCache.get(cacheKey);
    if (!pending) {
      pending = doFetch();
      fetchCache.set(cacheKey, pending);
    }
    return pending;
  }
}

async function runWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<Array<PromiseSettledResult<R>>> {
  const results = new Array<PromiseSettledResult<R>>(items.length);
  let cursor = 0;
  const workerCount = Math.max(1, Math.min(limit, items.length));

  async function runWorker(): Promise<void> {
    while (cursor < items.length) {
      const idx = cursor++;
      try {
        const value = await worker(items[idx]);
        results[idx] = { status: 'fulfilled', value };
      } catch (reason) {
        results[idx] = { status: 'rejected', reason };
      }
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  return results;
}
