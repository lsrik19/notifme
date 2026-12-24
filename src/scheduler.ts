import { evaluateCondition, shouldTriggerNotification } from './condition.js';
import type { AppConfig } from './config.js';
import type { NotifMeDB } from './db.js';
import { eventBus } from './events.js';
import { extractValue, fetchPage } from './inspector.js';
import type { NotifierService } from './notifier.js';
import type { Monitor } from './types.js';

export interface RunCheckResult {
  monitor: Monitor;
  conditionMet: boolean;
  conditionReason: string;
  extractedValue: string | null;
  notified: boolean;
  error: string | null;
  durationMs: number;
}

/** Periodically polls due monitors with bounded concurrency and records check/alert logs. */
export class MonitorScheduler {
  private timer: NodeJS.Timeout | null = null;
  private inFlight = new Set<string>();
  private ticking = false;

  constructor(
    private db: NotifMeDB,
    private notifier: NotifierService,
    private config: AppConfig
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick();
    }, this.config.checkTickMs);
    // Run an initial tick shortly after boot
    setTimeout(() => {
      void this.tick();
    }, 1500);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick(): Promise<number> {
    if (this.ticking) return 0;
    this.ticking = true;
    try {
      const nowIso = new Date().toISOString();
      const due = this.db
        .listDueMonitors(nowIso)
        .filter((m) => !this.inFlight.has(m.id));

      if (due.length === 0) return 0;

      const batch = due.slice(0, this.config.maxConcurrentChecks);
      await Promise.allSettled(batch.map((m) => this.runMonitorCheck(m.id)));
      return batch.length;
    } finally {
      this.ticking = false;
    }
  }

  async runMonitorCheck(monitorId: string, forceTest = false): Promise<RunCheckResult> {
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
    const nextCheckAt = monitor.enabled
      ? new Date(checkedAt.getTime() + monitor.intervalSeconds * 1000).toISOString()
      : null;

    try {
      const fetched = await fetchPage(
        monitor.url,
        {
          method: monitor.method,
          headers: monitor.headers,
          body: monitor.body,
          fetchMode: monitor.fetchMode,
        },
        this.config
      );

      const extracted = extractValue(fetched.body, fetched.contentType, {
        extractMode: monitor.extractMode,
        selector: monitor.selector,
        attrName: monitor.attrName,
        regexPattern: monitor.regexPattern,
        transform: monitor.transform,
      });

      const evalResult = evaluateCondition({
        operator: monitor.conditionOp,
        expected: monitor.conditionValue,
        actual: extracted.value,
        exists: extracted.exists,
        previousValue: monitor.lastValue,
        caseSensitive: monitor.caseSensitive,
      });

      const triggerDecision = forceTest
        ? { notify: evalResult.met, reason: 'Manual check' }
        : shouldTriggerNotification({
            monitor,
            conditionMet: evalResult.met,
            currentValue: extracted.value,
            now: checkedAt,
          });

      let notified = false;
      let lastNotifiedAt = monitor.lastNotifiedAt;

      if (triggerDecision.notify && monitor.channelIds.length > 0) {
        const payload = this.notifier.buildPayload(
          monitor,
          extracted.value,
          evalResult.reason,
          checkedAtIso
        );

        for (const channelId of monitor.channelIds) {
          const channel = this.db.getChannel(channelId);
          if (!channel || !channel.enabled) continue;

          const sendResult = await this.notifier.sendToChannel(channel, payload);
          this.db.addNotificationLog({
            monitorId: monitor.id,
            monitorName: monitor.name,
            channelId: channel.id,
            channelName: channel.name,
            channelType: channel.type,
            title: payload.title,
            message: payload.message,
            extractedValue: extracted.value,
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
            extractedValue: extracted.value,
          });
        }
      }

      const durationMs = Date.now() - start;

      this.db.updateMonitorRuntimeState(monitor.id, {
        lastValue: extracted.value,
        lastRawValue: extracted.rawValue,
        lastConditionMet: evalResult.met,
        lastNotifiedAt,
        lastCheckedAt: checkedAtIso,
        nextCheckAt,
        lastError: null,
        lastStatusCode: fetched.statusCode,
      });

      this.db.addCheckLog({
        monitorId: monitor.id,
        checkedAt: checkedAtIso,
        durationMs,
        statusCode: fetched.statusCode,
        extractedValue: extracted.value,
        conditionMet: evalResult.met,
        notified,
        error: null,
      });

      const updated = this.db.getMonitor(monitor.id)!;
      eventBus.publish('monitor_checked', {
        monitorId: monitor.id,
        conditionMet: evalResult.met,
        extractedValue: extracted.value,
        notified,
        statusCode: fetched.statusCode,
      });

      return {
        monitor: updated,
        conditionMet: evalResult.met,
        conditionReason: evalResult.reason,
        extractedValue: extracted.value,
        notified,
        error: null,
        durationMs,
      };
    } catch (err) {
      const errorMsg = (err as Error).message || 'Unknown check error';
      const durationMs = Date.now() - start;

      this.db.updateMonitorRuntimeState(monitor.id, {
        lastValue: monitor.lastValue,
        lastRawValue: monitor.lastRawValue,
        lastConditionMet: monitor.lastConditionMet,
        lastNotifiedAt: monitor.lastNotifiedAt,
        lastCheckedAt: checkedAtIso,
        nextCheckAt,
        lastError: errorMsg,
        lastStatusCode: null,
      });

      this.db.addCheckLog({
        monitorId: monitor.id,
        checkedAt: checkedAtIso,
        durationMs,
        statusCode: null,
        extractedValue: null,
        conditionMet: false,
        notified: false,
        error: errorMsg,
      });

      const updated = this.db.getMonitor(monitor.id)!;
      eventBus.publish('monitor_checked', {
        monitorId: monitor.id,
        conditionMet: false,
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
}
