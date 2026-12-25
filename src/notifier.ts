import crypto from 'node:crypto';
import type { AppConfig } from './config.js';
import type { NotifMeDB } from './db.js';
import { assertSafeHost, validateOutboundUrl } from './security.js';
import type { Channel, Monitor } from './types.js';

export interface NotificationPayload {
  monitorId: string;
  monitorName: string;
  url: string;
  title: string;
  message: string;
  extractedValue: string | null;
  previousValue: string | null;
  conditionSummary: string;
  triggeredAt: string;
}

/** Dispatches notifications across configured channels and lazily loads heavy adapters. */
export class NotifierService {
  private vapidPublicKey: string | null = null;
  private vapidPrivateKey: string | null = null;
  private vapidSubject: string;
  private webPushConfigured = false;

  constructor(
    private db: NotifMeDB,
    private config: AppConfig
  ) {
    this.vapidSubject = config.vapidSubject;
    if (config.vapidPublicKey && config.vapidPrivateKey) {
      this.vapidPublicKey = config.vapidPublicKey;
      this.vapidPrivateKey = config.vapidPrivateKey;
    }
  }

  private async ensureWebPush() {
    const { default: webpush } = await import('web-push');
    if (!this.vapidPublicKey || !this.vapidPrivateKey) {
      const savedPub = this.db.getSetting('vapid_public_key');
      const savedPriv = this.db.getSetting('vapid_private_key');
      if (savedPub && savedPriv) {
        this.vapidPublicKey = savedPub;
        this.vapidPrivateKey = savedPriv;
      } else {
        const keys = webpush.generateVAPIDKeys();
        this.vapidPublicKey = keys.publicKey;
        this.vapidPrivateKey = keys.privateKey;
        this.db.setSetting('vapid_public_key', keys.publicKey);
        this.db.setSetting('vapid_private_key', keys.privateKey);
      }
    }
    if (!this.webPushConfigured) {
      webpush.setVapidDetails(this.vapidSubject, this.vapidPublicKey, this.vapidPrivateKey);
      this.webPushConfigured = true;
    }
    return webpush;
  }

  async getVapidPublicKey(): Promise<string> {
    await this.ensureWebPush();
    return this.vapidPublicKey!;
  }

  buildPayload(
    monitor: Monitor,
    currentValue: string | null,
    conditionReason: string,
    triggeredAt: string,
    isRecovery = false
  ): NotificationPayload {
    const conditionSummary = `${monitor.conditionOp}${monitor.conditionValue ? ` "${monitor.conditionValue}"` : ''}`;
    const defaultMessage = isRecovery
      ? `Recovered on "${monitor.name}" (${conditionReason}).\nCurrent value: ${currentValue ?? '(empty)'}\nURL: ${monitor.url}`
      : `Condition met on "${monitor.name}" (${conditionReason}).\nCurrent value: ${currentValue ?? '(empty)'}\nURL: ${monitor.url}`;

    const message =
      !isRecovery && monitor.messageTemplate?.trim()
        ? renderTemplate(monitor.messageTemplate, {
            name: monitor.name,
            url: monitor.url,
            value: currentValue ?? '',
            previous: monitor.lastValue ?? '',
            condition: conditionSummary,
            reason: conditionReason,
            time: triggeredAt,
          })
        : defaultMessage;

    return {
      monitorId: monitor.id,
      monitorName: monitor.name,
      url: monitor.url,
      title: isRecovery ? `NotifMe Recovered: ${monitor.name}` : `NotifMe Alert: ${monitor.name}`,
      message,
      extractedValue: currentValue,
      previousValue: monitor.lastValue,
      conditionSummary,
      triggeredAt,
    };
  }

  /** Sends a notification with one automatic retry after a brief backoff on transient errors. */
  async sendToChannelWithRetry(
    channel: Channel,
    payload: NotificationPayload,
    maxRetries = 1,
    retryDelayMs = 1500
  ): Promise<{ success: boolean; error: string | null }> {
    let result = await this.sendToChannel(channel, payload);
    for (let attempt = 0; attempt < maxRetries && !result.success; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
      result = await this.sendToChannel(channel, payload);
    }
    return result;
  }

  async sendToChannel(
    channel: Channel,
    payload: NotificationPayload
  ): Promise<{ success: boolean; error: string | null }> {
    try {
      switch (channel.type) {
        case 'ntfy':
          await this.sendNtfy(channel.config, payload);
          break;
        case 'discord':
          await this.sendDiscord(channel.config, payload);
          break;
        case 'slack':
          await this.sendSlack(channel.config, payload);
          break;
        case 'telegram':
          await this.sendTelegram(channel.config, payload);
          break;
        case 'webhook':
          await this.sendWebhook(channel.config, payload);
          break;
        case 'email':
          await this.sendEmail(channel.config, payload);
          break;
        case 'web_push':
          await this.sendWebPush(payload);
          break;
        default:
          throw new Error(`Unsupported channel type: ${String(channel.type)}`);
      }
      return { success: true, error: null };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  }

  private async sendNtfy(
    cfg: Record<string, unknown>,
    payload: NotificationPayload
  ): Promise<void> {
    const server = String(cfg.server || 'https://ntfy.sh').replace(/\/+$/, '');
    const topic = String(cfg.topic || '').trim();
    if (!topic) throw new Error('ntfy topic is required');

    const endpoint = `${server}/${encodeURIComponent(topic)}`;
    await validateOutboundUrl(endpoint, this.config.allowPrivateNetworks);

    const headers: Record<string, string> = {
      Title: payload.title,
      Priority: String(cfg.priority || 'default'),
      Click: payload.url,
      Tags: 'bell',
    };
    if (cfg.token) {
      headers.Authorization = `Bearer ${String(cfg.token)}`;
    }

    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: payload.message,
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      throw new Error(`ntfy returned HTTP ${res.status}: ${await res.text()}`);
    }
  }

  private async sendDiscord(
    cfg: Record<string, unknown>,
    payload: NotificationPayload
  ): Promise<void> {
    const webhookUrl = String(cfg.webhookUrl || '').trim();
    if (!webhookUrl) throw new Error('Discord webhookUrl is required');
    await validateOutboundUrl(webhookUrl, this.config.allowPrivateNetworks);

    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'NotifMe',
        embeds: [
          {
            title: payload.title,
            url: payload.url,
            description: payload.message.slice(0, 4000),
            color: 0x10b981,
            fields: [
              { name: 'Extracted Value', value: String(payload.extractedValue ?? '(empty)').slice(0, 1024), inline: true },
              { name: 'Condition', value: payload.conditionSummary.slice(0, 1024), inline: true },
            ],
            timestamp: payload.triggeredAt,
          },
        ],
      }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      throw new Error(`Discord returned HTTP ${res.status}: ${await res.text()}`);
    }
  }

  private async sendSlack(
    cfg: Record<string, unknown>,
    payload: NotificationPayload
  ): Promise<void> {
    const webhookUrl = String(cfg.webhookUrl || '').trim();
    if (!webhookUrl) throw new Error('Slack webhookUrl is required');
    await validateOutboundUrl(webhookUrl, this.config.allowPrivateNetworks);

    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `*${payload.title}*\n${payload.message}`,
      }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      throw new Error(`Slack returned HTTP ${res.status}: ${await res.text()}`);
    }
  }

  private async sendTelegram(
    cfg: Record<string, unknown>,
    payload: NotificationPayload
  ): Promise<void> {
    const botToken = String(cfg.botToken || '').trim();
    const chatId = String(cfg.chatId || '').trim();
    if (!botToken || !chatId) throw new Error('Telegram botToken and chatId are required');

    const endpoint = `https://api.telegram.org/bot${botToken}/sendMessage`;
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: `${payload.title}\n\n${payload.message}`,
        disable_web_page_preview: false,
      }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      throw new Error(`Telegram returned HTTP ${res.status}: ${await res.text()}`);
    }
  }

  private async sendWebhook(
    cfg: Record<string, unknown>,
    payload: NotificationPayload
  ): Promise<void> {
    const url = String(cfg.url || '').trim();
    if (!url) throw new Error('Webhook url is required');
    await validateOutboundUrl(url, this.config.allowPrivateNetworks);

    const bodyJson = JSON.stringify(payload);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'User-Agent': 'NotifMe-Webhook/1.0',
    };

    if (cfg.secret) {
      const sig = crypto
        .createHmac('sha256', String(cfg.secret))
        .update(bodyJson)
        .digest('hex');
      headers['X-NotifMe-Signature'] = `sha256=${sig}`;
    }

    const res = await fetch(url, {
      method: 'POST',
      headers,
      body: bodyJson,
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) {
      throw new Error(`Webhook returned HTTP ${res.status}: ${await res.text()}`);
    }
  }

  private async sendEmail(
    cfg: Record<string, unknown>,
    payload: NotificationPayload
  ): Promise<void> {
    const host = String(cfg.host || '').trim();
    const port = Number(cfg.port || 587);
    const to = String(cfg.to || '').trim();
    const from = String(cfg.from || cfg.user || '').trim();
    if (!host || !to || !from) {
      throw new Error('Email SMTP host, from, and to are required');
    }
    await assertSafeHost(host, this.config.allowPrivateNetworks);

    const { default: nodemailer } = await import('nodemailer');
    const transporter = nodemailer.createTransport({
      host,
      port,
      secure: Boolean(cfg.secure) || port === 465,
      auth:
        cfg.user && cfg.pass
          ? { user: String(cfg.user), pass: String(cfg.pass) }
          : undefined,
    });

    await transporter.sendMail({
      from,
      to,
      subject: payload.title,
      text: payload.message,
    });
  }

  private async sendWebPush(payload: NotificationPayload): Promise<void> {
    const webpush = await this.ensureWebPush();
    const subs = this.db.listPushSubscriptions();
    if (subs.length === 0) {
      throw new Error('No browser push subscriptions registered yet');
    }

    const body = JSON.stringify({
      title: payload.title,
      body: payload.message,
      url: payload.url,
      monitorId: payload.monitorId,
    });

    let delivered = 0;
    let lastError: string | null = null;

    for (const sub of subs) {
      try {
        await webpush.sendNotification(
          {
            endpoint: sub.endpoint,
            keys: sub.keys,
          },
          body
        );
        delivered++;
      } catch (err) {
        const statusCode = (err as { statusCode?: number }).statusCode;
        if (statusCode === 404 || statusCode === 410) {
          this.db.deletePushSubscriptionByEndpoint(sub.endpoint);
        }
        lastError = (err as Error).message;
      }
    }

    if (delivered === 0 && lastError) {
      throw new Error(`Web Push delivery failed: ${lastError}`);
    }
  }
}

/** Replaces `{{key}}` template placeholders in custom alert messages. */
export function renderTemplate(template: string, vars: Record<string, string>): string {
  return template.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_, key: string) => {
    return key in vars ? vars[key] : '';
  });
}
