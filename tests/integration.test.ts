import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import { NotifMeDB } from '../src/db.js';
import { NotifierService } from '../src/notifier.js';
import {
  computeBackoffSeconds,
  computeJitteredSeconds,
  isInQuietHours,
  MonitorScheduler,
} from '../src/scheduler.js';
import { REDACTED_MASK, signAuthToken, verifyAuthToken } from '../src/security.js';

function startHttpServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void
): Promise<{ server: http.Server; url: string }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test('end-to-end: auth, page inspect, condition transition, and signed webhook delivery', async () => {
  let stockText = 'Out of Stock';
  const targetSite = await startHttpServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<html><body><div id="stock">${stockText}</div></body></html>`);
  });

  const receivedWebhooks: Array<{ headers: http.IncomingHttpHeaders; body: string }> = [];
  const webhookSite = await startHttpServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedWebhooks.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });

  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    adminPassword: 'super-secret-password',
    sessionSecret: 'test-session-secret',
    encryptionSecret: 'test-encryption-secret',
    tokenTtlMs: 600_000,
    allowPrivateNetworks: true,
    checkTickMs: 60_000,
    maxConcurrentChecks: 2,
    requestTimeoutMs: 5000,
    userAgent: 'NotifMe-Test/1.0',
    browserWsEndpoint: null,
    vapidPublicKey: null,
    vapidPrivateKey: null,
    vapidSubject: 'mailto:test@example.com',
    cronSecret: null,
  };

  const db = new NotifMeDB(':memory:');
  const notifier = new NotifierService(db, config);
  const scheduler = new MonitorScheduler(db, notifier, config);
  const app = createApp({ db, notifier, scheduler, config });

  try {
    // 1. Unauthenticated access to /api/monitors should return 401
    const unauthRes = await app.request('/api/monitors');
    assert.equal(unauthRes.status, 401);

    // 2. Login should issue session cookie
    const loginRes = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'super-secret-password' }),
    });
    assert.equal(loginRes.status, 200);
    const setCookieHeader = loginRes.headers.get('set-cookie') || '';
    const cookiePair = setCookieHeader.split(';')[0];
    assert.ok(cookiePair.startsWith('notifme_session='));

    const authHeaders = {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
    };

    // 3. Inspect target site with preview
    const inspectRes = await app.request('/api/inspect', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        url: targetSite.url,
        extractMode: 'css_text',
        selector: '#stock',
        conditionOp: 'contains',
        conditionValue: 'In Stock',
        includePreview: true,
      }),
    });
    assert.equal(inspectRes.status, 200);
    const inspectJson = (await inspectRes.json()) as {
      extractedValue: string;
      conditionMet: boolean;
      previewHtml: string;
    };
    assert.equal(inspectJson.extractedValue, 'Out of Stock');
    assert.equal(inspectJson.conditionMet, false);
    assert.ok(inspectJson.previewHtml.includes('notifme-element-selected'));

    // 4. Create webhook channel with HMAC secret
    const chRes = await app.request('/api/channels', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Test Webhook',
        type: 'webhook',
        config: { url: webhookSite.url, secret: 'hook-secret' },
      }),
    });
    assert.equal(chRes.status, 201);
    const { channel } = (await chRes.json()) as { channel: { id: string } };

    // 5. Create monitor
    const monRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Stock Watch',
        url: targetSite.url,
        extractMode: 'css_text',
        selector: '#stock',
        conditionOp: 'contains',
        conditionValue: 'In Stock',
        triggerMode: 'on_transition',
        channelIds: [channel.id],
      }),
    });
    assert.equal(monRes.status, 201);
    const { monitor } = (await monRes.json()) as { monitor: { id: string } };

    // 6. First check: condition is FALSE -> no notification
    const check1 = await app.request(`/api/monitors/${monitor.id}/check`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(check1.status, 200);
    const check1Json = (await check1.json()) as { conditionMet: boolean; notified: boolean };
    assert.equal(check1Json.conditionMet, false);
    assert.equal(check1Json.notified, false);
    assert.equal(receivedWebhooks.length, 0);

    // 7. Flip target page to In Stock -> second check triggers webhook
    stockText = 'In Stock Now!';
    const check2 = await app.request(`/api/monitors/${monitor.id}/check`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(check2.status, 200);
    const check2Json = (await check2.json()) as {
      conditionMet: boolean;
      notified: boolean;
      extractedValue: string;
    };
    assert.equal(check2Json.conditionMet, true);
    assert.equal(check2Json.notified, true);
    assert.equal(check2Json.extractedValue, 'In Stock Now!');
    assert.equal(receivedWebhooks.length, 1);

    // Verify HMAC signature
    const delivered = receivedWebhooks[0];
    const expectedSig =
      'sha256=' + crypto.createHmac('sha256', 'hook-secret').update(delivered.body).digest('hex');
    assert.equal(delivered.headers['x-notifme-signature'], expectedSig);

    // 8. Notification log recorded
    const logsRes = await app.request('/api/logs/notifications', { headers: authHeaders });
    assert.equal(logsRes.status, 200);
    const { logs } = (await logsRes.json()) as { logs: Array<{ success: boolean; monitorName: string }> };
    assert.equal(logs.length, 1);
    assert.equal(logs[0].success, true);
    assert.equal(logs[0].monitorName, 'Stock Watch');

    // 9. Clone and Export/Import roundtrip
    const cloneRes = await app.request(`/api/monitors/${monitor.id}/clone`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(cloneRes.status, 201);
    const { monitor: cloned } = (await cloneRes.json()) as { monitor: { name: string; enabled: boolean } };
    assert.equal(cloned.name, 'Stock Watch (Copy)');
    assert.equal(cloned.enabled, false);

    const exportRes = await app.request('/api/export', { headers: authHeaders });
    assert.equal(exportRes.status, 200);
    const exported = (await exportRes.json()) as { channels: unknown[]; monitors: unknown[] };
    assert.equal(exported.channels.length, 1);
    assert.equal(exported.monitors.length, 2);
  } finally {
    db.close();
    targetSite.server.close();
    webhookSite.server.close();
  }
});

test('multi-rule OR evaluation and retry on notification failure', async () => {
  let xsAvailable = false;
  let sAvailable = false;
  const targetSite = await startHttpServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(
      `<script>window.__myx={"sizes":[{"label":"XS","available":${xsAvailable}},{"label":"S","available":${sAvailable}}]}</script>`
    );
  });

  let webhookFail = true;
  let webhookHits = 0;
  const webhookSite = await startHttpServer((_req, res) => {
    webhookHits++;
    if (webhookFail) {
      res.writeHead(500);
      res.end('fail');
      return;
    }
    res.writeHead(200);
    res.end('ok');
  });

  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    adminPassword: null,
    sessionSecret: 'test-secret',
    encryptionSecret: 'test-encryption-secret',
    tokenTtlMs: 600_000,
    allowPrivateNetworks: true,
    checkTickMs: 60_000,
    maxConcurrentChecks: 2,
    requestTimeoutMs: 5000,
    userAgent: 'NotifMe-Test/1.0',
    browserWsEndpoint: null,
    vapidPublicKey: null,
    vapidPrivateKey: null,
    vapidSubject: 'mailto:test@example.com',
    cronSecret: null,
  };

  const db = new NotifMeDB(':memory:');
  const notifier = new NotifierService(db, config);
  const scheduler = new MonitorScheduler(db, notifier, config);
  const app = createApp({ db, notifier, scheduler, config });

  try {
    const chRes = await app.request('/api/channels', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Hook', type: 'webhook', config: { url: webhookSite.url } }),
    });
    const { channel } = (await chRes.json()) as { channel: { id: string } };

    const monRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'XS or S',
        url: targetSite.url,
        extractMode: 'regex',
        selector: '"label":"XS","available":(true|false)',
        conditionOp: 'equals',
        conditionValue: 'true',
        rulesLogic: 'OR',
        extraRules: [
          {
            label: 'S',
            extractMode: 'regex',
            selector: '"label":"S","available":(true|false)',
            transform: 'trim',
            conditionOp: 'equals',
            conditionValue: 'true',
          },
        ],
        channelIds: [channel.id],
      }),
    });
    const { monitor } = (await monRes.json()) as { monitor: { id: string } };

    // Both false -> conditionMet false
    const c1 = await scheduler.runMonitorCheck(monitor.id);
    assert.equal(c1.conditionMet, false);
    assert.equal(c1.extractedValue, 'Rule 1: false | S: false');

    // Flip S to true, but webhook fails -> preserves lastConditionMet so next check retries
    sAvailable = true;
    const c2 = await scheduler.runMonitorCheck(monitor.id);
    assert.equal(c2.conditionMet, true);
    assert.equal(c2.notified, false);
    assert.equal(c2.monitor.lastConditionMet, false);
    assert.equal(webhookHits, 2); // 1 initial + 1 automatic retry

    // Webhook recovers -> next check successfully notifies
    webhookFail = false;
    const c3 = await scheduler.runMonitorCheck(monitor.id);
    assert.equal(c3.conditionMet, true);
    assert.equal(c3.notified, true);
    assert.equal(c3.monitor.lastConditionMet, true);
  } finally {
    db.close();
    targetSite.server.close();
    webhookSite.server.close();
  }
});

test('correctness: HTTP 503 does not trigger false positive, invalid rules rejected, check-all deduplicates fetches', async () => {
  let targetHits = 0;
  let statusCodeToReturn = 503;
  const targetSite = await startHttpServer((_req, res) => {
    targetHits++;
    res.writeHead(statusCodeToReturn, { 'Content-Type': 'text/html' });
    res.end('<html><body><div>Service Unavailable</div></body></html>');
  });

  let webhookHits = 0;
  const webhookSite = await startHttpServer((_req, res) => {
    webhookHits++;
    res.writeHead(200);
    res.end('ok');
  });

  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    adminPassword: null,
    sessionSecret: 'test-secret',
    encryptionSecret: 'test-encryption-secret',
    tokenTtlMs: 600_000,
    allowPrivateNetworks: true,
    checkTickMs: 60_000,
    maxConcurrentChecks: 2,
    requestTimeoutMs: 5000,
    userAgent: 'NotifMe-Test/1.0',
    browserWsEndpoint: null,
    vapidPublicKey: null,
    vapidPrivateKey: null,
    vapidSubject: 'mailto:test@example.com',
    cronSecret: null,
  };

  const db = new NotifMeDB(':memory:');
  const notifier = new NotifierService(db, config);
  const scheduler = new MonitorScheduler(db, notifier, config);
  const app = createApp({ db, notifier, scheduler, config });

  try {
    const chRes = await app.request('/api/channels', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Hook', type: 'webhook', config: { url: webhookSite.url } }),
    });
    const { channel } = (await chRes.json()) as { channel: { id: string } };

    // 1. Reject invalid CSS selector and invalid regex on save
    const badCssRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Bad CSS',
        url: targetSite.url,
        extractMode: 'css_text',
        selector: 'div[foo=',
      }),
    });
    assert.equal(badCssRes.status, 400);

    const badRegexRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Bad Regex',
        url: targetSite.url,
        extractMode: 'regex',
        selector: '[unclosed',
      }),
    });
    assert.equal(badRegexRes.status, 400);

    // 2. HTTP 503 should NOT trigger not_exists false positive when allowHttpError is false
    const monRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'No False Positive',
        url: targetSite.url,
        extractMode: 'css_text',
        selector: '#stock-badge',
        conditionOp: 'not_exists',
        channelIds: [channel.id],
      }),
    });
    assert.equal(monRes.status, 201);
    const { monitor } = (await monRes.json()) as { monitor: { id: string } };

    const check503 = await scheduler.runMonitorCheck(monitor.id);
    assert.equal(check503.conditionMet, false);
    assert.equal(check503.notified, false);
    assert.equal(check503.error, 'HTTP 503 error');
    assert.equal(check503.monitor.lastStatusCode, 503);
    assert.equal(webhookHits, 0);

    // 3. check-all shares a single HTTP fetch across multiple monitors on the same URL
    statusCodeToReturn = 200;
    targetHits = 0;
    for (let i = 0; i < 3; i++) {
      await app.request('/api/monitors', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: `Extra ${i}`,
          url: targetSite.url,
          extractMode: 'css_text',
          selector: 'div',
          conditionOp: 'contains',
          conditionValue: 'Nothing',
        }),
      });
    }

    const checkAllRes = await app.request('/api/monitors/check-all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(checkAllRes.status, 200);
    const checkAllJson = (await checkAllRes.json()) as { checked: number; total: number };
    assert.equal(checkAllJson.checked, 4);
    assert.equal(checkAllJson.total, 4);
    assert.equal(targetHits, 1);
  } finally {
    db.close();
    targetSite.server.close();
    webhookSite.server.close();
  }
});

test('scheduler: exponential backoff, full tick pool drain, and ETag static caching', async () => {
  assert.equal(computeBackoffSeconds(60, 0), 60);
  assert.equal(computeBackoffSeconds(60, 1), 60);
  assert.equal(computeBackoffSeconds(60, 2), 120);
  assert.equal(computeBackoffSeconds(60, 3), 240);
  assert.equal(computeBackoffSeconds(60, 10), 3600);
  assert.equal(computeBackoffSeconds(7200, 3), 7200);

  let slowRelease: (() => void) | null = null;
  const targetSite = await startHttpServer((req, res) => {
    if (req.url === '/slow') {
      new Promise<void>((resolve) => {
        slowRelease = resolve;
      }).then(() => {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<div id="v">ok</div>');
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<div id="v">ok</div>');
  });

  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    adminPassword: null,
    sessionSecret: 'test-secret',
    encryptionSecret: 'test-encryption-secret',
    tokenTtlMs: 600_000,
    allowPrivateNetworks: true,
    checkTickMs: 60_000,
    maxConcurrentChecks: 2,
    requestTimeoutMs: 5000,
    userAgent: 'NotifMe-Test/1.0',
    browserWsEndpoint: null,
    vapidPublicKey: null,
    vapidPrivateKey: null,
    vapidSubject: 'mailto:test@example.com',
    cronSecret: null,
  };

  const db = new NotifMeDB(':memory:');
  const notifier = new NotifierService(db, config);
  const scheduler = new MonitorScheduler(db, notifier, config);
  const app = createApp({ db, notifier, scheduler, config });

  try {
    // 5 due monitors with maxConcurrentChecks = 2 should all drain in a single tick()
    for (let i = 0; i < 5; i++) {
      db.createMonitor({
        name: `M${i}`,
        url: `${targetSite.url}/item-${i}`,
        extractMode: 'css_text',
        selector: '#v',
        conditionOp: 'equals',
        conditionValue: 'ok',
      });
    }
    const checked = await scheduler.tick();
    assert.equal(checked, 5);

    // Static asset ETag -> 304 Not Modified
    const first = await app.request('/styles.css');
    assert.equal(first.status, 200);
    const etag = first.headers.get('etag');
    assert.ok(etag);
    const second = await app.request('/styles.css', {
      headers: { 'If-None-Match': etag },
    });
    assert.equal(second.status, 304);

    // drain() waits for slow in-flight check
    const slowMon = db.createMonitor({
      name: 'Slow',
      url: `${targetSite.url}/slow`,
      extractMode: 'css_text',
      selector: '#v',
      conditionOp: 'equals',
      conditionValue: 'ok',
    });
    const inFlightPromise = scheduler.runMonitorCheck(slowMon.id);
    let drained = false;
    const drainPromise = scheduler.drain(2000).then(() => {
      drained = true;
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(drained, false);
    slowRelease!();
    await Promise.all([inFlightPromise, drainPromise]);
    assert.equal(drained, true);
  } finally {
    db.close();
    targetSite.server.close();
  }
});

test('security & extensibility: token expiry, rate limit, secret redaction, 304, fallbacks, and agent ingest', async () => {
  // 1. Auth token expiry check
  const expiredTok = signAuthToken('pw', 'sec', -1000);
  assert.equal(verifyAuthToken(expiredTok, 'pw', 'sec'), false);
  const validTok = signAuthToken('pw', 'sec', 60_000);
  assert.equal(verifyAuthToken(validTok, 'pw', 'sec'), true);

  // 2. Quiet hours & jitter checks
  assert.equal(computeJitteredSeconds(100, 0), 100);
  const lateNight = new Date('2026-12-25T23:30:00');
  const noon = new Date('2026-12-25T12:00:00');
  assert.equal(isInQuietHours('23:00', '07:00', lateNight), true);
  assert.equal(isInQuietHours('23:00', '07:00', noon), false);

  let targetHits = 0;
  const targetSite = await startHttpServer((req, res) => {
    targetHits++;
    if (req.headers['if-none-match'] === '"v1"') {
      res.writeHead(304, { ETag: '"v1"' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html', ETag: '"v1"' });
    res.end('<html><body><span itemprop="price">$29.99</span></body></html>');
  });

  const receivedAlerts: string[] = [];
  const webhookSite = await startHttpServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedAlerts.push(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200);
      res.end('ok');
    });
  });

  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    adminPassword: 'admin-secret',
    sessionSecret: 'test-session',
    encryptionSecret: 'test-enc-key',
    tokenTtlMs: 600_000,
    allowPrivateNetworks: true,
    checkTickMs: 60_000,
    maxConcurrentChecks: 2,
    requestTimeoutMs: 5000,
    userAgent: 'NotifMe-Test/1.0',
    browserWsEndpoint: null,
    vapidPublicKey: null,
    vapidPrivateKey: null,
    vapidSubject: 'mailto:test@example.com',
    cronSecret: null,
  };

  const db = new NotifMeDB(':memory:', config.encryptionSecret);
  const notifier = new NotifierService(db, config);
  const scheduler = new MonitorScheduler(db, notifier, config);
  const app = createApp({ db, notifier, scheduler, config });

  try {
    // 3. Login rate limit returns 429 after 5 failed attempts
    for (let i = 0; i < 5; i++) {
      const badLogin = await app.request('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '198.51.100.10' },
        body: JSON.stringify({ password: 'wrong' }),
      });
      assert.equal(badLogin.status, 401);
    }
    const lockedLogin = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '198.51.100.10' },
      body: JSON.stringify({ password: 'wrong' }),
    });
    assert.equal(lockedLogin.status, 429);

    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${config.adminPassword}`,
    };

    // 4. Reject invalid channel config on create
    const badCh = await app.request('/api/channels', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Bad', type: 'ntfy', config: {} }),
    });
    assert.equal(badCh.status, 400);

    // 5. Secret redaction & preservation across GET and PATCH
    const chRes = await app.request('/api/channels', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Signed Hook',
        type: 'webhook',
        config: { url: webhookSite.url, secret: 'top-secret-hmac' },
      }),
    });
    assert.equal(chRes.status, 201);
    const { channel: createdCh } = (await chRes.json()) as {
      channel: { id: string; config: { secret: string } };
    };
    assert.equal(createdCh.config.secret, REDACTED_MASK);

    // Updating channel name while keeping masked secret preserves real secret in DB
    const patchCh = await app.request(`/api/channels/${createdCh.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Signed Hook v2',
        config: { url: webhookSite.url, secret: REDACTED_MASK },
      }),
    });
    assert.equal(patchCh.status, 200);
    assert.equal(db.getChannel(createdCh.id)?.config.secret, 'top-secret-hmac');

    // 6. Fallback selector + Conditional GET (ETag / 304)
    const monRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Fallback + 304',
        url: targetSite.url,
        headers: { Authorization: 'Bearer super-secret-api-key' },
        useConditionalGet: true,
        extractMode: 'css_text',
        selector: '#missing-primary',
        selectorFallbacks: ['[itemprop="price"]'],
        transform: 'number',
        conditionOp: 'lt',
        conditionValue: '35',
        channelIds: [createdCh.id],
      }),
    });
    assert.equal(monRes.status, 201);
    const { monitor: createdMon } = (await monRes.json()) as {
      monitor: { id: string; headers: Record<string, string> };
    };
    assert.equal(createdMon.headers.Authorization, REDACTED_MASK);
    assert.equal(db.getMonitor(createdMon.id)?.headers.Authorization, 'Bearer super-secret-api-key');

    const c1 = await scheduler.runMonitorCheck(createdMon.id);
    assert.equal(c1.extractedValue, '29.99');
    assert.equal(c1.conditionMet, true);
    assert.equal(c1.monitor.lastEtag, '"v1"');

    const c2 = await scheduler.runMonitorCheck(createdMon.id);
    assert.equal(c2.monitor.lastStatusCode, 304);
    assert.equal(targetHits, 2);

    // 7. Agent push ingestion mode
    const agentMonRes = await app.request('/api/monitors', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Browser Agent Watch',
        url: 'https://example.com/gated-product',
        fetchMode: 'agent',
        extractMode: 'css_text',
        selector: '#stock',
        conditionOp: 'contains',
        conditionValue: 'In Stock',
        channelIds: [createdCh.id],
      }),
    });
    assert.equal(agentMonRes.status, 201);
    const { monitor: agentMon } = (await agentMonRes.json()) as { monitor: { id: string } };

    // Should not be picked up by scheduler.tick()
    assert.equal(db.listDueMonitors(new Date().toISOString()).some((m) => m.id === agentMon.id), false);

    const ingestRes = await app.request(`/api/monitors/${agentMon.id}/ingest`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ body: '<div id="stock">In Stock</div>', statusCode: 200 }),
    });
    assert.equal(ingestRes.status, 200);
    const ingestJson = (await ingestRes.json()) as { conditionMet: boolean; notified: boolean };
    assert.equal(ingestJson.conditionMet, true);
    assert.equal(ingestJson.notified, true);
    assert.equal(receivedAlerts.length, 2);
  } finally {
    db.close();
    targetSite.server.close();
    webhookSite.server.close();
  }
});
