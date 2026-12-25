import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

export const REDACTED_MASK = '••••••••';

const SECRET_CHANNEL_KEYS = new Set(['pass', 'botToken', 'token', 'secret']);
const SECRET_HEADER_KEYS = new Set([
  'authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'proxy-authorization',
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    result = (result << 8) + num;
  }
  return result >>> 0;
}

function isPrivateIPv4(ip: string): boolean {
  const num = ipv4ToInt(ip);
  if (num === null) return true;

  const ranges: Array<[number, number]> = [
    [0x00000000, 0x00ffffff], // 0.0.0.0/8
    [0x0a000000, 0x0affffff], // 10.0.0.0/8
    [0x64400000, 0x647fffff], // 100.64.0.0/10 (CGNAT)
    [0x7f000000, 0x7fffffff], // 127.0.0.0/8
    [0xa9fe0000, 0xa9feffff], // 169.254.0.0/16 (Link-local / Cloud metadata)
    [0xac100000, 0xac1fffff], // 172.16.0.0/12
    [0xc0000000, 0xc00000ff], // 192.0.0.0/24
    [0xc0a80000, 0xc0a8ffff], // 192.168.0.0/16
    [0xc6120000, 0xc613ffff], // 198.18.0.0/15
    [0xe0000000, 0xffffffff], // Multicast / Reserved
  ];

  return ranges.some(([start, end]) => num >= start && num <= end);
}

export function isPrivateIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  if (net.isIPv4(normalized)) {
    return isPrivateIPv4(normalized);
  }
  if (net.isIPv6(normalized)) {
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice(7);
      if (net.isIPv4(mapped)) return isPrivateIPv4(mapped);
    }
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
    if (
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb')
    ) {
      return true;
    }
    if (normalized.startsWith('ff')) return true;
    return false;
  }
  return true;
}

/** Validates that a hostname does not resolve to private, loopback, or metadata IP ranges. */
export async function assertSafeHost(
  rawHost: string,
  allowPrivateNetworks: boolean
): Promise<string[]> {
  const host = rawHost.replace(/^\[|\]$/g, '').trim().toLowerCase();
  if (!host) {
    throw new Error('Hostname is required');
  }
  if (allowPrivateNetworks) {
    return [];
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
    throw new Error('Access to local hostnames is blocked');
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) {
      throw new Error('Access to private or reserved IP addresses is blocked');
    }
    return [host];
  }
  const records = await dns.lookup(host, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`Could not resolve hostname: ${host}`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error(`Resolved IP (${rec.address}) is private or reserved`);
    }
  }
  return records.map((r) => r.address);
}

/**
 * Validates that an outbound URL uses HTTP(S) and does not resolve to
 * loopback, link-local, cloud metadata, or private network ranges unless enabled.
 */
export async function validateOutboundUrl(
  rawUrl: string,
  allowPrivateNetworks: boolean
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL format');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  if (!parsed.hostname) {
    throw new Error('URL hostname is required');
  }

  await assertSafeHost(parsed.hostname, allowPrivateNetworks);
  return parsed;
}

/**
 * Socket-level DNS lookup guard to prevent DNS rebinding (TOCTOU) between
 * URL validation and TCP connection inside undici/Node HTTP agents.
 */
export function createSafeLookup(allowPrivateNetworks: boolean) {
  return (
    hostname: string,
    options: { all?: boolean; family?: number },
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number
    ) => void
  ): void => {
    void (async () => {
      try {
        const cleanHost = hostname.replace(/^\[|\]$/g, '').trim().toLowerCase();
        if (net.isIP(cleanHost)) {
          if (!allowPrivateNetworks && isPrivateIp(cleanHost)) {
            throw new Error(`Blocked private IP connection (${cleanHost})`);
          }
          const fam = net.isIPv6(cleanHost) ? 6 : 4;
          if (options?.all) {
            callback(null, [{ address: cleanHost, family: fam }]);
          } else {
            callback(null, cleanHost, fam);
          }
          return;
        }

        const records = await dns.lookup(cleanHost, {
          all: true,
          family: options?.family === 4 || options?.family === 6 ? options.family : 0,
        });
        if (!records || records.length === 0) {
          throw new Error(`Could not resolve hostname: ${cleanHost}`);
        }
        if (!allowPrivateNetworks) {
          for (const rec of records) {
            if (isPrivateIp(rec.address)) {
              throw new Error(`Resolved IP (${rec.address}) is private or reserved`);
            }
          }
        }
        if (options?.all) {
          callback(null, records);
        } else {
          callback(null, records[0].address, records[0].family);
        }
      } catch (err) {
        callback(err as NodeJS.ErrnoException, '');
      }
    })();
  };
}

/** Constant-time string comparison using SHA-256 digests to avoid length leaks. */
export function safeCompare(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function signAuthToken(
  password: string,
  secret: string,
  ttlMs = 14 * 24 * 60 * 60 * 1000
): string {
  const now = Date.now();
  const payload = Buffer.from(JSON.stringify({ v: 1, iat: now, exp: now + ttlMs })).toString(
    'base64url'
  );
  const sig = crypto
    .createHmac('sha256', secret + ':' + password)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyAuthToken(token: string, password: string, secret: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret + ':' + password)
    .update(payload)
    .digest('base64url');
  if (!safeCompare(sig, expectedSig)) return false;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      exp?: unknown;
    };
    if (typeof parsed.exp !== 'number' || !Number.isFinite(parsed.exp) || parsed.exp <= Date.now()) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function deriveKey(secret: string): Buffer {
  return crypto.createHash('sha256').update(`notifme-aes-v1:${secret}`).digest();
}

export function encryptValue(plaintext: string, secret: string): string {
  if (!plaintext || plaintext.startsWith('enc:v1:')) return plaintext;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(secret), iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

export function decryptValue(stored: string, secret: string): string {
  if (!stored || !stored.startsWith('enc:v1:')) return stored;
  const parts = stored.split(':');
  if (parts.length !== 5) return stored;
  try {
    const iv = Buffer.from(parts[2], 'base64url');
    const tag = Buffer.from(parts[3], 'base64url');
    const ciphertext = Buffer.from(parts[4], 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', deriveKey(secret), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

export function encryptChannelConfig(
  cfg: Record<string, unknown>,
  secret: string
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...cfg };
  for (const key of SECRET_CHANNEL_KEYS) {
    if (typeof out[key] === 'string' && out[key]) {
      out[key] = encryptValue(String(out[key]), secret);
    }
  }
  return out;
}

export function decryptChannelConfig(
  cfg: Record<string, unknown>,
  secret: string
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...cfg };
  for (const key of SECRET_CHANNEL_KEYS) {
    if (typeof out[key] === 'string' && out[key]) {
      out[key] = decryptValue(String(out[key]), secret);
    }
  }
  return out;
}

export function redactChannelConfig(cfg: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...cfg };
  for (const key of SECRET_CHANNEL_KEYS) {
    if (typeof out[key] === 'string' && out[key]) {
      out[key] = REDACTED_MASK;
    }
  }
  return out;
}

export function mergeRedactedChannelConfig(
  incoming: Record<string, unknown>,
  existingDecrypted: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...incoming };
  for (const key of SECRET_CHANNEL_KEYS) {
    if (out[key] === REDACTED_MASK) {
      if (existingDecrypted[key] !== undefined) {
        out[key] = existingDecrypted[key];
      } else {
        delete out[key];
      }
    }
  }
  return out;
}

export function encryptMonitorHeaders(
  headers: Record<string, string>,
  secret: string
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SECRET_HEADER_KEYS.has(k.toLowerCase()) && v ? encryptValue(v, secret) : v;
  }
  return out;
}

export function decryptMonitorHeaders(
  headers: Record<string, string>,
  secret: string
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SECRET_HEADER_KEYS.has(k.toLowerCase()) && v ? decryptValue(v, secret) : v;
  }
  return out;
}

export function redactMonitorHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SECRET_HEADER_KEYS.has(k.toLowerCase()) && v ? REDACTED_MASK : v;
  }
  return out;
}

export function mergeRedactedMonitorHeaders(
  incoming: Record<string, string>,
  existingDecrypted: Record<string, string>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(incoming)) {
    if (v === REDACTED_MASK && existingDecrypted[k] !== undefined) {
      out[k] = existingDecrypted[k];
    } else {
      out[k] = v;
    }
  }
  return out;
}

/** Per-IP failed login tracker to mitigate brute-force password attempts. */
export class LoginRateLimiter {
  private attempts = new Map<string, { count: number; resetAt: number; lockedUntil: number }>();

  constructor(
    private maxAttempts = 5,
    private windowMs = 15 * 60_000,
    private lockMs = 60_000
  ) {}

  checkBlocked(key: string, now = Date.now()): { blocked: boolean; retryAfterSec: number } {
    const entry = this.attempts.get(key);
    if (!entry) return { blocked: false, retryAfterSec: 0 };
    if (entry.lockedUntil > now) {
      return { blocked: true, retryAfterSec: Math.ceil((entry.lockedUntil - now) / 1000) };
    }
    if (entry.resetAt <= now) {
      this.attempts.delete(key);
    }
    return { blocked: false, retryAfterSec: 0 };
  }

  recordFailure(key: string, now = Date.now()): void {
    if (this.attempts.size > 1000) {
      this.attempts.clear();
    }
    const existing = this.attempts.get(key);
    if (!existing || existing.resetAt <= now) {
      this.attempts.set(key, { count: 1, resetAt: now + this.windowMs, lockedUntil: 0 });
      return;
    }
    existing.count += 1;
    if (existing.count >= this.maxAttempts) {
      existing.lockedUntil = now + this.lockMs;
    }
  }

  reset(key: string): void {
    this.attempts.delete(key);
  }
}
