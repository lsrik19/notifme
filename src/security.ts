import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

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
    // fc00::/7 (ULA) and fe80::/10 (link-local)
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
    if (
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb')
    ) {
      return true;
    }
    if (normalized.startsWith('ff')) return true; // Multicast
    return false;
  }
  return true;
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

  if (allowPrivateNetworks) {
    return parsed;
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
    throw new Error('Access to local hostnames is blocked');
  }

  if (net.isIP(host)) {
    if (isPrivateIp(host)) {
      throw new Error('Access to private or reserved IP addresses is blocked');
    }
    return parsed;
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

  return parsed;
}

/** Constant-time string comparison using SHA-256 digests to avoid length leaks. */
export function safeCompare(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function signAuthToken(password: string, secret: string): string {
  const payload = Buffer.from(JSON.stringify({ v: 1, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret + ':' + password).update(payload).digest('base64url');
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
  return safeCompare(sig, expectedSig);
}
