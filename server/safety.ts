import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export class SafetyError extends Error {
  code: 'INVALID_URL' | 'BLOCKED_ADDRESS' | 'TIMEOUT' | 'NETWORK_ERROR';
  constructor(
    message: string,
    code: 'INVALID_URL' | 'BLOCKED_ADDRESS' | 'TIMEOUT' | 'NETWORK_ERROR'
  ) {
    super(message);
    this.name = 'SafetyError';
    this.code = code;
  }
}

export interface ValidatedTarget {
  url: URL;
  pinnedIp: string;
  family: 4 | 6;
}

export interface SafeHttpResponse {
  statusCode: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  contentType: string;
  latencyMs: number;
  truncated: boolean;
}

const MAX_BODY_BYTES = 1.5 * 1024 * 1024;
const PER_HOP_TIMEOUT_MS = 8000;
const USER_AGENT =
  'Mozilla/5.0 (compatible; LinkDetective/1.0; +https://localhost) AppleWebKit/537.36';

export function normalizeInputUrl(raw: string): URL {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new SafetyError('Paste a web address to analyze.', 'INVALID_URL');
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SafetyError('That does not look like a valid web address.', 'INVALID_URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SafetyError(
      `Only http:// and https:// web addresses can be checked (received "${parsed.protocol}").`,
      'INVALID_URL'
    );
  }

  if (parsed.username || parsed.password) {
    throw new SafetyError(
      'Web addresses containing embedded username or password credentials are blocked.',
      'INVALID_URL'
    );
  }

  if (!parsed.hostname) {
    throw new SafetyError('The web address is missing a valid website name.', 'INVALID_URL');
  }

  return parsed;
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;

  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;

  return false;
}

function isBlockedIpv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '');

  if (ip === '::' || ip === '::1') return true;

  if (ip.startsWith('::ffff:')) {
    const tail = ip.slice(7);
    if (net.isIPv4(tail)) {
      return isBlockedIpv4(tail);
    }
    const hexParts = tail.split(':');
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0], 16);
      const lo = Number.parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isBlockedIpv4(ipv4);
      }
    }
    return true;
  }

  if (/^f[cd][0-9a-f]{2}:/.test(ip)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(ip)) return true;
  if (ip.startsWith('ff')) return true;
  if (ip.startsWith('2001:db8:')) return true;

  return false;
}

export function isBlockedIp(ip: string): boolean {
  const cleaned = ip.replace(/^\[|\]$/g, '');
  const version = net.isIP(cleaned);
  if (version === 4) return isBlockedIpv4(cleaned);
  if (version === 6) return isBlockedIpv6(cleaned);
  return true;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
]);

export async function validateTargetUrl(url: URL): Promise<ValidatedTarget> {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SafetyError('Blocked unsupported URL scheme.', 'BLOCKED_ADDRESS');
  }

  if (url.username || url.password) {
    throw new SafetyError('URLs with embedded credentials are blocked.', 'BLOCKED_ADDRESS');
  }

  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new SafetyError(
      'Private, local, or internal network addresses cannot be inspected.',
      'BLOCKED_ADDRESS'
    );
  }

  const literalVersion = net.isIP(host);
  if (literalVersion === 4 || literalVersion === 6) {
    if (isBlockedIp(host)) {
      throw new SafetyError(
        'Private, loopback, and reserved IP addresses cannot be inspected.',
        'BLOCKED_ADDRESS'
      );
    }
    return { url, pinnedIp: host, family: literalVersion };
  }

  let records: { address: string; family: number }[];
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new SafetyError(
      `Could not find website "${host}". Check the spelling and try again.`,
      'NETWORK_ERROR'
    );
  }

  if (!records || records.length === 0) {
    throw new SafetyError(`No network address found for "${host}".`, 'NETWORK_ERROR');
  }

  for (const record of records) {
    if (isBlockedIp(record.address)) {
      throw new SafetyError(
        `"${host}" points to a private or restricted network address and was blocked.`,
        'BLOCKED_ADDRESS'
      );
    }
  }

  const preferred = records.find((r) => r.family === 4) ?? records[0];
  return {
    url,
    pinnedIp: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
  };
}

const SAFE_HEADER_KEYS = [
  'location',
  'content-type',
  'content-length',
  'content-disposition',
  'server',
  'cache-control',
  'x-frame-options',
  'content-security-policy',
  'strict-transport-security',
  'referrer-policy',
  'refresh',
];

function createPinnedLookup(target: ValidatedTarget) {
  return (
    _hostname: string,
    opts: unknown,
    callback: (err: NodeJS.ErrnoException | null, address: string, family: number) => void
  ) => {
    if (typeof opts === 'object' && opts !== null && (opts as { all?: boolean }).all) {
      (callback as unknown as (
        err: NodeJS.ErrnoException | null,
        addresses: { address: string; family: number }[]
      ) => void)(null, [{ address: target.pinnedIp, family: target.family }]);
      return;
    }
    callback(null, target.pinnedIp, target.family);
  };
}

export async function safeFetchHop(
  target: ValidatedTarget,
  remainingMs: number
): Promise<SafeHttpResponse> {
  const timeoutMs = Math.max(1000, Math.min(PER_HOP_TIMEOUT_MS, remainingMs));
  const isHttps = target.url.protocol === 'https:';
  const transport = isHttps ? https : http;
  const startedAt = Date.now();

  return new Promise<SafeHttpResponse>((resolve, reject) => {
    const req = transport.request(
      {
        protocol: target.url.protocol,
        hostname: target.url.hostname.replace(/^\[|\]$/g, ''),
        port: target.url.port ? Number.parseInt(target.url.port, 10) : isHttps ? 443 : 80,
        path: `${target.url.pathname}${target.url.search}`,
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.8',
          'Accept-Encoding': 'identity',
          Connection: 'close',
        },
        lookup: createPinnedLookup(target),
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const statusText = res.statusMessage ?? '';
        const headers: Record<string, string> = {};

        for (const key of SAFE_HEADER_KEYS) {
          const val = res.headers[key];
          if (typeof val === 'string') {
            headers[key] = val.slice(0, 500);
          } else if (Array.isArray(val) && val.length > 0) {
            headers[key] = val.join(', ').slice(0, 500);
          }
        }

        const contentType = (headers['content-type'] ?? '').toLowerCase();
        const isRedirect = statusCode >= 300 && statusCode < 400 && Boolean(headers['location']);
        const isTextLike =
          contentType.includes('text/') ||
          contentType.includes('html') ||
          contentType.includes('xml') ||
          contentType.includes('json') ||
          contentType.includes('javascript') ||
          contentType === '';

        if (isRedirect || !isTextLike) {
          res.resume();
          resolve({
            statusCode,
            statusText,
            headers,
            body: '',
            contentType: headers['content-type'] ?? 'unknown',
            latencyMs: Date.now() - startedAt,
            truncated: false,
          });
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;

        res.on('data', (chunk: Buffer) => {
          if (totalBytes + chunk.length > MAX_BODY_BYTES) {
            const allowed = MAX_BODY_BYTES - totalBytes;
            if (allowed > 0) {
              chunks.push(chunk.subarray(0, allowed));
              totalBytes += allowed;
            }
            truncated = true;
            res.destroy();
            return;
          }
          chunks.push(chunk);
          totalBytes += chunk.length;
        });

        const finish = () => {
          resolve({
            statusCode,
            statusText,
            headers,
            body: Buffer.concat(chunks).toString('utf-8'),
            contentType: headers['content-type'] ?? 'text/html',
            latencyMs: Date.now() - startedAt,
            truncated,
          });
        };

        res.on('end', finish);
        res.on('close', finish);
        res.on('error', () => finish());
      }
    );

    req.on('timeout', () => {
      req.destroy();
      reject(new SafetyError(`Request to "${target.url.hostname}" timed out.`, 'TIMEOUT'));
    });

    req.on('error', (err) => {
      const msg = err.message || 'Connection failed';
      if (msg.toLowerCase().includes('timeout')) {
        reject(new SafetyError(`Request to "${target.url.hostname}" timed out.`, 'TIMEOUT'));
      } else {
        reject(
          new SafetyError(
            `Could not connect to "${target.url.hostname}". (${msg})`,
            'NETWORK_ERROR'
          )
        );
      }
    });

    req.end();
  });
}

// Safe HEAD-only check to verify whether a candidate download URL serves an actual file
export async function safeHeadCheck(
  rawUrl: string,
  timeoutMs = 3500
): Promise<{
  statusCode: number;
  contentType: string | null;
  contentLength: number | null;
  contentDisposition: string | null;
  blocked?: boolean;
}> {
  const parsed = new URL(rawUrl);
  const validated = await validateTargetUrl(parsed);
  const isHttps = validated.url.protocol === 'https:';
  const transport = isHttps ? https : http;

  return new Promise((resolve, reject) => {
    const req = transport.request(
      {
        protocol: validated.url.protocol,
        hostname: validated.url.hostname.replace(/^\[|\]$/g, ''),
        port: validated.url.port ? Number.parseInt(validated.url.port, 10) : isHttps ? 443 : 80,
        path: `${validated.url.pathname}${validated.url.search}`,
        method: 'HEAD',
        timeout: timeoutMs,
        headers: {
          'User-Agent': USER_AGENT,
          Connection: 'close',
        },
        lookup: createPinnedLookup(validated),
      },
      (res) => {
        res.resume();
        const rawLen = res.headers['content-length'];
        const parsedLen =
          typeof rawLen === 'string' && /^\d+$/.test(rawLen) ? Number.parseInt(rawLen, 10) : null;
        resolve({
          statusCode: res.statusCode ?? 0,
          contentType:
            typeof res.headers['content-type'] === 'string'
              ? res.headers['content-type'].slice(0, 200)
              : null,
          contentLength: parsedLen,
          contentDisposition:
            typeof res.headers['content-disposition'] === 'string'
              ? res.headers['content-disposition'].slice(0, 260)
              : null,
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      reject(new SafetyError('Download check timed out.', 'TIMEOUT'));
    });
    req.on('error', (err) => reject(new SafetyError(err.message || 'Check failed', 'NETWORK_ERROR')));
    req.end();
  });
}

// In-memory per-IP rate limiter (allows batch scans smoothly)
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 35;
const requestLog = new Map<string, number[]>();

export function checkRateLimit(clientKey: string): boolean {
  const now = Date.now();
  const existing = requestLog.get(clientKey) ?? [];
  const fresh = existing.filter((ts) => now - ts < RATE_WINDOW_MS);
  if (fresh.length >= RATE_MAX_REQUESTS) {
    requestLog.set(clientKey, fresh);
    return false;
  }
  fresh.push(now);
  requestLog.set(clientKey, fresh);
  if (requestLog.size > 500) {
    for (const [key, list] of requestLog.entries()) {
      if (list.every((ts) => now - ts >= RATE_WINDOW_MS)) {
        requestLog.delete(key);
      }
    }
  }
  return true;
}
