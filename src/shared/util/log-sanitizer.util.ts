const CIRCULAR_REFERENCE = '[Circular]';
const REDACTED = '[REDACTED]';

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSensitiveKey(key: string): boolean {
  const normalizedKey = normalizeKey(key);
  return (
    normalizedKey.includes('password') ||
    normalizedKey.includes('token') ||
    normalizedKey.includes('secret') ||
    normalizedKey.includes('authorization') ||
    normalizedKey.includes('cookie') ||
    normalizedKey === 'otp' ||
    normalizedKey.endsWith('otp') ||
    normalizedKey === 'apikey' ||
    normalizedKey.endsWith('apikey') ||
    // activation codes prove email ownership
    normalizedKey.includes('activationcode')
  );
}

/**
 * Query parameter names that carry one-time secrets in URLs, for example
 * `GET /users/email-change/verify?code=`, the legacy `?token=` alias and
 * Auth0 password-reset `?ticket=` values pasted into API calls.
 */
function isSensitiveQueryKey(key: string): boolean {
  const normalizedKey = normalizeKey(key);
  return (
    normalizedKey === 'code' ||
    normalizedKey === 'ticket' ||
    isSensitiveKey(key)
  );
}

function sanitizeValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || value === undefined) {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, seen));
  }

  if (value instanceof Date) {
    return value.toISOString();
  }

  if (typeof value !== 'object') {
    return value;
  }

  if (Buffer.isBuffer(value)) {
    return `[Buffer:${value.length}]`;
  }

  // Values such as Prisma Decimal serialize through toJSON; keep that output
  // instead of walking their internal fields.
  const toJSON = (value as { toJSON?: unknown }).toJSON;
  if (typeof toJSON === 'function') {
    const serialized: unknown = toJSON.call(value);
    if (serialized !== value) {
      return sanitizeValue(serialized, seen);
    }
  }

  if (seen.has(value)) {
    return CIRCULAR_REFERENCE;
  }

  seen.add(value);

  const source = value as Record<string, unknown>;
  const sanitized: Record<string, unknown> = {};

  for (const [key, nestedValue] of Object.entries(source)) {
    if (isSensitiveKey(key)) {
      sanitized[key] = REDACTED;
      continue;
    }

    sanitized[key] = sanitizeValue(nestedValue, seen);
  }

  return sanitized;
}

export function sanitizeForLogging(value: unknown): unknown {
  return sanitizeValue(value, new WeakSet<object>());
}

/**
 * Redacts secret-bearing query parameter values from a request URL before it
 * is logged. The path and other parameters are kept as they are.
 * @param url request URL such as `req.originalUrl`
 * @returns the URL with sensitive query values replaced by `[REDACTED]`
 */
export function sanitizeUrlForLogging(url: string | undefined): string {
  if (typeof url !== 'string') return '';
  const queryStart = url.indexOf('?');
  if (queryStart === -1) return url;
  const query = url
    .slice(queryStart + 1)
    .split('&')
    .map((pair) => {
      const separator = pair.indexOf('=');
      if (separator === -1) return pair;
      const rawKey = pair.slice(0, separator);
      let key = rawKey;
      try {
        key = decodeURIComponent(rawKey);
      } catch {
        // keep the raw key when it is not valid percent-encoding
      }
      return isSensitiveQueryKey(key) ? `${rawKey}=${REDACTED}` : pair;
    })
    .join('&');
  return `${url.slice(0, queryStart)}?${query}`;
}
