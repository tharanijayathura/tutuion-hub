const MINUTE_MS = 60 * 1000;
const FIFTEEN_MINUTES_MS = 15 * MINUTE_MS;
const DEFAULT_MAX_ENTRIES = 10_000;
const DEFAULT_LOG_COOLDOWN_MS = 60 * 1000;
const CLEANUP_INTERVAL_MS = 5 * MINUTE_MS;

export const RATE_LIMIT_DEFAULTS = Object.freeze({
  api: Object.freeze({ max: 100, windowMs: MINUTE_MS, keyBy: 'ip' }),
  register: Object.freeze({ max: 5, windowMs: FIFTEEN_MINUTES_MS, keyBy: 'ip' }),
  login: Object.freeze({ max: 20, windowMs: FIFTEEN_MINUTES_MS, keyBy: 'ip' }),
  upload: Object.freeze({ max: 10, windowMs: FIFTEEN_MINUTES_MS, keyBy: 'user' }),
});

const defaultStore = new Map();
let globalViolationHandler = null;

function parsePositiveInt(value, fallback) {
  if (typeof value === 'number' && Number.isInteger(value) && value > 0) {
    return value;
  }
  if (typeof value === 'string' && /^[1-9]\d*$/.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return fallback;
}

/**
 * Resolves Express `trust proxy` securely.
 * Defaults to `false` so untrusted X-Forwarded-For headers cannot bypass IP quotas.
 * Behind a known reverse proxy (e.g. Render/Nginx), set TRUST_PROXY=1.
 */
export function resolveTrustProxy(rawValue) {
  if (rawValue === undefined || rawValue === null || rawValue === false) {
    return false;
  }
  if (typeof rawValue === 'number') {
    return Number.isInteger(rawValue) && rawValue > 0 ? rawValue : false;
  }
  const normalized = String(rawValue).trim().toLowerCase();
  if (!normalized || normalized === 'false' || normalized === '0') {
    return false;
  }
  if (normalized === 'true') {
    return 1;
  }
  if (/^[1-9]\d*$/.test(normalized)) {
    return Number.parseInt(normalized, 10);
  }
  if (['loopback', 'linklocal', 'uniquelocal'].includes(normalized)) {
    return normalized;
  }
  return false;
}

export function getBucketConfig(bucket, overrides = {}) {
  const base = RATE_LIMIT_DEFAULTS[bucket] || RATE_LIMIT_DEFAULTS.api;
  const envPrefix = `RATE_LIMIT_${String(bucket || 'api').toUpperCase()}`;
  return {
    max: parsePositiveInt(overrides.max ?? process.env[`${envPrefix}_MAX`], base.max),
    windowMs: parsePositiveInt(overrides.windowMs ?? process.env[`${envPrefix}_WINDOW_MS`], base.windowMs),
    keyBy: overrides.keyBy || base.keyBy,
  };
}

export function setRateLimitViolationHandler(handler) {
  globalViolationHandler = typeof handler === 'function' ? handler : null;
}

export function resetRateLimitStore(store = defaultStore) {
  store.clear();
}

function resolveClientIdentity(req, keyBy) {
  if (keyBy === 'user' && req.user?.id !== undefined && req.user?.id !== null) {
    return `user:${req.user.id}`;
  }
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return `ip:${ip}`;
}

function pruneAndBoundStore(store, now, maxEntries) {
  for (const [key, entry] of store.entries()) {
    if (entry.resetAt <= now) {
      store.delete(key);
    }
  }
  while (store.size >= maxEntries) {
    const oldestKey = store.keys().next().value;
    if (oldestKey === undefined) break;
    store.delete(oldestKey);
  }
}

function notifyViolation(handler, req, details) {
  if (!handler) return;
  try {
    Promise.resolve(handler(req, details)).catch(() => {
      // Never allow audit/logging failures to disrupt a 429 response.
    });
  } catch {
    // Synchronous handler errors are swallowed to preserve availability.
  }
}

const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of defaultStore.entries()) {
    if (entry.resetAt <= now) {
      defaultStore.delete(key);
    }
  }
}, CLEANUP_INTERVAL_MS);
cleanupTimer.unref();

export const rateLimit = (bucket = 'api', options = {}) => {
  const store = options.store || defaultStore;
  const maxEntries = parsePositiveInt(
    options.maxEntries ?? process.env.RATE_LIMIT_MAX_ENTRIES,
    DEFAULT_MAX_ENTRIES
  );
  const logCooldownMs = parsePositiveInt(
    options.logCooldownMs ?? process.env.RATE_LIMIT_LOG_COOLDOWN_MS,
    DEFAULT_LOG_COOLDOWN_MS
  );
  const nowFn = typeof options.now === 'function' ? options.now : Date.now;

  return (req, res, next) => {
    const cfg = getBucketConfig(bucket, options);
    const now = nowFn();
    const clientKey = resolveClientIdentity(req, cfg.keyBy);
    const storeKey = `${bucket}:${clientKey}`;

    let entry = store.get(storeKey);
    if (!entry || entry.resetAt <= now) {
      if (store.size >= maxEntries) {
        pruneAndBoundStore(store, now, maxEntries);
      }
      entry = {
        count: 0,
        resetAt: now + cfg.windowMs,
        violations: 0,
        lastLoggedAt: 0,
      };
      store.set(storeKey, entry);
    }

    entry.count += 1;
    const resetEpochSeconds = Math.ceil(entry.resetAt / 1000);
    res.set('X-RateLimit-Limit', String(cfg.max));
    res.set('X-RateLimit-Remaining', String(Math.max(0, cfg.max - entry.count)));
    res.set('X-RateLimit-Reset', String(resetEpochSeconds));

    if (entry.count > cfg.max) {
      const retryAfterSeconds = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.set('Retry-After', String(retryAfterSeconds));

      entry.violations += 1;
      if (entry.lastLoggedAt === 0 || now - entry.lastLoggedAt >= logCooldownMs) {
        entry.lastLoggedAt = now;
        const handler = options.onViolation || globalViolationHandler;
        notifyViolation(handler, req, {
          bucket,
          key: clientKey,
          limit: cfg.max,
          windowMs: cfg.windowMs,
          violations: entry.violations,
          retryAfterSeconds,
          method: req.method,
          path: req.originalUrl || req.url,
        });
      }

      return res.status(429).json({
        error: 'Too many requests. Please try again later.',
        retryAfterSeconds,
      });
    }

    return next();
  };
};
