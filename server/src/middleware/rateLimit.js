// R06 – API Security and Availability Protection (Member 6: Jayathura M.W.G.T – 225045D)
// Policy section 3.6: configurable global and endpoint-specific rate limits,
// verified client IP or authenticated user ID, HTTP 429 + Retry-After (RFC 6585),
// bounded counter storage, and rate-limited violation logging.

let auditFnPromise = null;
function logRateLimitViolation(req, details) {
  if (process.env.NODE_ENV === 'test') return;
  auditFnPromise = auditFnPromise || import('./audit.js').then((m) => m.audit).catch(() => null);
  auditFnPromise
    .then((audit) => (audit ? audit(req, 'rate_limit.exceeded', details) : null))
    .catch(() => {});
}

export const RATE_LIMIT_BUCKETS = {
  api: {
    max: Number(process.env.RATE_LIMIT_API_MAX) || 100,
    windowMs: Number(process.env.RATE_LIMIT_API_WINDOW_MS) || 60 * 1000,
    keyBy: 'ip',
  },
  register: {
    max: Number(process.env.RATE_LIMIT_REGISTER_MAX) || 5,
    windowMs: Number(process.env.RATE_LIMIT_REGISTER_WINDOW_MS) || 15 * 60 * 1000,
    keyBy: 'ip',
  },
  login: {
    max: Number(process.env.RATE_LIMIT_LOGIN_MAX) || 20,
    windowMs: Number(process.env.RATE_LIMIT_LOGIN_WINDOW_MS) || 15 * 60 * 1000,
    keyBy: 'ip',
  },
  upload: {
    max: Number(process.env.RATE_LIMIT_UPLOAD_MAX) || 10,
    windowMs: Number(process.env.RATE_LIMIT_UPLOAD_WINDOW_MS) || 15 * 60 * 1000,
    keyBy: 'user',
  },
};

const MAX_COUNTER_ENTRIES = 10000;
const store = new Map();
let now = () => Date.now();

export function _setClock(clock) {
  now = clock || (() => Date.now());
}

export function _reset() {
  store.clear();
}

function resolveClientKey(req, keyBy) {
  if (keyBy === 'user' && req.user?.id) {
    return `user:${req.user.id}`;
  }
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return `ip:${ip}`;
}

function pruneIfNeeded(current) {
  if (store.size < MAX_COUNTER_ENTRIES) return;
  for (const [k, entry] of store) {
    if (entry.resetAt <= current) {
      store.delete(k);
    }
    if (store.size < MAX_COUNTER_ENTRIES) return;
  }
  // Evict oldest entry if still at capacity.
  const oldestKey = store.keys().next().value;
  if (oldestKey !== undefined) store.delete(oldestKey);
}

export const rateLimit = (bucket = 'api', overrides = null) => {
  const cfg = overrides || RATE_LIMIT_BUCKETS[bucket] || RATE_LIMIT_BUCKETS.api;

  return (req, res, next) => {
    const current = now();
    const clientKey = resolveClientKey(req, cfg.keyBy);
    const storeKey = `${bucket}:${clientKey}`;

    let entry = store.get(storeKey);
    if (!entry || entry.resetAt <= current) {
      pruneIfNeeded(current);
      entry = { count: 0, resetAt: current + cfg.windowMs, logged: false };
      store.set(storeKey, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, cfg.max - entry.count);
    const retryAfterSeconds = Math.max(1, Math.ceil((entry.resetAt - current) / 1000));

    res.set({
      'X-RateLimit-Limit': String(cfg.max),
      'X-RateLimit-Remaining': String(remaining),
      'X-RateLimit-Reset': String(Math.ceil(entry.resetAt / 1000)),
    });

    if (entry.count > cfg.max) {
      res.set('Retry-After', String(retryAfterSeconds));
      // Log at most once per window per client to avoid audit log flooding.
      if (!entry.logged) {
        entry.logged = true;
        logRateLimitViolation(req, {
          bucket,
          limit: cfg.max,
          path: req.originalUrl,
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
