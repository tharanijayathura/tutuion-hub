// =====================================================================
// CONTROL SEAM - MEMBER 6: Rate limiting & abuse protection
// ---------------------------------------------------------------------
// BASELINE: no limiting. Used on /register, /login and upload routes.
// TODO(Member 6): per-IP / per-user request limits (sliding window),
// 429 responses with Retry-After, stricter limits for login/register.
// =====================================================================

const windows = new Map();
const limits = {
  login: { max: 10, windowMs: 15 * 60 * 1000 },
  register: { max: 5, windowMs: 60 * 60 * 1000 },
  upload: { max: 20, windowMs: 60 * 60 * 1000 },
  api: { max: 120, windowMs: 60 * 1000 },
};

export const rateLimit = (bucket) => (req, res, next) => {
  const policy = limits[bucket] || limits.api;
  const key = `${bucket}:${req.ip}`;
  const now = Date.now();
  const entry = windows.get(key);
  if (!entry || now - entry.startedAt >= policy.windowMs) {
    windows.set(key, { startedAt: now, count: 1 });
    return next();
  }
  entry.count += 1;
  if (entry.count > policy.max) {
    const retry = Math.ceil((policy.windowMs - (now - entry.startedAt)) / 1000);
    res.set('Retry-After', String(retry));
    return res.status(429).json({ error: 'Too many requests', retryAfterSeconds: retry });
  }
  next();
};
