import express from 'express';
import cookieParser from 'cookie-parser';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { config } from './config.js';
import './db.js';
import authRoutes from './routes/auth.js';
import adminRoutes from './routes/admin.js';
import teacherRoutes from './routes/teacher.js';
import portalRoutes from './routes/portal.js';
import { audit } from './middleware/audit.js';
import {
  rateLimit,
  resolveTrustProxy,
  setRateLimitViolationHandler,
} from './middleware/rateLimit.js';

export const CONTENT_SECURITY_POLICY =
  "default-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'";

export function securityHeaders(req, res, next) {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': CONTENT_SECURITY_POLICY,
  });
  next();
}

export const app = express();
// R06: Do not blindly trust forwarded IPs; configure via TRUST_PROXY (e.g. 1 behind Render/Nginx).
app.set('trust proxy', resolveTrustProxy(process.env.TRUST_PROXY));
app.disable('x-powered-by');
app.use(securityHeaders);

setRateLimitViolationHandler((req, details) => audit(req, 'security.rate_limit_exceeded', details));

// R06: Enforce global API quota before expensive JSON body parsing.
app.use('/api', rateLimit('api'));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

app.get('/api/health', (req, res) => res.json({ ok: true }));
app.use('/api/auth', authRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/teacher', teacherRoutes);
app.use('/api/portal', portalRoutes);
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

// Serve the built React app when present (production mode).
if (fs.existsSync(config.clientDist)) {
  app.use(express.static(config.clientDist));
  app.get('*', (req, res) => res.sendFile(path.join(config.clientDist, 'index.html')));
}

// Central error handler (multer errors, bad JSON, etc.)
app.use((err, req, res, next) => {
  console.error(err);
  const status = err.status || (err.code === 'LIMIT_FILE_SIZE' ? 413 : 500);
  res.status(status).json({ error: status === 500 ? 'Server error' : err.message });
});

const isEntrypoint =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isEntrypoint) {
  const server = app.listen(config.port, () => {
    console.log(`TuitionHub API running on http://localhost:${config.port}`);
  });
  // R06: Bound request/header timeouts to protect against slow-request resource exhaustion.
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
}
