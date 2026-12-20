import express from 'express';
import cookieParser from 'cookie-parser';
import fs from 'fs';
import path from 'path';
import { config } from './config.js';
import './db.js';
import authRoutes from './routes/auth.js';
import adminRoutes from './routes/admin.js';
import teacherRoutes from './routes/teacher.js';
import portalRoutes from './routes/portal.js';
import { rateLimit } from './middleware/rateLimit.js';
import { validateEncryptionConfig } from './utils/fieldCrypto.js';

validateEncryptionConfig();

const app = express();

// Policy 3.6 (R06): configure trusted proxies to match actual deployment.
// Untrusted X-Forwarded-For headers must not determine client IP in local/direct setups.
function resolveTrustProxy() {
  const raw = process.env.TRUST_PROXY;
  if (raw === undefined || raw === '') {
    return process.env.NODE_ENV === 'production' ? 1 : false;
  }
  if (raw === 'false' || raw === '0') return false;
  if (/^\d+$/.test(raw)) return Number(raw);
  return raw;
}

app.set('trust proxy', resolveTrustProxy());
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'",
  });
  next();
});
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use(rateLimit('api'));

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

const server = app.listen(config.port, () => {
  console.log(`TuitionHub API running on http://localhost:${config.port}`);
});
server.requestTimeout = 30_000;
server.headersTimeout = 15_000;
