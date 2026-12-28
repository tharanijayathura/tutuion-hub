import { Router } from 'express';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { db } from '../db.js';
import { config } from '../config.js';
import { authenticate } from '../middleware/auth.js';
import { audit } from '../middleware/audit.js';
import { validatePassword } from '../middleware/passwordPolicy.js';
import { checkLockout, recordFailure, recordSuccess } from '../middleware/lockout.js';
import { rateLimit } from '../middleware/rateLimit.js';
import { clean, email as validateEmail, missing, text } from '../middleware/validate.js';
import { protect } from '../utils/fieldCrypto.js';

const r = Router();
const INVALID_LOGIN = 'Invalid email or password';
// Dynamically generated cost-12 hash so unknown emails take a real bcrypt compare without hard-coding a secret literal.
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 12);

// Self-registration: students and parents are active immediately,
// teachers wait for admin approval. Admins cannot self-register.
r.post('/register', rateLimit('register'), async (req, res, next) => {
  try {
  const lacking = missing(req.body, ['name', 'email', 'password', 'role']);
  if (lacking.length) {
    return res.status(400).json({ error: `Missing: ${lacking.join(', ')}` });
  }
  const name = clean(req.body.name);
  const email = clean(req.body.email).toLowerCase();
  const role = clean(req.body.role);
  const phone = clean(req.body.phone);
  const nic = clean(req.body.nic);
  const validation = [text(name, 'Name', { required: true, max: 80 }), validateEmail(email), text(phone, 'Phone', { max: 30 }), text(nic, 'NIC', { max: 30 })].find(Boolean);
  if (validation) return res.status(400).json({ error: validation });

  if (!['student', 'parent', 'teacher'].includes(role)) {
    return res.status(400).json({ error: 'Invalid role' });
  }
  const pwError = validatePassword(req.body.password, { name, email });
  if (pwError) return res.status(400).json({ error: pwError });

  if (await db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
    return res.status(409).json({ error: 'Email already registered' });
  }

  // R05: Encrypt sensitive PII (phone, NIC) with AES-256-GCM before persisting.
  const encryptedPhone = protect(phone);
  const encryptedNic = protect(nic);

  const status = role === 'teacher' ? 'pending' : 'active';
  const info = await db
    .prepare(
      `INSERT INTO users (name, email, password_hash, role, status, phone, nic)
       VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`
    )
    .run(name, email, await bcrypt.hash(req.body.password, 12), role, status, encryptedPhone, encryptedNic);

  await audit(req, 'auth.register', { email, role }, info.lastInsertRowid);
  res.status(201).json({ id: info.lastInsertRowid, status });
  } catch (error) {
    next(error);
  }
});

r.post('/login', rateLimit('login'), async (req, res, next) => {
  try {
  const email = String(clean(req.body.email) || '').toLowerCase();
  const password = String(req.body.password || '');

  const lock = await checkLockout(email, req.ip);
  if (lock.locked) {
    return res.status(429).json({ error: 'Account temporarily locked', retryAfterSeconds: lock.retryAfterSeconds });
  }

  const user = await db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  const passwordOk = user
    ? await bcrypt.compare(password, user.password_hash)
    : await bcrypt.compare(password, DUMMY_PASSWORD_HASH);
  if (!user || !passwordOk) {
    await recordFailure(email, req.ip);
    await audit(req, 'auth.login_failed', { email }, null);
    return res.status(401).json({ error: INVALID_LOGIN });
  }
  if (user.status !== 'active') {
    await audit(req, 'auth.login_failed', { email, status: user.status }, null);
    return res.status(401).json({ error: INVALID_LOGIN });
  }

  await recordSuccess(email, req.ip);
  const token = jwt.sign({ sub: user.id, role: user.role }, config.jwtSecret, {
    expiresIn: config.jwtExpires,
    algorithm: 'HS256',
  });
  res.cookie('token', token, config.cookie);
  await audit(req, 'auth.login', {}, user.id);
  res.json({ user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) {
    next(error);
  }
});

r.post('/logout', authenticate, async (req, res) => {
  await audit(req, 'auth.logout');
  res.clearCookie('token');
  res.json({ ok: true });
});

r.get('/me', authenticate, async (req, res) => {
  res.json({ user: req.user });
});

export default r;
