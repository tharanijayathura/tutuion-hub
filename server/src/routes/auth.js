import { Router } from 'express';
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

// Pre-computed dummy bcrypt hash so invalid-email logins spend comparable time
// to valid-email logins (reduces timing-based account enumeration).
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing-equalization', 10);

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
    const validation = [
      text(name, 'Name', { required: true, max: 80 }),
      validateEmail(email),
      text(phone, 'Phone', { max: 30 }),
      text(nic, 'NIC', { max: 30 }),
    ].find(Boolean);
    if (validation) return res.status(400).json({ error: validation });

    if (!['student', 'parent', 'teacher'].includes(role)) {
      return res.status(400).json({ error: 'Invalid role' });
    }
    const pwError = validatePassword(req.body.password, { name, email });
    if (pwError) return res.status(400).json({ error: pwError });

    const status = role === 'teacher' ? 'pending' : 'active';
    const existing = await db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      // Policy 3.1: do not disclose whether an email is already registered.
      await bcrypt.hash(req.body.password, config.bcryptCost);
      await audit(req, 'auth.register_duplicate', { role }, null);
      return res.status(201).json({ status, message: 'Registration request processed' });
    }

    const passwordHash = await bcrypt.hash(req.body.password, config.bcryptCost);
    const info = await db
      .prepare(
        `INSERT INTO users (name, email, password_hash, role, status, phone, nic)
         VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`
      )
      .run(name, email, passwordHash, role, status, protect(phone), protect(nic));

    await audit(req, 'auth.register', { role, status }, info.lastInsertRowid);
    res.status(201).json({ id: info.lastInsertRowid, status });
  } catch (error) {
    next(error);
  }
});

r.post('/login', rateLimit('login'), async (req, res, next) => {
  try {
    const email = String(clean(req.body.email) || '').toLowerCase();
    const password = String(req.body.password || '');

    const lock = checkLockout(email);
    if (lock.locked) {
      res.set('Retry-After', String(lock.retryAfterSeconds));
      await audit(req, 'auth.lockout_blocked', { retryAfterSeconds: lock.retryAfterSeconds }, null);
      return res.status(429).json({
        error: 'Account temporarily locked due to repeated failed attempts. Please try again later.',
        retryAfterSeconds: lock.retryAfterSeconds,
      });
    }

    const user = await db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    const validPassword = user
      ? await bcrypt.compare(password, user.password_hash)
      : await bcrypt.compare(password, DUMMY_HASH).then(() => false);

    if (!user || !validPassword) {
      const outcome = recordFailure(email);
      await audit(req, 'auth.login_failed', { locked: outcome.locked }, user?.id ?? null);
      if (outcome.locked) {
        await audit(req, 'auth.account_locked', {}, user?.id ?? null);
      }
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    if (user.status !== 'active') {
      await audit(req, 'auth.login_denied_status', { status: user.status }, user.id);
      return res.status(403).json({
        error: user.status === 'pending' ? 'Account awaiting admin approval' : 'Account suspended',
      });
    }

    recordSuccess(email);
    const token = jwt.sign({ sub: user.id, role: user.role }, config.jwtSecret, {
      algorithm: config.jwtAlgorithm,
      expiresIn: config.jwtExpires,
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
  res.clearCookie('token', {
    httpOnly: config.cookie.httpOnly,
    sameSite: config.cookie.sameSite,
    secure: config.cookie.secure,
  });
  res.json({ ok: true });
});

r.get('/me', authenticate, async (req, res) => {
  res.json({ user: req.user });
});

export default r;
