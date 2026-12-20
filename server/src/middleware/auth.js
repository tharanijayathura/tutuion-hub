import jwt from 'jsonwebtoken';
import { db } from '../db.js';
import { config } from '../config.js';
import { audit } from './audit.js';

// Reads the JWT from the httpOnly cookie and loads the user.
// Policy 3.1 (R01): enforce fixed permitted algorithm (HS256) and active account status.
export async function authenticate(req, res, next) {
  const token = req.cookies?.token;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const payload = jwt.verify(token, config.jwtSecret, {
      algorithms: [config.jwtAlgorithm],
    });
    const user = await db
      .prepare('SELECT id, name, email, role, status FROM users WHERE id = ?')
      .get(payload.sub);
    if (!user || user.status !== 'active') {
      return res.status(401).json({ error: 'Not authenticated' });
    }
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: 'Not authenticated' });
  }
}

export const requireRole = (...roles) => async (req, res, next) => {
  if (req.user && roles.includes(req.user.role)) {
    return next();
  }
  await audit(req, 'access.denied', {
    reason: 'role_mismatch',
    requiredRoles: roles,
    method: req.method,
    path: req.originalUrl,
  });
  return res.status(403).json({ error: 'Forbidden' });
};
