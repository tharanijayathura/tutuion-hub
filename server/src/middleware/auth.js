import jwt from 'jsonwebtoken';
import { db } from '../db.js';
import { config } from '../config.js';
import { denyAccess } from './access.js';

// Reads the JWT from the httpOnly cookie and loads the user.
export async function authenticate(req, res, next) {
  const token = req.cookies?.token;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const payload = jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] });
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

// Route-level role guard.
export const requireRole = (...roles) => async (req, res, next) => {
  if (req.user && roles.includes(req.user.role)) {
    return next();
  }
  await denyAccess(req, res, {
    resource: 'route',
    reason: 'role_forbidden',
    requiredRoles: roles,
  });
};
