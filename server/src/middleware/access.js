import { db } from '../db.js';
import { audit } from './audit.js';

/**
 * Parses a positive safe integer identifier from route params or request payloads.
 */
export function parsePositiveId(value) {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  }
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

/**
 * Logs an authorization denial without exposing sensitive data and returns HTTP 403.
 */
export async function denyAccess(req, res, details = {}) {
  const payload = {
    ...details,
    userRole: req.user?.role ?? null,
    method: req.method ?? null,
    path: req.originalUrl || req.url || null,
  };
  try {
    await audit(req, 'access.denied', payload);
  } catch (error) {
    console.error('Failed to write access.denied audit log:', error);
  }
  return res.status(403).json({ error: 'Forbidden' });
}

/**
 * Checks whether a user is authorized to access a class resource:
 * - admin: all classes
 * - teacher: only classes assigned to them
 * - student: only classes they are enrolled in
 * - parent: only classes where at least one linked child is enrolled
 */
export async function canAccessClass(user, classId) {
  const uid = parsePositiveId(user?.id);
  const cid = parsePositiveId(classId);
  if (!user || !uid || !cid) return false;

  if (user.role === 'admin') return true;

  if (user.role === 'teacher') {
    const row = await db
      .prepare('SELECT 1 FROM classes WHERE id = ? AND teacher_id = ?')
      .get(cid, uid);
    return Boolean(row);
  }

  if (user.role === 'student') {
    const row = await db
      .prepare('SELECT 1 FROM enrollments WHERE class_id = ? AND student_id = ?')
      .get(cid, uid);
    return Boolean(row);
  }

  if (user.role === 'parent') {
    const row = await db
      .prepare(
        `SELECT 1
         FROM enrollments e
         JOIN parent_links pl ON pl.student_id = e.student_id
         WHERE e.class_id = ? AND pl.parent_id = ?
         LIMIT 1`
      )
      .get(cid, uid);
    return Boolean(row);
  }

  return false;
}

/**
 * Checks whether a user is authorized to view a student's dashboard/records:
 * - admin: any student
 * - student: only their own ID
 * - parent: only students linked in parent_links
 * - teacher / others: denied (teachers use class-scoped endpoints)
 */
export async function canViewStudent(user, studentId) {
  const uid = parsePositiveId(user?.id);
  const sid = parsePositiveId(studentId);
  if (!user || !uid || !sid) return false;

  if (user.role === 'admin') return true;
  if (user.role === 'student') return uid === sid;

  if (user.role === 'parent') {
    const row = await db
      .prepare('SELECT 1 FROM parent_links WHERE parent_id = ? AND student_id = ?')
      .get(uid, sid);
    return Boolean(row);
  }

  return false;
}

/**
 * Checks whether a user is authorized to edit a mark record:
 * - admin: any mark
 * - teacher: only marks belonging to classes they teach
 */
export async function canEditMark(user, mark) {
  const uid = parsePositiveId(user?.id);
  const cid = parsePositiveId(mark?.class_id);
  if (!user || !uid || !cid) return false;

  if (user.role === 'admin') return true;
  if (user.role === 'teacher') {
    const row = await db
      .prepare('SELECT 1 FROM classes WHERE id = ? AND teacher_id = ?')
      .get(cid, uid);
    return Boolean(row);
  }

  return false;
}

/**
 * Returns any student IDs from the given list that are not enrolled in classId.
 * Returns null if classId or any studentId is not a valid positive integer.
 */
export async function findUnenrolledStudentIds(classId, studentIds) {
  const cid = parsePositiveId(classId);
  if (!cid || !Array.isArray(studentIds) || studentIds.length === 0) return null;

  const uniqueIds = [...new Set(studentIds.map(parsePositiveId))];
  if (uniqueIds.some((id) => id === null)) return null;

  const rows = await db
    .prepare('SELECT student_id FROM enrollments WHERE class_id = ? AND student_id = ANY(?::int[])')
    .all(cid, uniqueIds);
  const enrolled = new Set(rows.map((row) => Number(row.student_id)));
  return uniqueIds.filter((id) => !enrolled.has(id));
}
