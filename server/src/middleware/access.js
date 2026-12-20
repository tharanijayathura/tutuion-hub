// R02 – Access Control and Authorization (Member 2: Nishmy A.G.F – 225078F)
// Policy section 3.2: deny by default; database-backed ownership, enrolment,
// and parent-link checks with audit logging for authorization denials.

import { db } from '../db.js';
import { audit } from './audit.js';

function toPositiveInt(value) {
  const num = Number(value);
  return Number.isInteger(num) && num > 0 ? num : null;
}

export async function logAccessDenied(req, resource, details = {}) {
  try {
    await audit(req, 'access.denied', {
      resource,
      method: req.method,
      path: req.originalUrl,
      ...details,
    });
  } catch {
    // Do not mask the 403 response if audit logging encounters an error.
  }
}

export async function canAccessClass(user, classId) {
  const cid = toPositiveInt(classId);
  if (!user || !cid) return false;

  if (user.role === 'admin') return true;

  if (user.role === 'teacher') {
    const row = await db
      .prepare('SELECT 1 AS ok FROM classes WHERE id = ? AND teacher_id = ?')
      .get(cid, user.id);
    return Boolean(row);
  }

  if (user.role === 'student') {
    const row = await db
      .prepare('SELECT 1 AS ok FROM enrollments WHERE class_id = ? AND student_id = ?')
      .get(cid, user.id);
    return Boolean(row);
  }

  if (user.role === 'parent') {
    const row = await db
      .prepare(
        `SELECT 1 AS ok
         FROM enrollments e
         JOIN parent_links pl ON pl.student_id = e.student_id
         WHERE e.class_id = ? AND pl.parent_id = ?`
      )
      .get(cid, user.id);
    return Boolean(row);
  }

  return false;
}

export async function canViewStudent(user, studentId) {
  const sid = toPositiveInt(studentId);
  if (!user || !sid) return false;

  if (user.role === 'admin') return true;
  if (user.role === 'student') return Number(user.id) === sid;

  if (user.role === 'parent') {
    const row = await db
      .prepare('SELECT 1 AS ok FROM parent_links WHERE parent_id = ? AND student_id = ?')
      .get(user.id, sid);
    return Boolean(row);
  }

  // Teachers use class endpoints for their assigned classes (Policy 3.2).
  return false;
}

export async function canEditMark(user, mark) {
  if (!user || !mark) return false;
  if (user.role === 'admin') return true;
  if (user.role === 'teacher') {
    const cid = toPositiveInt(mark.class_id);
    if (!cid) return false;
    const row = await db
      .prepare('SELECT 1 AS ok FROM classes WHERE id = ? AND teacher_id = ?')
      .get(cid, user.id);
    return Boolean(row);
  }
  return false;
}

// Verifies that every submitted student_id is enrolled in classId.
// Returns an array of invalid/unenrolled student IDs (empty array means all valid).
export async function findUnenrolledStudents(classId, studentIds) {
  const cid = toPositiveInt(classId);
  if (!cid || !Array.isArray(studentIds) || studentIds.length === 0) {
    return ['invalid_batch'];
  }
  const enrolledRows = await db
    .prepare('SELECT student_id FROM enrollments WHERE class_id = ?')
    .all(cid);
  const enrolledSet = new Set(enrolledRows.map((row) => Number(row.student_id)));

  const invalid = [];
  for (const rawId of studentIds) {
    const sid = toPositiveInt(rawId);
    if (!sid || !enrolledSet.has(sid)) {
      invalid.push(rawId);
    }
  }
  return invalid;
}
