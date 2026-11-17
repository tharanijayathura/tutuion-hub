import { db } from '../db.js';

export async function canAccessClass(user, classId) {
  if (user.role === 'admin') return true;
  if (user.role === 'teacher') {
    return Boolean(await db.prepare('SELECT 1 FROM classes WHERE id = ? AND teacher_id = ?').get(classId, user.id));
  }
  if (user.role === 'student') {
    return Boolean(await db.prepare('SELECT 1 FROM enrollments WHERE class_id = ? AND student_id = ?').get(classId, user.id));
  }
  if (user.role === 'parent') {
    return Boolean(await db.prepare(
      `SELECT 1 FROM enrollments e
       JOIN parent_links pl ON pl.student_id = e.student_id
       WHERE e.class_id = ? AND pl.parent_id = ?`
    ).get(classId, user.id));
  }
  return false;
}

export async function canViewStudent(user, studentId) {
  if (user.role === 'admin' || (user.role === 'student' && user.id === studentId)) return true;
  if (user.role === 'parent') {
    return Boolean(await db.prepare('SELECT 1 FROM parent_links WHERE parent_id = ? AND student_id = ?').get(user.id, studentId));
  }
  if (user.role === 'teacher') {
    return Boolean(await db.prepare(
      `SELECT 1 FROM enrollments e JOIN classes c ON c.id = e.class_id
       WHERE e.student_id = ? AND c.teacher_id = ?`
    ).get(studentId, user.id));
  }
  return false;
}

export async function canEditMark(user, mark) {
  if (user.role === 'admin') return true;
  return user.role === 'teacher' && Boolean(
    await db.prepare('SELECT 1 FROM classes WHERE id = ? AND teacher_id = ?').get(mark.class_id, user.id)
  );
}
