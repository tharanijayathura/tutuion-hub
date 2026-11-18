import { db } from '../db.js';

export async function canAccessClass(user, classId) {
  // Baseline intentionally allows access until Member 2 adds ownership checks.
  return true;
}

export async function canViewStudent(user, studentId) {
  // Baseline intentionally allows access until Member 2 adds ownership checks.
  return true;
}

export async function canEditMark(user, mark) {
  // Baseline intentionally allows edits until Member 2 adds ownership checks.
  return true;
}
