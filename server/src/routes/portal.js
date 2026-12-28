import { Router } from 'express';
import path from 'path';
import fs from 'fs';
import { db } from '../db.js';
import { config } from '../config.js';
import { authenticate, requireRole } from '../middleware/auth.js';
import { audit } from '../middleware/audit.js';
import { canAccessClass, canViewStudent, denyAccess, parsePositiveId } from '../middleware/access.js';

const r = Router();
r.use(authenticate);

// Students see themselves; parents see their linked children.
r.get('/children', requireRole('student', 'parent'), async (req, res) => {
  if (req.user.role === 'student') {
    return res.json([{ id: req.user.id, name: req.user.name }]);
  }
  res.json(
    await db
      .prepare(
        `SELECT u.id, u.name FROM parent_links pl
         JOIN users u ON u.id = pl.student_id WHERE pl.parent_id = ? ORDER BY u.name`
      )
      .all(req.user.id)
  );
});

r.get('/students/:id/dashboard', requireRole('student', 'parent', 'admin'), async (req, res) => {
  const id = parsePositiveId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid student ID' });
  if (!await canViewStudent(req.user, id)) {
    return denyAccess(req, res, {
      resource: 'student_dashboard',
      resourceId: id,
      reason: 'not_student_or_linked_parent',
    });
  }

  const student = await db.prepare("SELECT id, name, email FROM users WHERE id = ? AND role = 'student'").get(id);
  if (!student) return res.status(404).json({ error: 'Student not found' });

  const classes = await db
    .prepare(
      `SELECT c.id, c.name, c.subject, c.schedule, c.monthly_fee, t.name AS teacher
       FROM enrollments e JOIN classes c ON c.id = e.class_id JOIN users t ON t.id = c.teacher_id
       WHERE e.student_id = ?`
    )
    .all(id);
  const attendance = await db
    .prepare(
      `SELECT class_id,
              COUNT(*) FILTER (WHERE status = 'present') AS present,
              COUNT(*) FILTER (WHERE status = 'late') AS late,
              COUNT(*) AS total
       FROM attendance WHERE student_id = ? GROUP BY class_id`
    )
    .all(id);
  const marks = await db
    .prepare(
      `SELECT m.id, c.name AS class_name, m.assessment, m.score, m.max_score, m.updated_at
       FROM marks m JOIN classes c ON c.id = m.class_id
       WHERE m.student_id = ? ORDER BY m.id DESC`
    )
    .all(id);
  const fees = await db
    .prepare(
      `SELECT f.id, c.name AS class_name, f.month, f.amount, f.status, f.receipt_no, f.paid_at
       FROM fees f JOIN classes c ON c.id = f.class_id
       WHERE f.student_id = ? ORDER BY f.month DESC`
    )
    .all(id);
  const materials = await db
    .prepare(
      `SELECT mt.id, mt.title, mt.original_name, mt.created_at, c.name AS class_name
       FROM materials mt JOIN classes c ON c.id = mt.class_id
       WHERE mt.class_id IN (SELECT class_id FROM enrollments WHERE student_id = ?)
       ORDER BY mt.id DESC`
    )
    .all(id);

  res.json({ student, classes, attendance, marks, fees, materials });
});

r.get('/materials/:id/download', requireRole('teacher', 'student', 'parent', 'admin'), async (req, res) => {
  const id = parsePositiveId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid material ID' });
  const mat = await db.prepare('SELECT * FROM materials WHERE id = ?').get(id);
  if (!mat) return res.status(404).json({ error: 'Not found' });
  if (!await canAccessClass(req.user, mat.class_id)) {
    return denyAccess(req, res, {
      resource: 'material',
      resourceId: mat.id,
      classId: mat.class_id,
      reason: 'class_access_denied',
    });
  }
  await audit(req, 'material.download', { materialId: mat.id });
  const filePath = path.resolve(config.uploadDir, mat.stored_name);
  if (!filePath.startsWith(path.resolve(config.uploadDir) + path.sep) || !fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'File not found' });
  }
  res.set({ 'Content-Disposition': `attachment; filename="${path.basename(mat.original_name).replace(/["\\]/g, '')}"`, 'X-Content-Type-Options': 'nosniff' });
  res.download(filePath, path.basename(mat.original_name));
});

export default r;
