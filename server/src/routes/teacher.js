import { Router } from 'express';
import fs from 'fs/promises';
import path from 'path';
import { db } from '../db.js';
import { authenticate, requireRole } from '../middleware/auth.js';
import { audit } from '../middleware/audit.js';
import {
  canAccessClass,
  canEditMark,
  denyAccess,
  findUnenrolledStudentIds,
  parsePositiveId,
} from '../middleware/access.js';
import { storeValidatedUpload, upload } from '../middleware/upload.js';
import { rateLimit } from '../middleware/rateLimit.js';
import {
  attendanceStatus,
  clean,
  date as validateDate,
  maxScoreRange,
  missing,
  parseStrictNumber,
  scoreRange,
  text,
} from '../middleware/validate.js';
import { config } from '../config.js';

const r = Router();
r.use(authenticate, requireRole('teacher', 'admin'));

// Loads the class and verifies that the current user can access it.
async function loadClass(req, res) {
  const classId = parsePositiveId(req.params.id);
  if (!classId) {
    res.status(400).json({ error: 'Invalid class ID' });
    return null;
  }
  const cls = await db.prepare('SELECT * FROM classes WHERE id = ?').get(classId);
  if (!cls) {
    res.status(404).json({ error: 'Class not found' });
    return null;
  }
  if (!await canAccessClass(req.user, cls.id)) {
    await denyAccess(req, res, {
      resource: 'class',
      resourceId: cls.id,
      reason: 'class_access_denied',
    });
    return null;
  }
  return cls;
}

r.get('/classes', async (req, res) => {
  const rows =
    req.user.role === 'admin'
      ? await db.prepare('SELECT * FROM classes ORDER BY id').all()
      : await db.prepare('SELECT * FROM classes WHERE teacher_id = ? ORDER BY id').all(req.user.id);
  res.json(rows);
});

r.get('/classes/:id/students', async (req, res) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  res.json(
    await db
      .prepare(
        `SELECT u.id, u.name FROM enrollments e
         JOIN users u ON u.id = e.student_id WHERE e.class_id = ? ORDER BY u.name`
      )
      .all(cls.id)
  );
});

// ---- Attendance ---------------------------------------------------
r.get('/classes/:id/attendance', async (req, res) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  const date = clean(req.query.date);
  const dateError = validateDate(date);
  if (dateError) return res.status(400).json({ error: dateError });
  res.json(
    await db
      .prepare('SELECT student_id, status FROM attendance WHERE class_id = ? AND date = ?')
      .all(cls.id, date)
  );
});

r.post('/classes/:id/attendance', async (req, res, next) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  const date = clean(req.body.date);
  const records = req.body.records;
  const dateError = validateDate(date);
  if (dateError || !Array.isArray(records) || records.length === 0) {
    return res.status(400).json({ error: dateError || 'date and records[] are required' });
  }
  const parsedRecords = [];
  for (const rec of records) {
    const studentId = parsePositiveId(rec?.student_id);
    if (!studentId) {
      return res.status(400).json({ error: 'Valid student_id is required for each attendance record' });
    }
    const statusErr = attendanceStatus(rec?.status);
    if (statusErr) {
      return res.status(400).json({ error: statusErr });
    }
    parsedRecords.push({ studentId, status: rec.status });
  }
  const unenrolled = await findUnenrolledStudentIds(
    cls.id,
    parsedRecords.map((rec) => rec.studentId)
  );
  if (!unenrolled) {
    return res.status(400).json({ error: 'Valid student_id is required for each attendance record' });
  }
  if (unenrolled.length > 0) {
    return denyAccess(req, res, {
      resource: 'class_enrollment',
      resourceId: cls.id,
      studentIds: unenrolled,
      reason: 'student_not_enrolled',
    });
  }
  const transaction = db.transaction(async (client) => {
    const upsert = client.prepare(
      `INSERT INTO attendance (class_id, student_id, date, status, marked_by)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (class_id, student_id, date)
       DO UPDATE SET status = excluded.status, marked_by = excluded.marked_by`
    );
    for (const rec of parsedRecords) {
      await upsert.run(cls.id, rec.studentId, date, rec.status, req.user.id);
    }
  });
  try {
    await transaction;
  } catch (e) {
    return next(e);
  }
  await audit(req, 'teacher.attendance', { classId: cls.id, date, count: parsedRecords.length });
  res.json({ saved: parsedRecords.length });
});

// ---- Materials ----------------------------------------------------
r.get('/classes/:id/materials', async (req, res) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  res.json(
    await db
      .prepare('SELECT id, title, original_name, created_at FROM materials WHERE class_id = ? ORDER BY id DESC')
      .all(cls.id)
  );
});

async function authorizeMaterialUpload(req, res, next) {
  try {
    const cls = await loadClass(req, res);
    if (!cls) return;
    if (req.user.role !== 'admin' && cls.teacher_id !== req.user.id) {
      return denyAccess(req, res, {
        resource: 'class_material_upload',
        resourceId: cls.id,
        reason: 'not_class_teacher',
      });
    }
    res.locals.uploadClassId = cls.id;
    next();
  } catch (error) {
    next(error);
  }
}

r.post(
  '/classes/:id/materials',
  rateLimit('upload'),
  authorizeMaterialUpload,
  upload.single('file'),
  async (req, res, next) => {
    if (!req.file) return res.status(400).json({ error: 'file is required' });
    try {
      const classId = res.locals.uploadClassId;
      const name = path.basename(req.file.originalname);
      const title = clean(req.body.title) || name;
      const materialId = await storeValidatedUpload(req.file, config.uploadDir, (mime) =>
        db.transaction(async (client) => {
          const info = await client.prepare(
            `INSERT INTO materials (class_id, title, stored_name, original_name, mime, uploaded_by)
             SELECT id, ?, ?, ?, ?, ? FROM classes
             WHERE id = ? AND (teacher_id = ? OR ?::boolean)
             RETURNING id`
          ).run(title, req.file.filename, name, mime, req.user.id, classId, req.user.id, req.user.role === 'admin');
          if (!info.changes) throw Object.assign(new Error('Forbidden'), { status: 403 });

          // Commit the material and its audit entry together.
          const details = JSON.stringify({ classId, materialId: info.lastInsertRowid, name });
          await client.prepare('INSERT INTO audit_log (user_id, action, details, ip) VALUES (?, ?, ?, ?)')
            .run(req.user.id, 'teacher.material_upload', details, req.ip);
          return info.lastInsertRowid;
        })
      );
      res.status(201).json({ id: materialId });
    } catch (error) {
      next(error);
    }
  }
);

r.patch('/materials/:materialId', async (req, res) => {
  const materialId = parsePositiveId(req.params.materialId);
  if (!materialId) return res.status(400).json({ error: 'Invalid material ID' });
  const material = await db.prepare('SELECT * FROM materials WHERE id = ?').get(materialId);
  if (!material) return res.status(404).json({ error: 'Material not found' });
  if (!await canAccessClass(req.user, material.class_id)) {
    return denyAccess(req, res, {
      resource: 'material',
      resourceId: material.id,
      classId: material.class_id,
      reason: 'material_edit_denied',
    });
  }
  const title = clean(req.body.title);
  const titleError = text(title, 'Title', { required: true, max: 150 });
  if (titleError) return res.status(400).json({ error: titleError });
  await db.prepare('UPDATE materials SET title = ? WHERE id = ?').run(title, material.id);
  await audit(req, 'teacher.material_edit', { materialId: material.id, oldTitle: material.title, newTitle: title });
  res.json({ ok: true });
});

r.delete('/materials/:materialId', async (req, res) => {
  const materialId = parsePositiveId(req.params.materialId);
  if (!materialId) return res.status(400).json({ error: 'Invalid material ID' });
  const material = await db.prepare('SELECT * FROM materials WHERE id = ?').get(materialId);
  if (!material) return res.status(404).json({ error: 'Material not found' });
  if (!await canAccessClass(req.user, material.class_id)) {
    return denyAccess(req, res, {
      resource: 'material',
      resourceId: material.id,
      classId: material.class_id,
      reason: 'material_delete_denied',
    });
  }
  await db.prepare('DELETE FROM materials WHERE id = ?').run(material.id);
  const filePath = path.resolve(config.uploadDir, material.stored_name);
  if (filePath.startsWith(path.resolve(config.uploadDir) + path.sep)) {
    try {
      await fs.unlink(filePath);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  await audit(req, 'teacher.material_delete', { materialId: material.id, name: material.original_name });
  res.json({ ok: true });
});

// ---- Marks --------------------------------------------------------
r.get('/classes/:id/marks', async (req, res) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  res.json(
    await db
      .prepare(
        `SELECT m.id, m.assessment, m.score, m.max_score, m.updated_at, u.name AS student_name
         FROM marks m JOIN users u ON u.id = m.student_id
         WHERE m.class_id = ? ORDER BY m.id DESC`
      )
      .all(cls.id)
  );
});

r.post('/classes/:id/marks', async (req, res) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  const lacking = missing(req.body, ['assessment', 'max_score']);
  if (lacking.length || !Array.isArray(req.body.scores) || req.body.scores.length === 0) {
    return res.status(400).json({ error: 'assessment, max_score and scores[] are required' });
  }
  const assessment = clean(req.body.assessment);
  const assessmentError = text(assessment, 'Assessment', { required: true, max: 100 });
  if (assessmentError) return res.status(400).json({ error: assessmentError });
  const maxScoreErr = maxScoreRange(req.body.max_score);
  if (maxScoreErr) return res.status(400).json({ error: maxScoreErr });
  const maxScore = parseStrictNumber(req.body.max_score);
  const parsedScores = [];
  for (const s of req.body.scores) {
    const studentId = parsePositiveId(s?.student_id);
    if (!studentId) {
      return res.status(400).json({ error: 'Valid student_id is required for each mark entry' });
    }
    const scoreErr = scoreRange(s?.score, maxScore);
    if (scoreErr) return res.status(400).json({ error: scoreErr });
    parsedScores.push({ studentId, score: parseStrictNumber(s.score) });
  }
  const unenrolled = await findUnenrolledStudentIds(
    cls.id,
    parsedScores.map((s) => s.studentId)
  );
  if (!unenrolled) {
    return res.status(400).json({ error: 'Valid student_id is required for each mark entry' });
  }
  if (unenrolled.length > 0) {
    return denyAccess(req, res, {
      resource: 'class_enrollment',
      resourceId: cls.id,
      studentIds: unenrolled,
      reason: 'student_not_enrolled',
    });
  }
  const transaction = db.transaction(async (client) => {
    const insert = client.prepare(
      'INSERT INTO marks (class_id, student_id, assessment, score, max_score, entered_by) VALUES (?, ?, ?, ?, ?, ?)'
    );
    for (const s of parsedScores) {
      await insert.run(cls.id, s.studentId, assessment, s.score, maxScore, req.user.id);
    }
  });
  try {
    await transaction;
  } catch {
    return res.status(400).json({ error: 'Invalid marks batch; no records were saved' });
  }
  await audit(req, 'teacher.marks_create', { classId: cls.id, assessment, count: parsedScores.length });
  res.status(201).json({ saved: parsedScores.length });
});

r.patch('/marks/:markId', async (req, res) => {
  const markId = parsePositiveId(req.params.markId);
  if (!markId) return res.status(400).json({ error: 'Invalid mark ID' });
  const mark = await db.prepare('SELECT * FROM marks WHERE id = ?').get(markId);
  if (!mark) return res.status(404).json({ error: 'Mark not found' });
  if (!await canEditMark(req.user, mark)) {
    return denyAccess(req, res, {
      resource: 'mark',
      resourceId: mark.id,
      classId: mark.class_id,
      reason: 'mark_edit_denied',
    });
  }
  const scoreErr = scoreRange(req.body.score, Number(mark.max_score));
  if (scoreErr) return res.status(400).json({ error: scoreErr });
  const score = parseStrictNumber(req.body.score);
  await db.prepare("UPDATE marks SET score = ?, entered_by = ?, updated_at = datetime('now') WHERE id = ?").run(
    score,
    req.user.id,
    mark.id
  );
  await audit(req, 'teacher.mark_edit', { markId: mark.id, old: mark.score, new: score });
  res.json({ ok: true });
});

export default r;
