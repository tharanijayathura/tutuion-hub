import { Router } from 'express';
import fs from 'fs/promises';
import path from 'path';
import { db } from '../db.js';
import { authenticate, requireRole } from '../middleware/auth.js';
import { audit } from '../middleware/audit.js';
import {
  canAccessClass,
  canEditMark,
  findUnenrolledStudents,
  logAccessDenied,
} from '../middleware/access.js';
import { removeUploadedFile, upload, validateUploadedFile } from '../middleware/upload.js';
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
  const cls = await db.prepare('SELECT * FROM classes WHERE id = ?').get(Number(req.params.id));
  if (!cls) {
    res.status(404).json({ error: 'Class not found' });
    return null;
  }
  if (!await canAccessClass(req.user, cls.id)) {
    await logAccessDenied(req, 'class', { classId: cls.id });
    res.status(403).json({ error: 'Forbidden' });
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

r.post('/classes/:id/attendance', async (req, res) => {
  const cls = await loadClass(req, res);
  if (!cls) return;
  const date = clean(req.body.date);
  const records = req.body.records;
  const dateError = validateDate(date);
  if (dateError || !Array.isArray(records) || records.length === 0) {
    return res.status(400).json({ error: dateError || 'date and records[] are required' });
  }
  const unenrolled = await findUnenrolledStudents(
    cls.id,
    records.map((rec) => rec?.student_id)
  );
  if (unenrolled.length > 0) {
    await logAccessDenied(req, 'class.attendance', { classId: cls.id, unenrolled });
    return res.status(403).json({ error: 'All students in attendance batch must be enrolled in this class' });
  }
  const transaction = db.transaction(async (client) => {
    const upsert = client.prepare(
      `INSERT INTO attendance (class_id, student_id, date, status, marked_by)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (class_id, student_id, date)
       DO UPDATE SET status = excluded.status, marked_by = excluded.marked_by`
    );
    for (const rec of records) {
      const statusErr = attendanceStatus(rec?.status);
      if (statusErr) throw new Error(statusErr);
      await upsert.run(cls.id, Number(rec.student_id), date, rec.status, req.user.id);
    }
  });
  try {
    await transaction;
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }
  await audit(req, 'teacher.attendance', { classId: cls.id, date, count: records.length });
  res.json({ saved: records.length });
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

// Policy 3.3 (R03): authorize class access BEFORE writing uploaded file to storage.
async function authorizeClassBeforeUpload(req, res, next) {
  const cls = await loadClass(req, res);
  if (!cls) return;
  req.targetClass = cls;
  return next();
}

r.post('/classes/:id/materials', rateLimit('upload'), authorizeClassBeforeUpload, upload.single('file'), async (req, res) => {
  const cls = req.targetClass;
  if (!req.file) return res.status(400).json({ error: 'file is required' });
  let verifiedMime;
  try {
    verifiedMime = await validateUploadedFile(req.file);
  } catch (error) {
    await removeUploadedFile(req.file.path);
    return res.status(400).json({ error: error.message });
  }
  const title = clean(req.body.title) || path.basename(req.file.originalname);
  try {
    const info = await db
      .prepare(
        `INSERT INTO materials (class_id, title, stored_name, original_name, mime, uploaded_by)
         VALUES (?, ?, ?, ?, ?, ?) RETURNING id`
      )
      .run(cls.id, title, req.file.filename, path.basename(req.file.originalname), verifiedMime, req.user.id);
    await audit(req, 'teacher.material_upload', {
      classId: cls.id,
      materialId: info.lastInsertRowid,
      name: path.basename(req.file.originalname),
      mime: verifiedMime,
    });
    return res.status(201).json({ id: info.lastInsertRowid, mime: verifiedMime });
  } catch (error) {
    await removeUploadedFile(req.file.path);
    return res.status(500).json({ error: 'Failed to store material metadata' });
  }
});

r.patch('/materials/:materialId', async (req, res) => {
  const material = await db.prepare('SELECT * FROM materials WHERE id = ?').get(Number(req.params.materialId));
  if (!material) return res.status(404).json({ error: 'Material not found' });
  if (!await canAccessClass(req.user, material.class_id)) {
    await logAccessDenied(req, 'material.edit', { materialId: material.id, classId: material.class_id });
    return res.status(403).json({ error: 'Forbidden' });
  }
  const title = clean(req.body.title);
  const titleError = text(title, 'Title', { required: true, max: 150 });
  if (titleError) return res.status(400).json({ error: titleError });
  await db.prepare('UPDATE materials SET title = ? WHERE id = ?').run(title, material.id);
  await audit(req, 'teacher.material_edit', { materialId: material.id, oldTitle: material.title, newTitle: title });
  res.json({ ok: true });
});

r.delete('/materials/:materialId', async (req, res) => {
  const material = await db.prepare('SELECT * FROM materials WHERE id = ?').get(Number(req.params.materialId));
  if (!material) return res.status(404).json({ error: 'Material not found' });
  if (!await canAccessClass(req.user, material.class_id)) {
    await logAccessDenied(req, 'material.edit', { materialId: material.id, classId: material.class_id });
    return res.status(403).json({ error: 'Forbidden' });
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
  const unenrolled = await findUnenrolledStudents(
    cls.id,
    req.body.scores.map((s) => s?.student_id)
  );
  if (unenrolled.length > 0) {
    await logAccessDenied(req, 'class.marks', { classId: cls.id, unenrolled });
    return res.status(403).json({ error: 'All students in marks batch must be enrolled in this class' });
  }
  const assessment = clean(req.body.assessment);
  const assessmentError = text(assessment, 'Assessment', { required: true, max: 100 });
  if (assessmentError) return res.status(400).json({ error: assessmentError });
  const maxScoreErr = maxScoreRange(req.body.max_score);
  if (maxScoreErr) return res.status(400).json({ error: maxScoreErr });
  const maxScore = parseStrictNumber(req.body.max_score);
  for (const s of req.body.scores) {
    const scoreErr = scoreRange(s?.score, maxScore);
    if (scoreErr) return res.status(400).json({ error: scoreErr });
  }
  const transaction = db.transaction(async (client) => {
    const insert = client.prepare(
      'INSERT INTO marks (class_id, student_id, assessment, score, max_score, entered_by) VALUES (?, ?, ?, ?, ?, ?)'
    );
    for (const s of req.body.scores) {
      await insert.run(cls.id, Number(s.student_id), assessment, parseStrictNumber(s.score), maxScore, req.user.id);
    }
  });
  try {
    await transaction;
  } catch {
    return res.status(400).json({ error: 'Invalid marks batch; no records were saved' });
  }
  await audit(req, 'teacher.marks_create', { classId: cls.id, assessment, count: req.body.scores.length });
  res.status(201).json({ saved: req.body.scores.length });
});

r.patch('/marks/:markId', async (req, res) => {
  const mark = await db.prepare('SELECT * FROM marks WHERE id = ?').get(Number(req.params.markId));
  if (!mark) return res.status(404).json({ error: 'Mark not found' });
  if (!await canEditMark(req.user, mark)) {
    await logAccessDenied(req, 'mark.edit', { markId: mark.id, classId: mark.class_id });
    return res.status(403).json({ error: 'Forbidden' });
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
