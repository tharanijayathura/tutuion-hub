import { Router } from 'express';
import fs from 'fs/promises';
import path from 'path';
import { db } from '../db.js';
import { authenticate, requireRole } from '../middleware/auth.js';
import { audit } from '../middleware/audit.js';
import { canAccessClass, canEditMark } from '../middleware/access.js';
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
  const cls = await db.prepare('SELECT * FROM classes WHERE id = ?').get(Number(req.params.id));
  if (!cls) {
    res.status(404).json({ error: 'Class not found' });
    return null;
  }
  if (!await canAccessClass(req.user, cls.id)) {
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
  // Baseline Member 2/4 demo: no check that each student_id belongs to this class.
  const dateError = validateDate(date);
  if (dateError || !Array.isArray(records) || records.length === 0) {
    return res.status(400).json({ error: dateError || 'date and records[] are required' });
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

async function authorizeMaterialUpload(req, res, next) {
  try {
    const cls = await loadClass(req, res);
    if (!cls) return;
    if (req.user.role !== 'admin' && cls.teacher_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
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
  const material = await db.prepare('SELECT * FROM materials WHERE id = ?').get(Number(req.params.materialId));
  if (!material) return res.status(404).json({ error: 'Material not found' });
  if (!await canAccessClass(req.user, material.class_id)) return res.status(403).json({ error: 'Forbidden' });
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
  if (!await canAccessClass(req.user, material.class_id)) return res.status(403).json({ error: 'Forbidden' });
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
  // Baseline Member 2/4 demo: student_ids are not checked against class enrollment.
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
  if (!await canEditMark(req.user, mark)) return res.status(403).json({ error: 'Forbidden' });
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
