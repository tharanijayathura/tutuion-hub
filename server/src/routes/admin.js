import { Router } from 'express';
import { db } from '../db.js';
import { authenticate, requireRole } from '../middleware/auth.js';
import { audit } from '../middleware/audit.js';
import {
  clean,
  missing,
  month as validateMonth,
  nonNegativeFee,
  parseStrictNumber,
  text,
} from '../middleware/validate.js';
import { maskSensitive, reveal } from '../utils/fieldCrypto.js';

const r = Router();
r.use(authenticate, requireRole('admin'));

r.get('/summary', async (req, res) => {
  const users = await db.prepare('SELECT role, COUNT(*) AS n FROM users GROUP BY role').all();
  const fees = await db
    .prepare('SELECT status, COUNT(*) AS n, COALESCE(SUM(amount), 0) AS total FROM fees GROUP BY status')
    .all();
  const pendingTeachers = (await db
    .prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'teacher' AND status = 'pending'")
    .get()).n;
  const classes = (await db.prepare('SELECT COUNT(*) AS n FROM classes').get()).n;
  res.json({ users, fees, pendingTeachers, classes });
});

// ---- Users --------------------------------------------------------
r.get('/users', async (req, res) => {
  const rows = await db
    .prepare('SELECT id, name, email, role, status, phone, nic, created_at FROM users ORDER BY id')
    .all();
  const fullReveal = req.query.reveal === 'true';
  if (fullReveal) {
    await audit(req, 'admin.pii_reveal', { count: rows.length });
  }
  res.json(
    rows.map((u) => {
      const phone = u.phone ? reveal(u.phone) : null;
      const nic = u.nic ? reveal(u.nic) : null;
      return {
        ...u,
        phone: fullReveal ? phone : maskSensitive(phone),
        nic: fullReveal ? nic : maskSensitive(nic),
      };
    })
  );
});

r.patch('/users/:id/status', async (req, res) => {
  const id = Number(req.params.id);
  const status = clean(req.body.status);
  if (!['active', 'suspended', 'pending'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }
  if (id === req.user.id) return res.status(400).json({ error: 'You cannot change your own status' });
  const info = await db.prepare('UPDATE users SET status = ? WHERE id = ?').run(status, id);
  if (!info.changes) return res.status(404).json({ error: 'User not found' });
  await audit(req, 'admin.user_status', { target: id, status });
  res.json({ ok: true });
});

// ---- Parent links -------------------------------------------------
r.get('/parent-links', async (req, res) => {
  res.json(
    await db
      .prepare(
        `SELECT pl.parent_id, p.name AS parent_name, pl.student_id, s.name AS student_name
         FROM parent_links pl
         JOIN users p ON p.id = pl.parent_id
         JOIN users s ON s.id = pl.student_id
         ORDER BY p.name`
      )
      .all()
  );
});

r.post('/parent-links', async (req, res) => {
  const parentId = Number(req.body.parent_id);
  const studentId = Number(req.body.student_id);
  const parent = await db.prepare("SELECT id FROM users WHERE id = ? AND role = 'parent'").get(parentId);
  const student = await db.prepare("SELECT id FROM users WHERE id = ? AND role = 'student'").get(studentId);
  if (!parent || !student) return res.status(400).json({ error: 'Valid parent and student required' });
  await db.prepare('INSERT INTO parent_links (parent_id, student_id) VALUES (?, ?) ON CONFLICT DO NOTHING').run(parentId, studentId);
  await audit(req, 'admin.parent_link', { parentId, studentId });
  res.status(201).json({ ok: true });
});

// ---- Classes ------------------------------------------------------
r.get('/classes', async (req, res) => {
  res.json(
    await db
      .prepare(
        `SELECT c.*, u.name AS teacher_name,
                (SELECT COUNT(*) FROM enrollments e WHERE e.class_id = c.id) AS enrolled
         FROM classes c JOIN users u ON u.id = c.teacher_id
         ORDER BY c.id`
      )
      .all()
  );
});

r.post('/classes', async (req, res) => {
  const lacking = missing(req.body, ['name', 'subject', 'teacher_id']);
  if (lacking.length) return res.status(400).json({ error: `Missing: ${lacking.join(', ')}` });
  const name = clean(req.body.name);
  const subject = clean(req.body.subject);
  const schedule = req.body.schedule === undefined || req.body.schedule === null ? null : clean(req.body.schedule);
  const rawFee = req.body.monthly_fee === undefined || req.body.monthly_fee === '' ? 0 : req.body.monthly_fee;

  const validationErr = [
    text(name, 'Class name', { required: true, max: 100 }),
    text(subject, 'Subject', { required: true, max: 80 }),
    text(schedule, 'Schedule', { max: 120 }),
    nonNegativeFee(rawFee, 'Monthly fee'),
  ].find(Boolean);
  if (validationErr) return res.status(400).json({ error: validationErr });

  const monthlyFee = parseStrictNumber(rawFee);
  const teacher = await db
    .prepare("SELECT id FROM users WHERE id = ? AND role = 'teacher' AND status = 'active'")
    .get(Number(req.body.teacher_id));
  if (!teacher) return res.status(400).json({ error: 'Active teacher required' });
  const info = await db
    .prepare('INSERT INTO classes (name, subject, teacher_id, monthly_fee, schedule) VALUES (?, ?, ?, ?, ?) RETURNING id')
    .run(name, subject, teacher.id, monthlyFee, schedule || null);
  await audit(req, 'admin.class_create', { classId: info.lastInsertRowid });
  res.status(201).json({ id: info.lastInsertRowid });
});

r.get('/classes/:id/students', async (req, res) => {
  res.json(
    await db
      .prepare(
        `SELECT u.id, u.name, u.email FROM enrollments e
         JOIN users u ON u.id = e.student_id WHERE e.class_id = ? ORDER BY u.name`
      )
      .all(Number(req.params.id))
  );
});

r.post('/classes/:id/enroll', async (req, res) => {
  const classId = Number(req.params.id);
  const studentId = Number(req.body.student_id);
  const cls = await db.prepare('SELECT id FROM classes WHERE id = ?').get(classId);
  const student = await db.prepare("SELECT id FROM users WHERE id = ? AND role = 'student'").get(studentId);
  if (!cls || !student) return res.status(400).json({ error: 'Valid class and student required' });
  await db.prepare('INSERT INTO enrollments (class_id, student_id) VALUES (?, ?) ON CONFLICT DO NOTHING').run(classId, studentId);
  await audit(req, 'admin.enroll', { classId, studentId });
  res.status(201).json({ ok: true });
});

r.delete('/classes/:id/enroll/:studentId', async (req, res) => {
  await db.prepare('DELETE FROM enrollments WHERE class_id = ? AND student_id = ?').run(
    Number(req.params.id),
    Number(req.params.studentId)
  );
  await audit(req, 'admin.unenroll', { classId: req.params.id, studentId: req.params.studentId });
  res.json({ ok: true });
});

// ---- Fees ---------------------------------------------------------
r.get('/fees', async (req, res) => {
  res.json(
    await db
      .prepare(
        `SELECT f.*, s.name AS student_name, c.name AS class_name
         FROM fees f JOIN users s ON s.id = f.student_id JOIN classes c ON c.id = f.class_id
         ORDER BY f.month DESC, s.name`
      )
      .all()
  );
});

// Creates a pending fee row for every enrollment for the given month (YYYY-MM).
r.post('/fees/generate', async (req, res) => {
  const month = clean(req.body.month);
  const monthError = validateMonth(month);
  if (monthError) return res.status(400).json({ error: monthError });
  const info = await db
    .prepare(
      `INSERT INTO fees (student_id, class_id, month, amount)
       SELECT e.student_id, e.class_id, ?, c.monthly_fee
       FROM enrollments e JOIN classes c ON c.id = e.class_id
       ON CONFLICT (student_id, class_id, month) DO NOTHING`
    )
    .run(month);
  await audit(req, 'admin.fees_generate', { month, created: info.changes });
  res.json({ created: info.changes });
});

r.patch('/fees/:id/pay', async (req, res) => {
  const id = Number(req.params.id);
  const method = clean(req.body.method) || 'cash';
  if (!['cash', 'online'].includes(method)) return res.status(400).json({ error: 'Payment method must be cash or online' });
  const fee = await db.prepare('SELECT * FROM fees WHERE id = ?').get(id);
  if (!fee) return res.status(404).json({ error: 'Fee not found' });
  if (fee.status === 'paid') return res.status(400).json({ error: 'Already paid' });
  const receipt = `RC-${Date.now()}-${id}`;
  await db.prepare("UPDATE fees SET status = 'paid', method = ?, paid_at = datetime('now'), receipt_no = ? WHERE id = ?").run(
    method,
    receipt,
    id
  );
  await audit(req, 'admin.fee_paid', { feeId: id, method, receipt });
  res.json({ receipt_no: receipt });
});

// ---- Audit log ----------------------------------------------------
r.get('/audit', async (req, res) => {
  res.json(
    await db
      .prepare(
        `SELECT a.id, a.action, a.details, a.ip, a.created_at, u.name AS user_name
         FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.id DESC LIMIT 200`
      )
      .all()
  );
});

export default r;
