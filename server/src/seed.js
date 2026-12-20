import bcrypt from 'bcryptjs';
import { db, pool } from './db.js';
import { protect, validateEncryptionConfig } from './utils/fieldCrypto.js';

validateEncryptionConfig();

const tables = ['audit_log', 'marks', 'materials', 'fees', 'attendance', 'parent_links', 'enrollments', 'classes', 'users'];
for (const table of tables) await db.prepare(`TRUNCATE ${table} RESTART IDENTITY CASCADE`).run();

const addUser = db.prepare(
  'INSERT INTO users (name, email, password_hash, role, status, phone, nic) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id'
);
const mk = async (name, email, pw, role, status = 'active', phone = null, nic = null) =>
  Number((await addUser.run(name, email, bcrypt.hashSync(pw, 12), role, status, protect(phone), protect(nic))).lastInsertRowid);

const admin = await mk('Institute Admin', 'admin@tuitionhub.lk', 'Admin@123', 'admin', 'active', '0112345678');
const t1 = await mk('Mr. Perera', 'perera@tuitionhub.lk', 'Teacher@123', 'teacher', 'active', '0771112222', '197612345678');
const t2 = await mk('Ms. Silva', 'silva@tuitionhub.lk', 'Teacher@123', 'teacher', 'active', '0773334444', '198223456789');
await mk('Mr. Fernando (pending)', 'fernando@tuitionhub.lk', 'Teacher@123', 'teacher', 'pending', '0775556666', '198534567890');
const s1 = await mk('Kavindu Jayasinghe', 'kavindu@student.lk', 'Student@123', 'student', 'active', '0701111111');
const s2 = await mk('Nethmi Weerasinghe', 'nethmi@student.lk', 'Student@123', 'student', 'active', '0702222222');
const s3 = await mk('Sahan Gunawardena', 'sahan@student.lk', 'Student@123', 'student', 'active', '0703333333');
const p1 = await mk('Mrs. Jayasinghe', 'parent1@parent.lk', 'Parent@123', 'parent', 'active', '0714444444', '198045678901');

const addClass = db.prepare('INSERT INTO classes (name, subject, teacher_id, monthly_fee, schedule) VALUES (?, ?, ?, ?, ?) RETURNING id');
const c1 = Number((await addClass.run('A/L Combined Maths 2027', 'Combined Mathematics', t1, 3500, 'Sat 8:00-11:00')).lastInsertRowid);
const c2 = Number((await addClass.run('O/L Science 2026', 'Science', t2, 2500, 'Sun 9:00-11:00')).lastInsertRowid);

const enroll = db.prepare('INSERT INTO enrollments (class_id, student_id) VALUES (?, ?) ON CONFLICT DO NOTHING');
for (const [c, s] of [[c1, s1], [c1, s2], [c2, s1], [c2, s3]]) await enroll.run(c, s);
await db.prepare('INSERT INTO parent_links (parent_id, student_id) VALUES (?, ?)').run(p1, s1);

const att = db.prepare('INSERT INTO attendance (class_id, student_id, date, status, marked_by) VALUES (?, ?, ?, ?, ?)');
for (const [date, index] of [['2026-11-07', 0], ['2026-11-14', 1]]) {
  await att.run(c1, s1, date, 'present', t1);
  await att.run(c1, s2, date, index === 0 ? 'present' : 'absent', t1);
  await att.run(c2, s1, date, index === 0 ? 'late' : 'present', t2);
  await att.run(c2, s3, date, 'present', t2);
}

const mark = db.prepare('INSERT INTO marks (class_id, student_id, assessment, score, max_score, entered_by) VALUES (?, ?, ?, ?, ?, ?)');
for (const row of [[c1, s1, 'Monthly Test 1', 78], [c1, s2, 'Monthly Test 1', 91], [c2, s1, 'Unit Test 1', 64], [c2, s3, 'Unit Test 1', 72]]) {
  await mark.run(row[0], row[1], row[2], row[3], 100, row[0] === c1 ? t1 : t2);
}

const fee = db.prepare('INSERT INTO fees (student_id, class_id, month, amount, status, method, paid_at, receipt_no) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
await fee.run(s1, c1, '2026-10', 3500, 'paid', 'cash', '2026-10-05 10:00:00', 'RC-SEED-1');
await fee.run(s1, c1, '2026-11', 3500, 'pending', null, null, null);
await fee.run(s2, c1, '2026-11', 3500, 'pending', null, null, null);
await fee.run(s1, c2, '2026-11', 2500, 'pending', null, null, null);
await db.prepare('INSERT INTO audit_log (user_id, action, details, ip) VALUES (?, ?, ?, ?)').run(admin, 'seed', '{}', 'local');
await pool.end();

console.log('Seed complete. Demo logins:');
console.log('  admin    admin@tuitionhub.lk     Admin@123');
console.log('  teacher  perera@tuitionhub.lk    Teacher@123');
console.log('  student  kavindu@student.lk      Student@123');
console.log('  parent   parent1@parent.lk       Parent@123   (linked to Kavindu)');
