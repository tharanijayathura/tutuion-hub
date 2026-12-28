import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { db, pool } from './db.js';
import { protect } from './utils/fieldCrypto.js';

if (process.env.NODE_ENV === 'production') {
  throw new Error('demoData.js cannot be executed in production');
}

const demoUserCredential = process.env.DEMO_USER_PASSWORD || crypto.randomBytes(12).toString('base64url');
const demoAdminCredential = process.env.DEMO_ADMIN_PASSWORD || crypto.randomBytes(12).toString('base64url');

async function findOrCreateUser({ name, email, role, status = 'active', phone, nic, userPassword = demoUserCredential }) {
  const existing = await db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) return Number(existing.id);
  const result = await db
    .prepare(
      `INSERT INTO users (name, email, password_hash, role, status, phone, nic)
       VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`
    )
    .run(name, email, bcrypt.hashSync(userPassword, 10), role, status, protect(phone), protect(nic));
  return Number(result.lastInsertRowid);
}

async function findOrCreateClass({ name, subject, teacherId, monthlyFee, schedule }) {
  const existing = await db.prepare('SELECT id FROM classes WHERE name = ? AND subject = ?').get(name, subject);
  if (existing) return Number(existing.id);
  const result = await db
    .prepare(
      'INSERT INTO classes (name, subject, teacher_id, monthly_fee, schedule) VALUES (?, ?, ?, ?, ?) RETURNING id'
    )
    .run(name, subject, teacherId, monthlyFee, schedule);
  return Number(result.lastInsertRowid);
}

async function addDemoData() {
  const adminId = await findOrCreateUser({
    name: 'Institute Admin',
    email: 'admin@tuitionhub.lk',
    role: 'admin',
    phone: '0112345678',
    userPassword: demoAdminCredential,
  });

  const teachers = await Promise.all([
    findOrCreateUser({ name: 'Dr. Anjali Perera', email: 'anjali.teacher@tuitionhub.lk', role: 'teacher', phone: '0778001001', nic: '198812345601' }),
    findOrCreateUser({ name: 'Mr. Dinesh Kumar', email: 'dinesh.teacher@tuitionhub.lk', role: 'teacher', phone: '0778001002', nic: '198912345602' }),
    findOrCreateUser({ name: 'Ms. Farah Nizam', email: 'farah.teacher@tuitionhub.lk', role: 'teacher', phone: '0778001003', nic: '199012345603' }),
  ]);
  const students = await Promise.all([
    findOrCreateUser({ name: 'Amaya Fernando', email: 'amaya.demo@student.lk', role: 'student', phone: '0708002001' }),
    findOrCreateUser({ name: 'Bimath Perera', email: 'bimath.demo@student.lk', role: 'student', phone: '0708002002' }),
    findOrCreateUser({ name: 'Chenuli Silva', email: 'chenuli.demo@student.lk', role: 'student', phone: '0708002003' }),
    findOrCreateUser({ name: 'Dulith Jayawardena', email: 'dulith.demo@student.lk', role: 'student', phone: '0708002004' }),
    findOrCreateUser({ name: 'Eshan Wickramasinghe', email: 'eshan.demo@student.lk', role: 'student', phone: '0708002005' }),
    findOrCreateUser({ name: 'Fathima Rahman', email: 'fathima.demo@student.lk', role: 'student', phone: '0708002006' }),
  ]);
  const parents = await Promise.all([
    findOrCreateUser({ name: 'Mr. Fernando', email: 'fernando.demo@parent.lk', role: 'parent', phone: '0718003001', nic: '197812345604' }),
    findOrCreateUser({ name: 'Mrs. Perera', email: 'perera.demo@parent.lk', role: 'parent', phone: '0718003002', nic: '198212345605' }),
    findOrCreateUser({ name: 'Mrs. Rahman', email: 'rahman.demo@parent.lk', role: 'parent', phone: '0718003003', nic: '198512345606' }),
  ]);

  const classes = await Promise.all([
    findOrCreateClass({ name: 'Grade 10 Mathematics', subject: 'Mathematics', teacherId: teachers[0], monthlyFee: 3000, schedule: 'Monday 16:00-18:00' }),
    findOrCreateClass({ name: 'Advanced Physics', subject: 'Physics', teacherId: teachers[1], monthlyFee: 4000, schedule: 'Wednesday 16:00-18:00' }),
    findOrCreateClass({ name: 'English Literature', subject: 'English', teacherId: teachers[2], monthlyFee: 2500, schedule: 'Saturday 13:00-15:00' }),
  ]);

  const enrollments = [
    [classes[0], students[0]], [classes[0], students[1]], [classes[0], students[2]],
    [classes[1], students[1]], [classes[1], students[3]], [classes[1], students[4]],
    [classes[2], students[0]], [classes[2], students[3]], [classes[2], students[5]],
  ];
  for (const [classId, studentId] of enrollments) {
    await db.prepare('INSERT INTO enrollments (class_id, student_id) VALUES (?, ?) ON CONFLICT DO NOTHING').run(classId, studentId);
  }

  const links = [[parents[0], students[0]], [parents[0], students[1]], [parents[1], students[2]], [parents[2], students[5]]];
  for (const [parentId, studentId] of links) {
    await db.prepare('INSERT INTO parent_links (parent_id, student_id) VALUES (?, ?) ON CONFLICT DO NOTHING').run(parentId, studentId);
  }

  const attendance = [
    [classes[0], students[0], '2026-11-03', 'present', teachers[0]],
    [classes[0], students[1], '2026-11-03', 'late', teachers[0]],
    [classes[0], students[2], '2026-11-03', 'absent', teachers[0]],
    [classes[1], students[1], '2026-11-05', 'present', teachers[1]],
    [classes[1], students[3], '2026-11-05', 'present', teachers[1]],
    [classes[1], students[4], '2026-11-05', 'late', teachers[1]],
    [classes[2], students[0], '2026-11-07', 'present', teachers[2]],
    [classes[2], students[3], '2026-11-07', 'absent', teachers[2]],
    [classes[2], students[5], '2026-11-07', 'present', teachers[2]],
  ];
  for (const row of attendance) {
    await db.prepare(
      `INSERT INTO attendance (class_id, student_id, date, status, marked_by)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (class_id, student_id, date) DO NOTHING`
    ).run(...row);
  }

  const marks = [
    [classes[0], students[0], 'Term Test', 82, teachers[0]],
    [classes[0], students[1], 'Term Test', 74, teachers[0]],
    [classes[0], students[2], 'Term Test', 68, teachers[0]],
    [classes[1], students[1], 'Mechanics Quiz', 88, teachers[1]],
    [classes[1], students[3], 'Mechanics Quiz', 79, teachers[1]],
    [classes[1], students[4], 'Mechanics Quiz', 91, teachers[1]],
    [classes[2], students[0], 'Poetry Analysis', 85, teachers[2]],
    [classes[2], students[3], 'Poetry Analysis', 73, teachers[2]],
    [classes[2], students[5], 'Poetry Analysis', 89, teachers[2]],
  ];
  for (const [classId, studentId, assessment, score, teacherId] of marks) {
    const existing = await db.prepare(
      'SELECT id FROM marks WHERE class_id = ? AND student_id = ? AND assessment = ?'
    ).get(classId, studentId, assessment);
    if (!existing) {
      await db.prepare(
        'INSERT INTO marks (class_id, student_id, assessment, score, max_score, entered_by) VALUES (?, ?, ?, ?, ?, ?)'
      ).run(classId, studentId, assessment, score, 100, teacherId);
    }
  }

  for (const [classId, studentId, amount] of [
    [classes[0], students[0], 3000], [classes[0], students[1], 3000], [classes[0], students[2], 3000],
    [classes[1], students[1], 4000], [classes[1], students[3], 4000], [classes[1], students[4], 4000],
    [classes[2], students[0], 2500], [classes[2], students[3], 2500], [classes[2], students[5], 2500],
  ]) {
    await db.prepare(
      `INSERT INTO fees (student_id, class_id, month, amount)
       VALUES (?, ?, '2026-11', ?)
       ON CONFLICT (student_id, class_id, month) DO NOTHING`
    ).run(studentId, classId, amount);
  }

  await db.prepare('INSERT INTO audit_log (user_id, action, details, ip) VALUES (?, ?, ?, ?)').run(
    adminId,
    'demo_data_added',
    JSON.stringify({ teachers: teachers.length, students: students.length, parents: parents.length, classes: classes.length }),
    'local'
  );

  console.log('Additional demo data added without deleting existing records.');
  console.log('Admin login: admin@tuitionhub.lk / Admin@123');
  console.log(`All new demo accounts use password: ${password}`);
}

try {
  await addDemoData();
} finally {
  await pool.end();
}
