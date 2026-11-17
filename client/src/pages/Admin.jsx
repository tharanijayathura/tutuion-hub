import { useState } from 'react';
import { api, useApi } from '../api.js';

const TABS = ['Overview', 'Users', 'Classes', 'Fees', 'Audit log'];

export default function Admin() {
  const [tab, setTab] = useState('Overview');
  return (
    <div className="admin-page">
      <nav className="tabs">
        {TABS.map((t) => (
          <button key={t} className={t === tab ? 'active' : ''} onClick={() => setTab(t)}>
            {t}
          </button>
        ))}
      </nav>
      {tab === 'Overview' && <Overview />}
      {tab === 'Users' && <Users />}
      {tab === 'Classes' && <Classes />}
      {tab === 'Fees' && <Fees />}
      {tab === 'Audit log' && <Audit />}
    </div>
  );
}

const money = (n) => `Rs. ${Number(n || 0).toLocaleString()}`;

function Overview() {
  const { data, error } = useApi('/admin/summary');
  if (error) return <div className="alert error">{error}</div>;
  if (!data) return <p className="muted">Loading…</p>;
  const count = (role) => data.users.find((u) => u.role === role)?.n || 0;
  const fee = (s) => data.fees.find((f) => f.status === s) || { n: 0, total: 0 };
  return (
    <div className="grid">
      <Stat label="Students" value={count('student')} />
      <Stat label="Teachers" value={count('teacher')} note={data.pendingTeachers ? `${data.pendingTeachers} awaiting approval` : ''} />
      <Stat label="Parents" value={count('parent')} />
      <Stat label="Classes" value={data.classes} />
      <Stat label="Fees collected" value={money(fee('paid').total)} note={`${fee('paid').n} payments`} />
      <Stat label="Fees outstanding" value={money(fee('pending').total)} note={`${fee('pending').n} unpaid`} />
    </div>
  );
}

function Stat({ label, value, note }) {
  return (
    <div className="card stat">
      <div className="muted">{label}</div>
      <div className="big">{value}</div>
      {note && <div className="note">{note}</div>}
    </div>
  );
}

function Users() {
  const users = useApi('/admin/users');
  const links = useApi('/admin/parent-links');
  const [link, setLink] = useState({ parent_id: '', student_id: '' });
  const [msg, setMsg] = useState('');

  async function setStatus(id, status) {
    setMsg('');
    try {
      await api(`/admin/users/${id}/status`, { method: 'PATCH', body: { status } });
      users.reload();
    } catch (e) {
      setMsg(e.message);
    }
  }
  async function addLink(e) {
    e.preventDefault();
    setMsg('');
    try {
      await api('/admin/parent-links', { method: 'POST', body: link });
      setLink({ parent_id: '', student_id: '' });
      links.reload();
    } catch (e2) {
      setMsg(e2.message);
    }
  }

  const list = users.data || [];
  const parents = list.filter((u) => u.role === 'parent');
  const students = list.filter((u) => u.role === 'student');

  return (
    <>
      {msg && <div className="alert error">{msg}</div>}
      <div className="card">
        <h2>All users</h2>
        <table>
          <thead>
            <tr><th>Name</th><th>Email</th><th>Role</th><th>Phone</th><th>NIC</th><th>Status</th><th></th></tr>
          </thead>
          <tbody>
            {list.map((u) => (
              <tr key={u.id}>
                <td data-label="Name">{u.name}</td>
                <td data-label="Email">{u.email}</td>
                <td data-label="Role">{u.role}</td>
                <td data-label="Phone">{u.phone || '—'}</td>
                <td data-label="NIC">{u.nic || '—'}</td>
                <td data-label="Status"><span className={`pill ${u.status}`}>{u.status}</span></td>
                <td data-label="Actions" className="actions">
                  {u.status === 'pending' && <button className="btn small" onClick={() => setStatus(u.id, 'active')}>Approve</button>}
                  {u.status === 'active' && u.role !== 'admin' && <button className="btn small danger" onClick={() => setStatus(u.id, 'suspended')}>Suspend</button>}
                  {u.status === 'suspended' && <button className="btn small" onClick={() => setStatus(u.id, 'active')}>Reactivate</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h2>Link a parent to a student</h2>
        <form className="row" onSubmit={addLink}>
          <select value={link.parent_id} onChange={(e) => setLink({ ...link, parent_id: e.target.value })} required>
            <option value="">Select parent…</option>
            {parents.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <select value={link.student_id} onChange={(e) => setLink({ ...link, student_id: e.target.value })} required>
            <option value="">Select student…</option>
            {students.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          <button className="btn" type="submit">Link</button>
        </form>
        <ul className="plain">
          {(links.data || []).map((l) => (
            <li key={`${l.parent_id}-${l.student_id}`}>{l.parent_name} → {l.student_name}</li>
          ))}
        </ul>
      </div>
    </>
  );
}

function Classes() {
  const classes = useApi('/admin/classes');
  const users = useApi('/admin/users');
  const [form, setForm] = useState({ name: '', subject: '', teacher_id: '', monthly_fee: '', schedule: '' });
  const [enroll, setEnroll] = useState({ class_id: '', student_id: '' });
  const [msg, setMsg] = useState('');
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const teachers = (users.data || []).filter((u) => u.role === 'teacher' && u.status === 'active');
  const students = (users.data || []).filter((u) => u.role === 'student' && u.status === 'active');

  async function create(e) {
    e.preventDefault();
    setMsg('');
    try {
      await api('/admin/classes', { method: 'POST', body: form });
      setForm({ name: '', subject: '', teacher_id: '', monthly_fee: '', schedule: '' });
      classes.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }
  async function enrol(e) {
    e.preventDefault();
    setMsg('');
    try {
      await api(`/admin/classes/${enroll.class_id}/enroll`, { method: 'POST', body: { student_id: enroll.student_id } });
      setEnroll({ ...enroll, student_id: '' });
      classes.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }

  return (
    <>
      {msg && <div className="alert error">{msg}</div>}
      <div className="card">
        <h2>Classes</h2>
        <table>
          <thead><tr><th>Class</th><th>Subject</th><th>Teacher</th><th>Schedule</th><th>Fee / month</th><th>Enrolled</th></tr></thead>
          <tbody>
            {(classes.data || []).map((c) => (
              <tr key={c.id}>
                <td data-label="Class">{c.name}</td><td data-label="Subject">{c.subject}</td><td data-label="Teacher">{c.teacher_name}</td>
                <td data-label="Schedule">{c.schedule || '—'}</td><td data-label="Fee / month">{money(c.monthly_fee)}</td><td data-label="Enrolled">{c.enrolled}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h2>Create a class</h2>
        <form className="row wrap" onSubmit={create}>
          <input placeholder="Class name" value={form.name} onChange={set('name')} required />
          <input placeholder="Subject" value={form.subject} onChange={set('subject')} required />
          <select value={form.teacher_id} onChange={set('teacher_id')} required>
            <option value="">Teacher…</option>
            {teachers.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
          <input type="number" placeholder="Monthly fee" value={form.monthly_fee} onChange={set('monthly_fee')} />
          <input placeholder="Schedule (e.g. Sat 8-11)" value={form.schedule} onChange={set('schedule')} />
          <button className="btn" type="submit">Create</button>
        </form>
      </div>

      <div className="card">
        <h2>Enrol a student</h2>
        <form className="row" onSubmit={enrol}>
          <select value={enroll.class_id} onChange={(e) => setEnroll({ ...enroll, class_id: e.target.value })} required>
            <option value="">Class…</option>
            {(classes.data || []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          <select value={enroll.student_id} onChange={(e) => setEnroll({ ...enroll, student_id: e.target.value })} required>
            <option value="">Student…</option>
            {students.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          <button className="btn" type="submit">Enrol</button>
        </form>
      </div>
    </>
  );
}

function Fees() {
  const fees = useApi('/admin/fees');
  const [month, setMonth] = useState(new Date().toISOString().slice(0, 7));
  const [msg, setMsg] = useState('');
  const [ok, setOk] = useState('');

  async function generate(e) {
    e.preventDefault();
    setMsg(''); setOk('');
    try {
      const d = await api('/admin/fees/generate', { method: 'POST', body: { month } });
      setOk(`${d.created} new fee records created for ${month}`);
      fees.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }
  async function pay(id, method) {
    setMsg(''); setOk('');
    try {
      const d = await api(`/admin/fees/${id}/pay`, { method: 'PATCH', body: { method } });
      setOk(`Payment recorded. Receipt ${d.receipt_no}`);
      fees.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }

  return (
    <>
      {msg && <div className="alert error">{msg}</div>}
      {ok && <div className="alert ok">{ok}</div>}
      <div className="card">
        <h2>Generate monthly fees</h2>
        <form className="row" onSubmit={generate}>
          <input type="month" value={month} onChange={(e) => setMonth(e.target.value)} required />
          <button className="btn" type="submit">Generate for all enrolments</button>
        </form>
      </div>
      <div className="card">
        <h2>Fee records</h2>
        <table>
          <thead><tr><th>Month</th><th>Student</th><th>Class</th><th>Amount</th><th>Status</th><th>Receipt</th><th></th></tr></thead>
          <tbody>
            {(fees.data || []).map((f) => (
              <tr key={f.id}>
                <td data-label="Month">{f.month}</td><td data-label="Student">{f.student_name}</td><td data-label="Class">{f.class_name}</td><td data-label="Amount">{money(f.amount)}</td>
                <td data-label="Status"><span className={`pill ${f.status}`}>{f.status}</span></td>
                <td data-label="Receipt">{f.receipt_no || '—'}</td>
                <td data-label="Actions" className="actions">
                  {f.status === 'pending' && (
                    <>
                      <button className="btn small" onClick={() => pay(f.id, 'cash')}>Cash</button>
                      <button className="btn small ghost" onClick={() => pay(f.id, 'online')}>Online</button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function Audit() {
  const { data, error, reload } = useApi('/admin/audit');
  if (error) return <div className="alert error">{error}</div>;
  return (
    <div className="card">
      <div className="row between">
        <h2>Audit log (latest 200)</h2>
        <button className="btn small ghost" onClick={reload}>Refresh</button>
      </div>
      <table>
        <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Details</th><th>IP</th></tr></thead>
        <tbody>
          {(data || []).map((a) => (
            <tr key={a.id}>
              <td data-label="Time">{a.created_at}</td><td data-label="User">{a.user_name || '—'}</td><td data-label="Action"><code>{a.action}</code></td>
              <td data-label="Details" className="mono">{a.details}</td><td data-label="IP">{a.ip}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
