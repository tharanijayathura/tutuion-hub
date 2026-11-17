import { useEffect, useState } from 'react';
import { useApi } from '../api.js';

const money = (n) => `Rs. ${Number(n || 0).toLocaleString()}`;

// Used by both students (their own data) and parents (a linked child).
export default function Portal({ user }) {
  const children = useApi('/portal/children');
  const [childId, setChildId] = useState(null);

  useEffect(() => {
    if (children.data?.length && !childId) setChildId(children.data[0].id);
  }, [children.data, childId]);

  const dash = useApi(childId ? `/portal/students/${childId}/dashboard` : null);

  if (children.error) return <div className="alert error">{children.error}</div>;
  if (!children.data) return <p className="muted">Loading…</p>;
  if (!children.data.length) {
    return <div className="card">No students are linked to your account yet. Ask the institute admin to link your child.</div>;
  }

  const d = dash.data;

  return (
    <>
      {user.role === 'parent' && (
        <div className="card row">
          <strong>Viewing:</strong>
          <select value={childId || ''} onChange={(e) => setChildId(Number(e.target.value))}>
            {children.data.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
        </div>
      )}
      {dash.error && <div className="alert error">{dash.error}</div>}
      {!d && !dash.error && <p className="muted">Loading…</p>}
      {d && (
        <>
          <h2 className="page-title">{d.student.name}</h2>

          <div className="card">
            <h2>Classes & attendance</h2>
            <table>
              <thead><tr><th>Class</th><th>Teacher</th><th>Schedule</th><th>Attendance</th></tr></thead>
              <tbody>
                {d.classes.map((c) => {
                  const a = d.attendance.find((x) => x.class_id === c.id);
                  const present = Number(a?.present || 0);
                  const late = Number(a?.late || 0);
                  const total = Number(a?.total || 0);
                  const pct = total ? Math.round(((present + late) / total) * 100) : null;
                  return (
                    <tr key={c.id}>
                      <td>{c.name}</td><td>{c.teacher}</td><td>{c.schedule || '—'}</td>
                      <td>{pct === null ? '—' : `${pct}% (${present} present, ${late} late of ${total})`}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!d.classes.length && <p className="muted">Not enrolled in any class yet.</p>}
          </div>

          <div className="card">
            <h2>Marks</h2>
            <table>
              <thead><tr><th>Class</th><th>Assessment</th><th>Score</th></tr></thead>
              <tbody>
                {d.marks.map((m) => (
                  <tr key={m.id}><td>{m.class_name}</td><td>{m.assessment}</td><td>{m.score} / {m.max_score}</td></tr>
                ))}
              </tbody>
            </table>
            {!d.marks.length && <p className="muted">No marks recorded yet.</p>}
          </div>

          <div className="card">
            <h2>Fees</h2>
            <table>
              <thead><tr><th>Month</th><th>Class</th><th>Amount</th><th>Status</th><th>Receipt</th></tr></thead>
              <tbody>
                {d.fees.map((f) => (
                  <tr key={f.id}>
                    <td>{f.month}</td><td>{f.class_name}</td><td>{money(f.amount)}</td>
                    <td><span className={`pill ${f.status}`}>{f.status}</span></td>
                    <td>{f.receipt_no || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!d.fees.length && <p className="muted">No fee records yet.</p>}
          </div>

          <div className="card">
            <h2>Notes & papers</h2>
            <table>
              <thead><tr><th>Title</th><th>Class</th><th>Added</th><th></th></tr></thead>
              <tbody>
                {d.materials.map((m) => (
                  <tr key={m.id}>
                    <td>{m.title}</td><td>{m.class_name}</td><td>{m.created_at}</td>
                    <td><a className="btn small ghost" href={`/api/portal/materials/${m.id}/download`}>Download</a></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!d.materials.length && <p className="muted">No materials shared yet.</p>}
          </div>
        </>
      )}
    </>
  );
}
