import { useEffect, useState } from 'react';
import { api, useApi } from '../api.js';

function CloseIcon() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
      <path d="M6 6l12 12M18 6L6 18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

export default function Teacher() {
  const classes = useApi('/teacher/classes');
  const [selected, setSelected] = useState(null);

  if (classes.error) return <div className="alert error">{classes.error}</div>;
  if (!classes.data) return <p className="muted">Loading…</p>;
  if (!classes.data.length) return <div className="card">No classes assigned to you yet. Ask the admin to assign one.</div>;

  const current = classes.data.find((c) => c.id === selected) || classes.data[0];

  return (
    <>
      <div className="card">
        <h2>My classes</h2>
        <div className="row wrap">
          {classes.data.map((c) => (
            <button key={c.id} className={`btn ${c.id === current.id ? '' : 'ghost'}`} onClick={() => setSelected(c.id)}>
              {c.name}
            </button>
          ))}
        </div>
      </div>
      <ClassView key={current.id} cls={current} />
    </>
  );
}

function ClassView({ cls }) {
  const [tab, setTab] = useState('Attendance');
  return (
    <>
      <nav className="tabs">
        {['Attendance', 'Materials', 'Marks'].map((t) => (
          <button key={t} className={t === tab ? 'active' : ''} onClick={() => setTab(t)}>{t}</button>
        ))}
      </nav>
      {tab === 'Attendance' && <Attendance cls={cls} />}
      {tab === 'Materials' && <Materials cls={cls} />}
      {tab === 'Marks' && <Marks cls={cls} />}
    </>
  );
}

function Attendance({ cls }) {
  const students = useApi(`/teacher/classes/${cls.id}/students`);
  const [date, setDate] = useState(new Date().toISOString().slice(0, 10));
  const [status, setStatus] = useState({});
  const [msg, setMsg] = useState('');
  const [ok, setOk] = useState('');

  useEffect(() => {
    api(`/teacher/classes/${cls.id}/attendance?date=${date}`)
      .then((rows) => setStatus(Object.fromEntries(rows.map((r) => [r.student_id, r.status]))))
      .catch((e) => setMsg(e.message));
  }, [cls.id, date]);

  async function save() {
    setMsg(''); setOk('');
    const records = (students.data || []).map((s) => ({ student_id: s.id, status: status[s.id] || 'absent' }));
    try {
      const d = await api(`/teacher/classes/${cls.id}/attendance`, { method: 'POST', body: { date, records } });
      setOk(`Saved attendance for ${d.saved} students`);
    } catch (e) {
      setMsg(e.message);
    }
  }

  return (
    <div className="card">
      <div className="row between">
        <h2>Attendance</h2>
        <input type="date" value={date} onChange={(e) => setDate(e.target.value)} />
      </div>
      {msg && <div className="alert error">{msg}</div>}
      {ok && <div className="alert ok">{ok}</div>}
      <table>
        <thead><tr><th>Student</th><th>Status</th></tr></thead>
        <tbody>
          {(students.data || []).map((s) => (
            <tr key={s.id}>
              <td>{s.name}</td>
              <td>
                <select value={status[s.id] || 'absent'} onChange={(e) => setStatus({ ...status, [s.id]: e.target.value })}>
                  <option value="present">Present</option>
                  <option value="late">Late</option>
                  <option value="absent">Absent</option>
                </select>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {students.data?.length === 0 && <p className="muted">No students enrolled yet.</p>}
      <button className="btn" onClick={save} disabled={!students.data?.length}>Save attendance</button>
    </div>
  );
}

function Materials({ cls }) {
  const list = useApi(`/teacher/classes/${cls.id}/materials`);
  const [title, setTitle] = useState('');
  const [file, setFile] = useState(null);
  const [msg, setMsg] = useState('');
  const [ok, setOk] = useState('');
  const [editing, setEditing] = useState(null);
  const [editTitle, setEditTitle] = useState('');
  const [removing, setRemoving] = useState(null);

  async function upload(e) {
    e.preventDefault();
    setMsg(''); setOk('');
    const fd = new FormData();
    fd.append('title', title);
    fd.append('file', file);
    try {
      await api(`/teacher/classes/${cls.id}/materials`, { method: 'POST', body: fd });
      setTitle(''); setFile(null); e.target.reset();
      setOk('Uploaded');
      list.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }

  function beginEdit(material) {
    setEditing(material);
    setEditTitle(material.title);
    setMsg('');
    setOk('');
  }

  async function saveEdit(e) {
    e.preventDefault();
    if (!editing) return;
    setMsg('');
    try {
      await api(`/teacher/materials/${editing.id}`, { method: 'PATCH', body: { title: editTitle } });
      setEditing(null);
      setOk('Material title updated');
      list.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }

  async function removeMaterial() {
    if (!removing) return;
    setMsg('');
    try {
      await api(`/teacher/materials/${removing.id}`, { method: 'DELETE' });
      setRemoving(null);
      setOk('Material removed');
      list.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }

  return (
    <>
      <div className="card">
        <h2>Upload notes or papers</h2>
        {msg && <div className="alert error">{msg}</div>}
        {ok && <div className="alert ok">{ok}</div>}
        <form className="row wrap" onSubmit={upload}>
          <input placeholder="Title" value={title} onChange={(e) => setTitle(e.target.value)} required />
          <input type="file" onChange={(e) => setFile(e.target.files[0])} required />
          <button className="btn" type="submit">Upload</button>
        </form>
      </div>
      <div className="card">
        <h2>Uploaded materials</h2>
        <table>
          <thead><tr><th>Title</th><th>File</th><th>Uploaded</th><th></th></tr></thead>
          <tbody>
            {(list.data || []).map((m) => (
              <tr key={m.id}>
                <td>{m.title}</td><td>{m.original_name}</td><td>{m.created_at}</td>
                <td>
                  <div className="row wrap">
                    <a className="btn small ghost" href={`/api/portal/materials/${m.id}/download`}>Download</a>
                    <button className="btn small ghost" onClick={() => beginEdit(m)}>Edit</button>
                    <button className="btn small danger" onClick={() => setRemoving(m)}>Remove</button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.data?.length === 0 && <p className="muted">Nothing uploaded yet.</p>}
      </div>
      {editing && (
        <div className="dialog-backdrop" role="presentation">
          <form className="dialog" onSubmit={saveEdit} role="dialog" aria-modal="true" aria-labelledby="edit-material-title">
            <div className="row between">
              <h2 id="edit-material-title">Edit material</h2>
              <button type="button" className="dialog-close" onClick={() => setEditing(null)} aria-label="Close dialog"><CloseIcon /></button>
            </div>
            <p className="muted">{editing.original_name}</p>
            <label className="dialog-label">
              Material title
              <input value={editTitle} onChange={(e) => setEditTitle(e.target.value)} maxLength="150" required autoFocus />
            </label>
            <div className="row dialog-actions">
              <button type="button" className="btn ghost" onClick={() => setEditing(null)}>Cancel</button>
              <button type="submit" className="btn">Save changes</button>
            </div>
          </form>
        </div>
      )}
      {removing && (
        <div className="dialog-backdrop" role="presentation">
          <div className="dialog" role="dialog" aria-modal="true" aria-labelledby="remove-material-title">
            <div className="row between">
              <h2 id="remove-material-title">Remove material?</h2>
              <button type="button" className="dialog-close" onClick={() => setRemoving(null)} aria-label="Close dialog"><CloseIcon /></button>
            </div>
            <p>“{removing.title}” will be removed for enrolled students and the uploaded file will be deleted.</p>
            <div className="row dialog-actions">
              <button type="button" className="btn ghost" onClick={() => setRemoving(null)}>Cancel</button>
              <button type="button" className="btn danger" onClick={removeMaterial}>Remove material</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

function Marks({ cls }) {
  const students = useApi(`/teacher/classes/${cls.id}/students`);
  const marks = useApi(`/teacher/classes/${cls.id}/marks`);
  const [assessment, setAssessment] = useState('');
  const [max, setMax] = useState('100');
  const [scores, setScores] = useState({});
  const [msg, setMsg] = useState('');
  const [ok, setOk] = useState('');
  const [editing, setEditing] = useState(null);
  const [editScore, setEditScore] = useState('');

  async function save(e) {
    e.preventDefault();
    setMsg(''); setOk('');
    const rows = (students.data || [])
      .filter((s) => scores[s.id] !== undefined && scores[s.id] !== '')
      .map((s) => ({ student_id: s.id, score: scores[s.id] }));
    if (!rows.length) return setMsg('Enter at least one score');
    try {
      const d = await api(`/teacher/classes/${cls.id}/marks`, { method: 'POST', body: { assessment, max_score: max, scores: rows } });
      setOk(`Saved ${d.saved} marks`);
      setAssessment(''); setScores({});
      marks.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }
  function edit(m) {
    setEditing(m);
    setEditScore(String(m.score));
    setMsg('');
  }

  async function saveEdit(e) {
    e.preventDefault();
    if (!editing) return;
    setMsg('');
    try {
      await api(`/teacher/marks/${editing.id}`, { method: 'PATCH', body: { score: editScore } });
      setOk('Mark updated successfully');
      setEditing(null);
      marks.reload();
    } catch (err) {
      setMsg(err.message);
    }
  }

  return (
    <>
      <div className="card">
        <h2>Enter marks</h2>
        {msg && <div className="alert error">{msg}</div>}
        {ok && <div className="alert ok">{ok}</div>}
        <form onSubmit={save}>
          <div className="row wrap">
            <input placeholder="Assessment name" value={assessment} onChange={(e) => setAssessment(e.target.value)} required />
            <input type="number" placeholder="Max score" value={max} onChange={(e) => setMax(e.target.value)} required />
          </div>
          <table>
            <thead><tr><th>Student</th><th>Score</th></tr></thead>
            <tbody>
              {(students.data || []).map((s) => (
                <tr key={s.id}>
                  <td>{s.name}</td>
                  <td><input type="number" value={scores[s.id] ?? ''} onChange={(e) => setScores({ ...scores, [s.id]: e.target.value })} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          <button className="btn" type="submit">Save marks</button>
        </form>
      </div>
      <div className="card">
        <h2>Recorded marks</h2>
        <table>
          <thead><tr><th>Assessment</th><th>Student</th><th>Score</th><th>Updated</th><th></th></tr></thead>
          <tbody>
            {(marks.data || []).map((m) => (
              <tr key={m.id}>
                <td>{m.assessment}</td><td>{m.student_name}</td><td>{m.score} / {m.max_score}</td><td>{m.updated_at}</td>
                <td><button className="btn small ghost" onClick={() => edit(m)}>Edit</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && (
        <div className="dialog-backdrop" role="presentation">
          <form className="dialog" onSubmit={saveEdit} role="dialog" aria-modal="true" aria-labelledby="edit-mark-title">
            <div className="row between">
              <h2 id="edit-mark-title">Edit mark</h2>
              <button type="button" className="dialog-close" onClick={() => setEditing(null)} aria-label="Close dialog"><CloseIcon /></button>
            </div>
            <p className="muted">{editing.student_name} · {editing.assessment}</p>
            <label className="dialog-label">
              Score
              <input type="number" min="0" max={editing.max_score} value={editScore} onChange={(e) => setEditScore(e.target.value)} autoFocus required />
            </label>
            <div className="row dialog-actions">
              <button type="button" className="btn ghost" onClick={() => setEditing(null)}>Cancel</button>
              <button type="submit" className="btn">Save changes</button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}
