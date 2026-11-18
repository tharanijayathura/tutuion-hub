import { useState } from 'react';
import { api } from '../api.js';
import tuitionImage from '../images/1.png';

function EyeIcon({ hidden }) {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
      <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="12" cy="12" r="3" fill="none" stroke="currentColor" strokeWidth="2" />
      {hidden && <path d="M4 4l16 16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />}
    </svg>
  );
}

export default function Auth({ onLogin }) {
  const [mode, setMode] = useState('login');
  const [view, setView] = useState('landing');
  const [form, setForm] = useState({ name: '', email: '', password: '', role: 'student', phone: '', nic: '' });
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  async function submit(e) {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      if (mode === 'login') {
        const d = await api('/auth/login', { method: 'POST', body: { email: form.email, password: form.password } });
        onLogin(d.user);
      } else {
        const d = await api('/auth/register', { method: 'POST', body: form });
        setNotice(
          d.status === 'pending'
            ? 'Registered. A teacher account must be approved by the admin before you can log in.'
            : 'Registered. You can log in now.'
        );
        setMode('login');
      }
    } catch (err) {
      setError(err.message);
    }
  }

  if (view === 'landing') {
    return (
      <main className="landing">
        <section className="landing-content">
          <span className="landing-kicker">Tuition management platform</span>
          <h1>Everything for a better learning experience.</h1>
          <p>
            Manage classes, attendance, assessments, study materials, fee records,
            students and parents from one organised platform.
          </p>
          <div className="landing-actions">
            <button className="btn" type="button" onClick={() => { setMode('login'); setView('auth'); }}>
              Sign in
            </button>
            <button className="btn ghost" type="button" onClick={() => { setMode('register'); setView('auth'); }}>
              Create account
            </button>
          </div>
          <div className="landing-features" aria-label="Platform features">
            <span>Attendance</span>
            <span>Marks</span>
            <span>Materials</span>
            <span>Fees</span>
          </div>
        </section>
        <aside className="landing-image">
          <img src={tuitionImage} alt="Books, graduation cap and study supplies" />
        </aside>
      </main>
    );
  }

  return (
    <div className="auth-wrap">
      <button className="auth-back" type="button" onClick={() => setView('landing')}>
        Back to overview
      </button>
      <form className="card auth" onSubmit={submit}>
        <h1>TuitionHub</h1>
        <p className="muted">Tuition class management</p>

        {mode === 'register' && (
          <>
            <label>Full name<input value={form.name} onChange={set('name')} required /></label>
            <label>
              I am a
              <select value={form.role} onChange={set('role')}>
                <option value="student">Student</option>
                <option value="parent">Parent</option>
                <option value="teacher">Teacher</option>
              </select>
            </label>
            <label>Phone<input value={form.phone} onChange={set('phone')} /></label>
            <label>NIC<input value={form.nic} onChange={set('nic')} /></label>
          </>
        )}
        <label>Email<input type="email" value={form.email} onChange={set('email')} required /></label>
        <label>
          Password
          <span className="password-field">
            <input type={showPassword ? 'text' : 'password'} value={form.password} onChange={set('password')} required />
            <button
              type="button"
              className="password-toggle"
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              aria-pressed={showPassword}
              onClick={() => setShowPassword(!showPassword)}
            >
              <EyeIcon hidden={showPassword} />
            </button>
          </span>
        </label>

        {error && <div className="alert error">{error}</div>}
        {notice && <div className="alert ok">{notice}</div>}

        <button className="btn" type="submit">{mode === 'login' ? 'Log in' : 'Create account'}</button>
        <button
          type="button"
          className="link"
          onClick={() => {
            setMode(mode === 'login' ? 'register' : 'login');
            setError('');
          }}
        >
          {mode === 'login' ? 'New here? Register' : 'Have an account? Log in'}
        </button>
      </form>
    </div>
  );
}
