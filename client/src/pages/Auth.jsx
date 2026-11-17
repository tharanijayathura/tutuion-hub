import { useState } from 'react';
import { api } from '../api.js';

export default function Auth({ onLogin }) {
  const [mode, setMode] = useState('login');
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

  return (
    <div className="auth-wrap">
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
              {showPassword ? '🙈' : '👁'}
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
