import { useEffect, useState } from 'react';
import { api } from './api.js';
import Auth from './pages/Auth.jsx';
import Admin from './pages/Admin.jsx';
import Teacher from './pages/Teacher.jsx';
import Portal from './pages/Portal.jsx';

const ROLE_LABEL = { admin: 'Administrator', teacher: 'Teacher', student: 'Student', parent: 'Parent' };

export default function App() {
  const [user, setUser] = useState(undefined); // undefined = still checking

  useEffect(() => {
    api('/auth/me')
      .then((d) => setUser(d.user))
      .catch(() => setUser(null));
  }, []);

  async function logout() {
    try {
      await api('/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
    }
  }

  if (user === undefined) return <div className="center muted">Loading…</div>;
  if (!user) return <Auth onLogin={setUser} />;

  return (
    <>
      <header className="topbar">
        <div className="brand">TuitionHub</div>
        <div className="who">
          <span>
            {user.name} <span className="badge">{ROLE_LABEL[user.role]}</span>
          </span>
          <button className="btn small ghost" onClick={logout}>
            Log out
          </button>
        </div>
      </header>
      <main className="container">
        {user.role === 'admin' && <Admin />}
        {user.role === 'teacher' && <Teacher />}
        {(user.role === 'student' || user.role === 'parent') && <Portal user={user} />}
      </main>
    </>
  );
}
