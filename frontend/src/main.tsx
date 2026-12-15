import { StrictMode, useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router';
import { api, setCsrf, type Me } from './api';
import { Forgot, Login, Mfa, SetPassword } from './auth';
import './index.css';
import { Layout } from './layout';
import { Notifications, Profile } from './pages/account';
import { Audit, Organizations, Settings, Users } from './pages/admin';
import Dashboard from './pages/dashboard';
import Detail from './pages/detail';
import { IncidentList } from './pages/incidents';
import Wizard from './pages/wizard';
import { Loading, ToastProvider } from './ui';

const stored = localStorage.getItem('theme');
document.documentElement.classList.toggle('dark', stored ? stored === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches);

/** Une nouvelle navigation vers l'assistant repart d'un formulaire vierge. */
const WizardRoute = () => <Wizard key={useLocation().key} />;

function App() {
  const [me, setMe] = useState<Me | null>();
  const onSession = useCallback((next: Me | null) => {
    setCsrf(next?.csrf_token ?? '');
    setMe(next);
  }, []);
  useEffect(() => {
    api<Me>('/auth/me').then(onSession).catch(() => onSession(null));
    const lost = () => onSession(null);
    window.addEventListener('session-lost', lost);
    return () => window.removeEventListener('session-lost', lost);
  }, [onSession]);

  const logout = useCallback(async () => {
    await api('/auth/logout', 'POST').catch(() => {});
    onSession(null);
  }, [onSession]);

  const { pathname } = useLocation();
  if (pathname === '/mot-de-passe') return <SetPassword onDone={() => onSession(null)} />;
  if (me === undefined) return <Loading />;
  if (!me) return pathname === '/oubli' ? <Forgot /> : <Login onSession={onSession} />;
  if (!me.mfa_verified) return <Mfa me={me} onSession={onSession} onLogout={logout} />;

  const role = me.user.role;
  return (
    <Layout me={me} onLogout={logout}>
      <Routes>
        <Route path="/" element={<Dashboard me={me} />} />
        <Route path="/incidents" element={<IncidentList me={me} />} />
        <Route path="/incidents/:id" element={<Detail />} />
        {role === 'declarant' && <Route path="/declaration/:id?" element={<WizardRoute />} />}
        {role === 'rssi' && <Route path="/validation" element={<IncidentList me={me} queue />} />}
        {role === 'admin' && <Route path="/organisations" element={<Organizations />} />}
        {role === 'admin' && <Route path="/utilisateurs" element={<Users me={me} />} />}
        {role === 'admin' && <Route path="/parametres" element={<Settings />} />}
        {(role === 'admin' || role === 'rssi') && <Route path="/audit" element={<Audit me={me} />} />}
        <Route path="/notifications" element={<Notifications />} />
        <Route path="/profil" element={<Profile me={me} onSession={onSession} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <ToastProvider><App /></ToastProvider>
    </BrowserRouter>
  </StrictMode>,
);
