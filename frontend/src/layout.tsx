import { Bell, Building2, ClipboardCheck, FilePlus2, LayoutDashboard, ListChecks, LogOut, Menu, Moon, ScrollText, Settings2, ShieldCheck, Sun, UserCircle, Users } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { Link, NavLink } from 'react-router';
import { useApi, type Me } from './api';
import { Button, cn, label } from './ui';

export function Layout({ me, onLogout, children }: { me: Me; onLogout: () => void; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'));
  const notifications = useApi<{ read: boolean }[]>('/notifications', 30000);
  const unread = notifications.data?.filter((n) => !n.read).length ?? 0;
  const role = me.user.role;

  const toggleTheme = () => {
    document.documentElement.classList.toggle('dark', !dark);
    localStorage.setItem('theme', dark ? 'light' : 'dark');
    setDark(!dark);
  };

  const links = [
    { to: '/', icon: LayoutDashboard, text: 'Tableau de bord', show: true },
    { to: '/incidents', icon: ListChecks, text: 'Incidents', show: true },
    { to: '/declaration', icon: FilePlus2, text: 'Nouvelle déclaration', show: role === 'declarant' },
    { to: '/validation', icon: ClipboardCheck, text: 'Validation RSSI', show: role === 'rssi' },
    { to: '/notifications', icon: Bell, text: 'Notifications', show: true },
    { to: '/organisations', icon: Building2, text: 'Organisations', show: role === 'admin' },
    { to: '/utilisateurs', icon: Users, text: 'Utilisateurs', show: role === 'admin' },
    { to: '/parametres', icon: Settings2, text: 'Paramètres', show: role === 'admin' },
    { to: '/audit', icon: ScrollText, text: "Journal d'audit", show: role === 'admin' || role === 'rssi' },
    { to: '/profil', icon: UserCircle, text: 'Mon profil', show: true },
  ];

  return (
    <div className="min-h-screen lg:pl-64">
      {open && <div className="fixed inset-0 z-30 bg-black/40 lg:hidden" onClick={() => setOpen(false)} />}
      <aside className={cn('fixed inset-y-0 left-0 z-40 flex w-64 flex-col bg-green-950 text-green-50 transition-transform lg:translate-x-0', open ? 'translate-x-0' : '-translate-x-full max-lg:invisible')}>
        <div className="flex items-center gap-2 px-5 py-5 text-lg font-bold">
          <ShieldCheck className="size-7 text-green-400" />SignalIIC
        </div>
        <nav className="flex-1 space-y-1 overflow-y-auto px-3" aria-label="Navigation principale">
          {links.filter((l) => l.show).map((l) => (
            <NavLink key={l.to} to={l.to} end={l.to === '/'} onClick={() => setOpen(false)}
              className={({ isActive }) => cn('flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition', isActive ? 'bg-green-800 font-semibold text-white' : 'text-green-100/80 hover:bg-green-900')}>
              <l.icon className="size-4" />{l.text}
              {l.to === '/notifications' && unread > 0 && <span className="ml-auto rounded-full bg-red-600 px-1.5 text-xs text-white">{unread}</span>}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-green-900 p-4 text-sm">
          <p className="truncate font-medium">{me.user.full_name}</p>
          <p className="truncate text-xs text-green-300">{label(role)} · {me.user.org_name}</p>
        </div>
      </aside>
      <header className="sticky top-0 z-20 flex h-14 items-center gap-2 border-b border-gray-200 bg-white/90 px-4 backdrop-blur dark:border-neutral-800 dark:bg-neutral-950/90">
        <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setOpen(true)} aria-label="Ouvrir le menu"><Menu className="size-5" /></Button>
        <span className="truncate text-sm text-gray-500">{me.user.org_name}</span>
        <div className="ml-auto flex items-center gap-1">
          <Button variant="ghost" size="icon" onClick={toggleTheme} aria-label={dark ? 'Passer en mode clair' : 'Passer en mode sombre'}>
            {dark ? <Sun className="size-4" /> : <Moon className="size-4" />}
          </Button>
          <Link to="/notifications" className="relative grid size-9 place-items-center rounded-lg hover:bg-gray-100 dark:hover:bg-neutral-800" aria-label={`Notifications (${unread} non lues)`}>
            <Bell className="size-4" />
            {unread > 0 && <span className="absolute right-1.5 top-1.5 size-2 rounded-full bg-red-600" />}
          </Link>
          <Button variant="ghost" size="sm" onClick={onLogout}><LogOut className="size-4" />Déconnexion</Button>
        </div>
      </header>
      <main className="mx-auto max-w-7xl p-4 sm:p-6">{children}</main>
    </div>
  );
}
