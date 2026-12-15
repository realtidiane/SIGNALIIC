import { Activity, AlertOctagon, AlertTriangle, CheckCircle2, Clock, FolderOpen, Loader, Percent, Siren } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useApi, type Deadline, type Me } from '../api';
import { AUDIT_LABELS, cn, Countdown, fmtDate, label, LABELS, Loading, PageTitle, SeverityBadge } from '../ui';

type Point = { key: string; value: number };
type Data = {
  organizations: { id: string; name: string }[];
  totals: Record<string, number | null>;
  by_severity: Point[]; by_status: Point[]; timeline: Point[];
  activity: { id: number; at: string; action: string; user: string }[];
  urgent: { id: string; reference: string; title: string; severity: string; deadline: Deadline }[];
};

const SEVERITY_COLOR: Record<string, string> = { low: '#15803d', medium: '#d97706', high: '#c2410c', critical: '#b91c1c' };
const GREEN = '#16a34a';
const tooltip = { contentStyle: { borderRadius: 8, color: '#1f2937' }, cursor: { fill: 'rgb(22 163 74 / 0.08)' } };

function Stat({ icon: Icon, title, value, tone }: { icon: typeof Activity; title: string; value: ReactNode; tone?: string }) {
  return (
    <div className="card rise flex items-center gap-4 p-4">
      <span className={cn('grid size-10 shrink-0 place-items-center rounded-lg', tone ?? 'bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-300')}><Icon className="size-5" /></span>
      <div><p className="text-2xl font-semibold text-gray-900 dark:text-white">{value}</p><p className="text-xs text-gray-500">{title}</p></div>
    </div>
  );
}

function Chart({ title, data, children }: { title: string; data: Point[]; children: React.ReactElement }) {
  return (
    <div className="card">
      <h2 className="mb-3 font-semibold">{title}</h2>
      <div className="h-56" role="img" aria-label={`${title} : ${data.map((d) => `${LABELS[d.key] ?? d.key} ${d.value}`).join(', ') || 'aucune donnée'}`}>
        <ResponsiveContainer width="100%" height="100%">{children}</ResponsiveContainer>
      </div>
    </div>
  );
}

export default function Dashboard({ me }: { me: Me }) {
  const [filters, setFilters] = useState({ since: '', until: '', severity: '', status: '', org_id: '' });
  const query = new URLSearchParams();
  if (filters.since) query.set('since', new Date(filters.since + 'T00:00:00').toISOString());
  if (filters.until) query.set('until', new Date(filters.until + 'T23:59:59').toISOString());
  for (const key of ['severity', 'status', 'org_id'] as const) if (filters[key]) query.set(key, filters[key]);
  const { data, error } = useApi<Data>(`/dashboard?${query}`, 30000);
  const set = (key: keyof typeof filters) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setFilters({ ...filters, [key]: e.target.value });
  if (!data) return <Loading error={error} />;
  const t = data.totals;
  const red = 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300';
  const orange = 'bg-orange-100 text-orange-700 dark:bg-orange-950 dark:text-orange-300';
  const axis = { tick: { fontSize: 11, fill: 'currentColor' }, axisLine: false, tickLine: false } as const;

  return (
    <>
      <PageTitle title="Tableau de bord" subtitle="Suivi des déclarations et du délai de 24 heures" />
      <div className="card mb-4 grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-5">
        <label className="text-xs">Depuis<input type="date" className="field" value={filters.since} onChange={set('since')} /></label>
        <label className="text-xs">Jusqu'au<input type="date" className="field" value={filters.until} onChange={set('until')} /></label>
        <label className="text-xs">Gravité
          <select className="field" value={filters.severity} onChange={set('severity')}>
            <option value="">Toutes</option>{Object.keys(SEVERITY_COLOR).map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        </label>
        <label className="text-xs">Statut
          <select className="field" value={filters.status} onChange={set('status')}>
            <option value="">Tous</option>{data.by_status.map((s) => <option key={s.key} value={s.key}>{label(s.key)}</option>)}
          </select>
        </label>
        <label className="text-xs">Organisation
          <select className="field" value={filters.org_id || me.user.org_id} onChange={set('org_id')} disabled={me.user.role !== 'admin'}>
            {me.user.role === 'admin'
              ? data.organizations.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)
              : <option value={me.user.org_id}>{me.user.org_name}</option>}
          </select>
        </label>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Stat icon={Activity} title="Incidents au total" value={t.total} />
        <Stat icon={FolderOpen} title="Ouverts" value={t.open} />
        <Stat icon={Loader} title="En cours de traitement" value={t.processing} />
        <Stat icon={CheckCircle2} title="Validés" value={t.validated} />
        <Stat icon={Siren} title="Critiques" value={t.critical} tone={red} />
        <Stat icon={Clock} title="Délai proche" value={t.approaching} tone={orange} />
        <Stat icon={AlertOctagon} title="Délai dépassé" value={t.overdue} tone={red} />
        <Stat icon={Percent} title="Respect des délais" value={t.compliance === null ? '—' : `${t.compliance} %`} />
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Chart title="Par niveau de gravité" data={data.by_severity}>
          <BarChart data={data.by_severity} margin={{ top: 16 }}>
            <XAxis dataKey="key" tickFormatter={label} {...axis} />
            <YAxis hide allowDecimals={false} />
            <Tooltip {...tooltip} formatter={(v) => [v, 'Incidents']} labelFormatter={(k) => label(String(k))} />
            <Bar dataKey="value" radius={[4, 4, 0, 0]} maxBarSize={44} isAnimationActive={false}>
              {data.by_severity.map((d) => <Cell key={d.key} fill={SEVERITY_COLOR[d.key]} />)}
              <LabelList dataKey="value" position="top" fill="currentColor" fontSize={12} />
            </Bar>
          </BarChart>
        </Chart>
        <Chart title="Évolution des incidents" data={data.timeline}>
          <LineChart data={data.timeline} margin={{ top: 8, right: 12 }}>
            <CartesianGrid vertical={false} strokeOpacity={0.15} />
            <XAxis dataKey="key" {...axis} />
            <YAxis allowDecimals={false} width={28} {...axis} />
            <Tooltip {...tooltip} formatter={(v) => [v, 'Incidents créés']} />
            <Line dataKey="value" stroke={GREEN} strokeWidth={2} dot={{ r: 4, fill: GREEN }} isAnimationActive={false} />
          </LineChart>
        </Chart>
        <Chart title="Répartition par statut" data={data.by_status}>
          <BarChart data={data.by_status} layout="vertical" margin={{ right: 28 }}>
            <XAxis type="number" hide allowDecimals={false} />
            <YAxis type="category" dataKey="key" tickFormatter={label} width={130} {...axis} />
            <Tooltip {...tooltip} formatter={(v) => [v, 'Incidents']} labelFormatter={(k) => label(String(k))} />
            <Bar dataKey="value" fill={GREEN} radius={[0, 4, 4, 0]} maxBarSize={18} isAnimationActive={false}>
              <LabelList dataKey="value" position="right" fill="currentColor" fontSize={11} />
            </Bar>
          </BarChart>
        </Chart>
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <div className="card">
          <h2 className="mb-3 flex items-center gap-2 font-semibold"><AlertTriangle className="size-4 text-orange-600" />Échéances à traiter</h2>
          {data.urgent.length === 0 && <p className="text-sm text-gray-500">Aucune échéance en cours.</p>}
          <ul className="divide-y divide-gray-100 dark:divide-neutral-800">
            {data.urgent.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                <Link to={`/incidents/${i.id}`} className="font-medium hover:underline">{i.reference} · {i.title || 'Sans titre'}</Link>
                <span className="flex gap-2"><SeverityBadge value={i.severity} /><Countdown deadline={i.deadline} /></span>
              </li>
            ))}
          </ul>
        </div>
        <div className="card">
          <h2 className="mb-3 font-semibold">Dernières activités</h2>
          {data.activity.length === 0 && <p className="text-sm text-gray-500">Aucune activité visible.</p>}
          <ul className="space-y-2 text-sm">
            {data.activity.map((a) => (
              <li key={a.id} className="flex justify-between gap-3">
                <span><b className="font-medium">{AUDIT_LABELS[a.action] ?? a.action}</b> — {a.user}</span>
                <span className="shrink-0 text-gray-500">{fmtDate(a.at)}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </>
  );
}
