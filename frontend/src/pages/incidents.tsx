import { FilePlus2 } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import { useApi, type Me, type Summary } from '../api';
import { buttonStyle, Countdown, fmtDate, label, Loading, PageTitle, SeverityBadge, StatusBadge } from '../ui';

/** Liste des incidents ; `queue` affiche la file de validation RSSI, triée par échéance. */
export function IncidentList({ me, queue }: { me: Me; queue?: boolean }) {
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const query = new URLSearchParams({ q, status: queue ? 'submitted' : status, severity });
  const { data, error } = useApi<Summary[]>(`/incidents?${query}`, 30000);
  const due = (i: Summary) => (i.deadline.deadline_at ? Date.parse(i.deadline.deadline_at) : Infinity);
  const rows = queue && data ? [...data].sort((a, b) => due(a) - due(b)) : data;

  return (
    <>
      <PageTitle title={queue ? 'Validation RSSI' : 'Incidents'} subtitle={queue ? 'Déclarations en attente, les plus urgentes en premier' : `Déclarations de ${me.user.org_name}`}>
        {me.user.role === 'declarant' && <Link to="/declaration" className={buttonStyle()}><FilePlus2 className="size-4" />Déclarer un incident</Link>}
      </PageTitle>
      <div className="card mb-4 flex flex-wrap gap-3 p-4">
        <input className="field max-w-xs" placeholder="Rechercher (titre ou référence)" aria-label="Rechercher" value={q} onChange={(e) => setQ(e.target.value)} />
        {!queue && (
          <select className="field w-auto" aria-label="Statut" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Tous les statuts</option>
            {['draft', 'submitted', 'correction_requested', 'validated', 'transmitted', 'rejected', 'closed'].map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        )}
        <select className="field w-auto" aria-label="Gravité" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">Toutes les gravités</option>
          {['low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{label(s)}</option>)}
        </select>
      </div>
      {!rows ? <Loading error={error} /> : (
        <div className="card overflow-x-auto p-0">
          <table className="tbl">
            <thead><tr><th>Référence</th><th>Incident</th><th>Gravité</th><th>Statut</th><th>Détection</th><th>Délai 24 h</th></tr></thead>
            <tbody>
              {rows.map((i) => (
                <tr key={i.id}>
                  <td><Link className="whitespace-nowrap font-medium text-green-800 hover:underline dark:text-green-400" to={`/incidents/${i.id}`}>{i.reference}</Link></td>
                  <td><p>{i.title || 'Sans titre'}</p><p className="text-xs text-gray-500">{i.type} · {i.author}</p></td>
                  <td><SeverityBadge value={i.severity} /></td>
                  <td><StatusBadge value={i.status} /></td>
                  <td className="whitespace-nowrap">{fmtDate(i.detected_at)}</td>
                  <td><Countdown deadline={i.deadline} /></td>
                </tr>
              ))}
              {rows.length === 0 && <tr><td colSpan={6} className="py-8 text-center text-gray-500">{queue ? 'Aucune déclaration en attente.' : 'Aucun incident.'}</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
