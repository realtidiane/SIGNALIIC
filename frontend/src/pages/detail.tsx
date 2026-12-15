import { Check, Download, FileDown, Paperclip, Pencil, Send, Trash2, Upload } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { api, useApi, type Incident } from '../api';
import { AUDIT_LABELS, Button, buttonStyle, Countdown, fmtDate, label, Loading, PageTitle, SeverityBadge, StatusBadge, useAction } from '../ui';

const Section = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="card"><h2 className="mb-3 font-semibold text-green-900 dark:text-green-400">{title}</h2>{children}</section>
);
const Info = ({ name, children }: { name: string; children: ReactNode }) => (
  <div><dt className="text-xs uppercase text-gray-500">{name}</dt><dd className="whitespace-pre-wrap break-words text-sm">{children || '—'}</dd></div>
);

export default function Detail() {
  const { id } = useParams();
  const { data: incident, setData, error } = useApi<Incident>(`/incidents/${id}`);
  const history = useApi<{ id: number; at: string; action: string; user: string; hash: string }[]>(`/incidents/${id}/history`);
  const { busy, run } = useAction();
  const [comment, setComment] = useState('');
  if (!incident) return <Loading error={error} />;

  const act = (path: string, success: string, method = 'POST', body?: unknown) => run(async () => {
    setData(await api<Incident>(`/incidents/${id}${path}`, method, body));
    history.reload();
  }, success);

  const review = async (decision: string) => {
    const messages: Record<string, string> = { observation: 'Observation enregistrée.', correction: 'Corrections demandées.', validate: 'Déclaration validée.', reject: 'Déclaration refusée.' };
    if (await act('/review', messages[decision], 'POST', { decision, comment })) setComment('');
  };

  const upload = (input: HTMLInputElement) => {
    const file = input.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append('file', file);
    act('/attachments', 'Fichier analysé et ajouté.', 'POST', form).finally(() => { input.value = ''; history.reload(); });
  };

  const impact = incident.impact;
  return (
    <>
      <PageTitle title={incident.title || 'Sans titre'} subtitle={`${incident.reference} · ${incident.organization}`}>
        {incident.can.edit && <Link className={buttonStyle({ variant: 'secondary' })} to={`/declaration/${id}`}><Pencil className="size-4" />Modifier</Link>}
        <a className={buttonStyle({ variant: 'secondary' })} href={`/api/incidents/${id}/pdf`} download onClick={() => window.setTimeout(history.reload, 1500)}><FileDown className="size-4" />Exporter en PDF</a>
        {incident.can.transmit && <Button busy={busy} onClick={() => act('/transmit', 'Transmission au CERT enregistrée.')}><Send className="size-4" />Marquer transmis au CERT</Button>}
        {incident.can.close && <Button variant="secondary" busy={busy} onClick={() => act('/close', 'Incident clôturé.')}><Check className="size-4" />Clôturer</Button>}
      </PageTitle>
      <div className="card mb-4 flex flex-wrap items-center gap-4 p-4">
        <SeverityBadge value={incident.severity} /><StatusBadge value={incident.status} /><Countdown deadline={incident.deadline} />
        {incident.deadline.deadline_at && <span className="text-sm text-gray-500">Date limite : {fmtDate(incident.deadline.deadline_at)}</span>}
      </div>
      {incident.deadline.state === 'overdue' && <p role="alert" className="mb-4 rounded-lg border border-red-600 bg-red-50 p-3 text-sm font-medium text-red-800 dark:bg-red-950 dark:text-red-200">Le délai de transmission de 24 heures est dépassé.</p>}

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Section title="Informations générales">
            <dl className="grid gap-3 sm:grid-cols-2">
              <Info name="Type">{incident.type}</Info><Info name="Déclarant">{incident.author}</Info>
              <Info name="Détection">{fmtDate(incident.detected_at)}</Info><Info name="Début estimé">{fmtDate(incident.started_at)}</Info>
              <div className="sm:col-span-2"><Info name="Description">{incident.description}</Info></div>
            </dl>
          </Section>
          <Section title="Systèmes concernés">
            <div className="overflow-x-auto">
              <table className="tbl">
                <thead><tr><th>Système</th><th>Type</th><th>Adresse IP</th><th>Applications</th><th>Services</th></tr></thead>
                <tbody>{incident.systems.map((s, n) => <tr key={n}><td>{s.name}</td><td>{s.system_type}</td><td className="font-mono">{s.ip_address}</td><td>{s.applications}</td><td>{s.services}</td></tr>)}</tbody>
              </table>
            </div>
          </Section>
          <Section title="Impact">
            {!impact ? <p className="text-sm text-gray-500">Non renseigné.</p> : (
              <dl className="grid gap-3 sm:grid-cols-4">
                <Info name="Disponibilité">{label(impact.availability)}</Info><Info name="Confidentialité">{label(impact.confidentiality)}</Info>
                <Info name="Intégrité">{label(impact.integrity)}</Info><Info name="Utilisateurs">{String(impact.users_affected)}</Info>
                <div className="sm:col-span-4"><Info name="Conséquences opérationnelles">{impact.consequences}</Info></div>
              </dl>
            )}
          </Section>
          <Section title="Mesures immédiates">
            <dl className="space-y-3">{['taken', 'containment', 'remediation', 'recommendation'].map((k) => <Info key={k} name={label(k)}>{incident.actions[k]}</Info>)}</dl>
          </Section>
          <Section title="Contacts">
            <dl className="grid gap-3 sm:grid-cols-3">
              {['owner', 'technical', 'rssi'].map((k) => {
                const c = incident.contacts[k];
                return <Info key={k} name={label(k)}>{c && [c.name, c.email, c.phone].filter(Boolean).join('\n')}</Info>;
              })}
            </dl>
          </Section>
        </div>

        <div className="space-y-4">
          {incident.can.review && (
            <Section title="Décision du RSSI">
              <textarea className="field mb-3" rows={4} maxLength={3000} aria-label="Commentaire" placeholder="Observations ou justification (obligatoire sauf pour valider)" value={comment} onChange={(e) => setComment(e.target.value)} />
              <div className="flex flex-wrap gap-2">
                <Button busy={busy} onClick={() => review('validate')}>Valider</Button>
                <Button variant="warning" busy={busy} disabled={!comment.trim()} onClick={() => review('correction')}>Demander des corrections</Button>
                <Button variant="danger" busy={busy} disabled={!comment.trim()} onClick={() => review('reject')}>Refuser</Button>
                <Button variant="secondary" busy={busy} disabled={!comment.trim()} onClick={() => review('observation')}>Observation seule</Button>
              </div>
            </Section>
          )}
          <Section title="Pièces jointes">
            <ul className="mb-3 space-y-2 text-sm">
              {incident.attachments.map((a) => (
                <li key={a.id} className="flex items-center gap-2">
                  <Paperclip className="size-4 shrink-0 text-gray-400" />
                  <span className="min-w-0 flex-1 truncate">{a.name} <span className="text-gray-500">({Math.ceil(a.size / 1024)} Ko)</span></span>
                  <a className={buttonStyle({ variant: 'ghost', size: 'icon' })} href={`/api/incidents/${id}/attachments/${a.id}`} download aria-label={`Télécharger ${a.name}`}><Download className="size-4" /></a>
                  {incident.can.edit && <Button variant="ghost" size="icon" aria-label={`Supprimer ${a.name}`} onClick={() => act(`/attachments/${a.id}`, 'Pièce supprimée.', 'DELETE')}><Trash2 className="size-4 text-red-600" /></Button>}
                </li>
              ))}
              {incident.attachments.length === 0 && <li className="text-gray-500">Aucune pièce jointe.</li>}
            </ul>
            {incident.can.attach && (
              <label className={buttonStyle({ variant: 'secondary', className: 'w-full cursor-pointer' })}>
                <Upload className="size-4" />{busy ? 'Analyse en cours…' : 'Ajouter un fichier'}
                <input type="file" className="sr-only" disabled={busy} accept=".pdf,.png,.jpg,.jpeg,.txt,.log,.csv,.md,.json,.docx,.xlsx" onChange={(e) => upload(e.target)} />
              </label>
            )}
            <p className="mt-2 text-xs text-gray-500">PDF, images, journaux, DOCX/XLSX. Analyse antivirus et chiffrement au repos.</p>
          </Section>
          <Section title="Validation">
            {incident.validations.length === 0 && <p className="text-sm text-gray-500">Aucune décision.</p>}
            <ul className="space-y-3 text-sm">
              {incident.validations.map((v, n) => (
                <li key={n} className="border-l-2 border-green-700 pl-3">
                  <p className="font-medium">{label(v.decision)} — {v.user}</p>
                  <p className="text-xs text-gray-500">{fmtDate(v.at)}</p>
                  {v.comment && <p className="whitespace-pre-wrap">{v.comment}</p>}
                </li>
              ))}
            </ul>
          </Section>
          <Section title="Historique des opérations">
            <ol className="max-h-80 space-y-2 overflow-y-auto text-sm">
              {history.data?.map((h) => (
                <li key={h.id}><p>{AUDIT_LABELS[h.action] ?? h.action} — {h.user}</p><p className="font-mono text-xs text-gray-500">{fmtDate(h.at)} · {h.hash.slice(0, 12)}</p></li>
              ))}
            </ol>
          </Section>
        </div>
      </div>
    </>
  );
}
