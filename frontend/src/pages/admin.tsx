import { Download, MailPlus, Pencil, Plus, RotateCcw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { api, useApi, type Me } from '../api';
import { AUDIT_LABELS, Badge, Button, buttonStyle, Field, fmtDate, label, Loading, Modal, PageTitle, useAction } from '../ui';

type Org = { id: string; name: string; sector: string; contact_email: string; is_active: boolean; users: number; incidents: number; by_status: Record<string, number> };
type User = { id: string; email: string; full_name: string; role: string; org_id: string; org_name: string; is_active: boolean; mfa_enabled: boolean; activated: boolean };
const ROLES = ['declarant', 'rssi', 'lecteur', 'admin'];
const formValues = (e: FormEvent<HTMLFormElement>) => {
  e.preventDefault();
  return Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
};

export function Organizations() {
  const { data, error, reload } = useApi<Org[]>('/organizations');
  const [editing, setEditing] = useState<Partial<Org>>();
  const { busy, run } = useAction();
  const save = (e: FormEvent<HTMLFormElement>) => {
    const v = formValues(e);
    const body = { name: v.name, sector: v.sector, contact_email: v.contact_email, is_active: v.is_active === 'on' };
    run(async () => {
      await api(editing?.id ? `/organizations/${editing.id}` : '/organizations', editing?.id ? 'PATCH' : 'POST', body);
      setEditing(undefined);
      reload();
    }, 'Organisation enregistrée.');
  };
  if (!data) return <Loading error={error} />;
  return (
    <>
      <PageTitle title="Organisations" subtitle="Comptes et statistiques (compteurs, sans contenu d'incident)">
        <Button onClick={() => setEditing({ is_active: true })}><Plus className="size-4" />Nouvelle organisation</Button>
      </PageTitle>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {data.map((o) => (
          <div key={o.id} className="card">
            <div className="flex items-start justify-between gap-2">
              <div><h2 className="font-semibold">{o.name}</h2><p className="text-sm text-gray-500">{o.sector || '—'}</p></div>
              <Badge tone={o.is_active ? 'green' : 'red'}>{o.is_active ? 'Active' : 'Désactivée'}</Badge>
            </div>
            <p className="mt-2 text-sm">{o.contact_email || '—'}</p>
            <p className="mt-2 text-sm"><b>{o.users}</b> utilisateurs · <b>{o.incidents}</b> incidents</p>
            <p className="mt-1 text-xs text-gray-500">{Object.entries(o.by_status).map(([k, v]) => `${label(k)} : ${v}`).join(' · ')}</p>
            <Button className="mt-3" variant="secondary" size="sm" onClick={() => setEditing(o)}><Pencil className="size-3" />Modifier</Button>
          </div>
        ))}
      </div>
      <Modal title={editing?.id ? "Modifier l'organisation" : 'Nouvelle organisation'} open={!!editing} onClose={() => setEditing(undefined)}>
        <form className="space-y-3" onSubmit={save}>
          <Field label="Nom"><input className="field" name="name" required minLength={2} maxLength={120} defaultValue={editing?.name} /></Field>
          <Field label="Secteur"><input className="field" name="sector" maxLength={120} defaultValue={editing?.sector} /></Field>
          <Field label="E-mail de contact"><input className="field" name="contact_email" type="email" defaultValue={editing?.contact_email} /></Field>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" name="is_active" defaultChecked={editing?.is_active} />Organisation active</label>
          <Button type="submit" busy={busy}>Enregistrer</Button>
        </form>
      </Modal>
    </>
  );
}

export function Users({ me }: { me: Me }) {
  const { data, error, reload } = useApi<User[]>('/users');
  const orgs = useApi<Org[]>('/organizations');
  const [creating, setCreating] = useState(false);
  const { busy, run } = useAction();
  const act = (path: string, success: string, method = 'POST', body?: unknown) => run(async () => { await api(path, method, body); reload(); }, success);
  if (!data) return <Loading error={error} />;
  return (
    <>
      <PageTitle title="Utilisateurs" subtitle="Invitations, rôles et comptes">
        <Button onClick={() => setCreating(true)}><MailPlus className="size-4" />Inviter un utilisateur</Button>
      </PageTitle>
      <div className="card overflow-x-auto p-0">
        <table className="tbl">
          <thead><tr><th>Utilisateur</th><th>Organisation</th><th>Rôle</th><th>État</th><th>Actions</th></tr></thead>
          <tbody>
            {data.map((u) => {
              const self = u.id === me.user.id;
              return (
                <tr key={u.id}>
                  <td><p className="font-medium">{u.full_name}</p><p className="text-xs text-gray-500">{u.email}</p></td>
                  <td>{u.org_name}</td>
                  <td>
                    <select className="field w-auto" aria-label={`Rôle de ${u.email}`} value={u.role} disabled={self || busy} onChange={(e) => act(`/users/${u.id}`, 'Rôle modifié.', 'PATCH', { role: e.target.value })}>
                      {ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}
                    </select>
                  </td>
                  <td className="space-x-1 whitespace-nowrap">
                    <Badge tone={u.is_active ? 'green' : 'red'}>{u.is_active ? 'Actif' : 'Désactivé'}</Badge>
                    {!u.activated && <Badge tone="amber">Invité</Badge>}
                    <Badge tone={u.mfa_enabled ? 'green' : 'gray'}>{u.mfa_enabled ? 'MFA' : 'MFA à activer'}</Badge>
                  </td>
                  <td>
                    {!self && (
                      <div className="flex flex-wrap gap-1">
                        <Button size="sm" variant={u.is_active ? 'danger' : 'secondary'} onClick={() => act(`/users/${u.id}`, u.is_active ? 'Compte désactivé.' : 'Compte réactivé.', 'PATCH', { is_active: !u.is_active })}>{u.is_active ? 'Désactiver' : 'Réactiver'}</Button>
                        {u.mfa_enabled && <Button size="sm" variant="secondary" onClick={() => window.confirm(`Réinitialiser le MFA de ${u.email} ?`) && act(`/users/${u.id}/reset-mfa`, 'MFA réinitialisé.')}><RotateCcw className="size-3" />MFA</Button>}
                        {!u.activated && <Button size="sm" variant="secondary" onClick={() => act(`/users/${u.id}/invite`, 'Invitation renvoyée.')}>Renvoyer</Button>}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <Modal title="Inviter un utilisateur" open={creating} onClose={() => setCreating(false)}>
        <form className="space-y-3" onSubmit={(e) => {
          const body = formValues(e);
          run(async () => { await api('/users', 'POST', body); setCreating(false); reload(); }, 'Invitation envoyée par e-mail.');
        }}>
          <Field label="Nom complet"><input className="field" name="full_name" required minLength={2} /></Field>
          <Field label="Adresse e-mail"><input className="field" name="email" type="email" required /></Field>
          <Field label="Organisation"><select className="field" name="org_id" required>{orgs.data?.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}</select></Field>
          <Field label="Rôle"><select className="field" name="role">{ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}</select></Field>
          <Button type="submit" busy={busy}>Envoyer l'invitation</Button>
        </form>
      </Modal>
    </>
  );
}

type Config = { serious_severities: string[]; warning_hours: number; max_attachment_mb: number };

export function Settings() {
  const { data, error } = useApi<Config>('/settings');
  const [config, setConfig] = useState<Config>();
  const { busy, run } = useAction();
  useEffect(() => setConfig(data), [data]);
  if (!config) return <Loading error={error} />;
  const toggle = (s: string) => setConfig({ ...config, serious_severities: config.serious_severities.includes(s) ? config.serious_severities.filter((v) => v !== s) : [...config.serious_severities, s] });
  return (
    <>
      <PageTitle title="Paramètres" subtitle="S'appliquent à toutes les organisations" />
      <form className="card max-w-xl space-y-4" onSubmit={(e) => { e.preventDefault(); run(async () => setConfig(await api<Config>('/settings', 'PUT', config)), 'Paramètres enregistrés.'); }}>
        <fieldset>
          <legend className="mb-1 text-sm font-medium">Gravités soumises au délai de 24 h</legend>
          <div className="flex flex-wrap gap-4 text-sm">
            {['low', 'medium', 'high', 'critical'].map((s) => <label key={s} className="flex items-center gap-1"><input type="checkbox" checked={config.serious_severities.includes(s)} onChange={() => toggle(s)} />{label(s)}</label>)}
          </div>
        </fieldset>
        <Field label="Alerte « délai proche » (heures restantes)"><input className="field" type="number" min={1} max={23} value={config.warning_hours} onChange={(e) => setConfig({ ...config, warning_hours: Number(e.target.value) })} /></Field>
        <Field label="Taille maximale d'une pièce jointe (Mo)"><input className="field" type="number" min={1} max={10} value={config.max_attachment_mb} onChange={(e) => setConfig({ ...config, max_attachment_mb: Number(e.target.value) })} /></Field>
        <Button type="submit" busy={busy}>Enregistrer</Button>
      </form>
    </>
  );
}

type Entry = { id: number; at: string; user: string; action: string; target: string; ip: string; prev_hash: string; hash: string };

export function Audit({ me }: { me: Me }) {
  const [before, setBefore] = useState(0);
  const { data, error } = useApi<Entry[]>(`/audit${before ? `?before=${before}` : ''}`);
  const [check, setCheck] = useState<{ valid: boolean; count: number; first_invalid_id: number | null; head: string }>();
  const { busy, run } = useAction();
  return (
    <>
      <PageTitle title="Journal d'audit" subtitle="Chaîne cryptographique en ajout seul">
        <Button busy={busy} onClick={() => run(async () => setCheck(await api('/audit/verify')))}><ShieldCheck className="size-4" />Vérifier l'intégrité</Button>
        {me.user.role === 'admin' && <a className={buttonStyle({ variant: 'secondary' })} href="/api/audit/export" download="signaliic-audit.json"><Download className="size-4" />Export signé</a>}
      </PageTitle>
      {check && (
        <p role="status" className={`card mb-4 flex items-center gap-2 p-4 text-sm ${check.valid ? 'border-green-700' : 'border-red-600 text-red-700'}`}>
          {check.valid ? <ShieldCheck className="size-5 text-green-700" /> : <ShieldAlert className="size-5" />}
          {check.valid ? `Chaîne intègre : ${check.count} entrées vérifiées. Empreinte de tête : ${check.head.slice(0, 24)}…` : `ALTÉRATION détectée à l'entrée n° ${check.first_invalid_id}.`}
        </p>
      )}
      {!data ? <Loading error={error} /> : (
        <div className="card overflow-x-auto p-0">
          <table className="tbl">
            <thead><tr><th>N°</th><th>Date</th><th>Utilisateur</th><th>Action</th><th>Cible</th><th>IP</th><th>Empreinte précédente → actuelle</th></tr></thead>
            <tbody>
              {data.map((e) => (
                <tr key={e.id}>
                  <td>{e.id}</td><td className="whitespace-nowrap">{fmtDate(e.at)}</td><td>{e.user}</td><td>{AUDIT_LABELS[e.action] ?? e.action}</td>
                  <td className="font-mono text-xs">{e.target.slice(0, 8)}</td><td className="font-mono text-xs">{e.ip}</td>
                  <td className="whitespace-nowrap font-mono text-xs">{e.prev_hash.slice(0, 10)} → {e.hash.slice(0, 10)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="mt-3 flex gap-2">
        {before > 0 && <Button variant="secondary" onClick={() => setBefore(0)}>Plus récentes</Button>}
        {data?.length === 100 && <Button variant="secondary" onClick={() => setBefore(data[data.length - 1].id)}>Plus anciennes</Button>}
      </div>
    </>
  );
}
