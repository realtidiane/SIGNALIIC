import { Bell, CheckCheck, KeyRound, Monitor, Trash2 } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { api, useApi, type Me } from '../api';
import { Badge, Button, cn, Field, fmtDate, label, Loading, PageTitle, useAction, useToast } from '../ui';

type Notice = { id: string; incident_id: string; kind: string; message: string; created_at: string; read: boolean };

export function Notifications() {
  const { data, error, reload } = useApi<Notice[]>('/notifications', 15000);
  const { run } = useAction();
  const mark = (path: string) => run(async () => { await api(path, 'POST'); reload(); });
  if (!data) return <Loading error={error} />;
  return (
    <>
      <PageTitle title="Notifications" subtitle="Rappels H+4, H+12, H+20, escalades et décisions">
        <Button variant="secondary" onClick={() => mark('/notifications/read-all')}><CheckCheck className="size-4" />Tout marquer comme lu</Button>
      </PageTitle>
      <ul className="space-y-2">
        {data.map((n) => (
          <li key={n.id} className={cn('card flex flex-wrap items-center gap-3 p-4', !n.read && 'border-l-4', !n.read && (/escalation|overdue|reject/.test(n.kind) ? 'border-l-red-600' : /reminder|correction/.test(n.kind) ? 'border-l-orange-500' : 'border-l-green-700'))}>
            <Bell className="size-4 text-gray-400" />
            <div className="min-w-0 flex-1">
              <Link className="text-sm font-medium hover:underline" to={`/incidents/${n.incident_id}`}>{n.message}</Link>
              <p className="text-xs text-gray-500">{fmtDate(n.created_at)}</p>
            </div>
            {!n.read && <Button size="sm" variant="ghost" onClick={() => mark(`/notifications/${n.id}/read`)}>Marquer comme lue</Button>}
          </li>
        ))}
        {data.length === 0 && <li className="card text-sm text-gray-500">Aucune notification.</li>}
      </ul>
    </>
  );
}

type Session = { id: string; ip: string; user_agent: string; created_at: string; last_seen_at: string; current: boolean };
type Creds = { webauthn: { id: string; label: string; created_at: string }[]; recovery_codes_left: number };
const formValues = (e: FormEvent<HTMLFormElement>) => {
  e.preventDefault();
  return Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
};

export function Profile({ me, onSession }: { me: Me; onSession: (me: Me) => void }) {
  const sessions = useApi<Session[]>('/auth/sessions');
  const creds = useApi<Creds>('/auth/mfa/credentials');
  const { busy, run } = useAction();
  const toast = useToast();
  const [keyName, setKeyName] = useState('');
  const [keyPassword, setKeyPassword] = useState('');

  const addKey = () => run(async () => {
    const options = await api<PublicKeyCredentialCreationOptionsJSON>('/auth/mfa/webauthn/register/options', 'POST', { password: keyPassword });
    const credential = (await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })) as PublicKeyCredential;
    await api('/auth/mfa/webauthn/register/verify', 'POST', { label: keyName.trim(), credential: credential.toJSON() });
    setKeyName('');
    setKeyPassword('');
    creds.reload();
  }, 'Clé de sécurité enregistrée.');

  return (
    <>
      <PageTitle title="Mon profil" subtitle={`${me.user.email} · ${label(me.user.role)} · ${me.user.org_name}`} />
      <div className="grid gap-4 lg:grid-cols-2">
        <form className="card space-y-3" onSubmit={(e) => { const v = formValues(e); run(async () => onSession(await api<Me>('/auth/profile', 'PATCH', v)), 'Profil mis à jour.'); }}>
          <h2 className="font-semibold">Identité</h2>
          <Field label="Nom complet"><input className="field" name="full_name" required minLength={2} maxLength={120} defaultValue={me.user.full_name} /></Field>
          <Button type="submit" busy={busy}>Enregistrer</Button>
        </form>
        <form className="card space-y-3" onSubmit={(e) => {
          const v = formValues(e);
          const form = e.currentTarget;
          if (v.new_password !== v.confirm) return toast('Les deux saisies diffèrent.', true);
          run(async () => {
            await api('/auth/password/change', 'POST', { current_password: v.current_password, new_password: v.new_password });
            form.reset();
            sessions.reload();
          }, 'Mot de passe changé ; les autres sessions sont fermées.');
        }}>
          <h2 className="font-semibold">Mot de passe</h2>
          <Field label="Actuel"><input className="field" type="password" name="current_password" required autoComplete="current-password" /></Field>
          <Field label="Nouveau (12 caractères minimum)"><input className="field" type="password" name="new_password" required minLength={12} autoComplete="new-password" /></Field>
          <Field label="Confirmation"><input className="field" type="password" name="confirm" required autoComplete="new-password" /></Field>
          <Button type="submit" busy={busy}>Changer le mot de passe</Button>
        </form>
        <div className="card space-y-3">
          <h2 className="flex items-center gap-2 font-semibold"><KeyRound className="size-4" />Double authentification</h2>
          <p className="text-sm"><Badge tone="green">TOTP actif</Badge> Codes de secours restants : {creds.data?.recovery_codes_left ?? '…'}</p>
          <ul className="space-y-1 text-sm">
            {creds.data?.webauthn.map((k) => (
              <li key={k.id} className="flex items-center justify-between">
                <span>{k.label} <span className="text-gray-500">({fmtDate(k.created_at)})</span></span>
                <Button size="icon" variant="ghost" aria-label={`Retirer ${k.label}`} onClick={() => run(async () => { await api(`/auth/mfa/credentials/${k.id}`, 'DELETE'); creds.reload(); }, 'Clé retirée.')}><Trash2 className="size-4 text-red-600" /></Button>
              </li>
            ))}
          </ul>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input className="field" type="password" placeholder="Mot de passe actuel" aria-label="Mot de passe actuel pour ajouter une clé" autoComplete="current-password" value={keyPassword} onChange={(e) => setKeyPassword(e.target.value)} />
            <input className="field" placeholder="Nom de la clé (WebAuthn)" aria-label="Nom de la clé" maxLength={60} value={keyName} onChange={(e) => setKeyName(e.target.value)} />
            <Button variant="secondary" busy={busy} disabled={!keyName.trim() || !keyPassword} onClick={addKey}>Ajouter</Button>
          </div>
        </div>
        <div className="card">
          <h2 className="mb-3 flex items-center gap-2 font-semibold"><Monitor className="size-4" />Sessions actives</h2>
          <ul className="space-y-3 text-sm">
            {sessions.data?.map((s) => (
              <li key={s.id} className="flex items-center gap-3">
                <div className="min-w-0 flex-1">
                  <p className="truncate">{s.user_agent || 'Navigateur inconnu'}</p>
                  <p className="text-xs text-gray-500">{s.ip} · ouverte {fmtDate(s.created_at)} · vue {fmtDate(s.last_seen_at)}</p>
                </div>
                {s.current ? <Badge tone="green">Cette session</Badge>
                  : <Button size="sm" variant="secondary" onClick={() => run(async () => { await api(`/auth/sessions/${s.id}`, 'DELETE'); sessions.reload(); }, 'Session fermée.')}>Fermer</Button>}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </>
  );
}
