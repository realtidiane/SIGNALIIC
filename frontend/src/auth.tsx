import { KeyRound, ShieldCheck } from 'lucide-react';
import QRCode from 'qrcode';
import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useNavigate } from 'react-router';
import { api, type Me } from './api';
import { Button, Field, useAction, useToast } from './ui';

function Shell({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="grid min-h-screen place-items-center bg-gradient-to-br from-green-950 via-green-900 to-green-800 p-4">
      <div className="card rise w-full max-w-md p-8">
        <div className="mb-6 flex items-center gap-3">
          <ShieldCheck className="size-10 text-green-700 dark:text-green-400" />
          <div>
            <p className="text-xl font-bold text-green-900 dark:text-green-300">SignalIIC</p>
            <p className="text-xs text-gray-500">Déclaration des incidents — TerangaSec Conseil</p>
          </div>
        </div>
        <h1 className="mb-4 text-lg font-semibold">{title}</h1>
        {children}
      </div>
    </main>
  );
}

const values = (e: FormEvent<HTMLFormElement>) => {
  e.preventDefault();
  return Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
};

export function Login({ onSession }: { onSession: (me: Me) => void }) {
  const { busy, run } = useAction();
  return (
    <Shell title="Connexion sécurisée">
      <form className="space-y-4" onSubmit={(e) => { const v = values(e); run(async () => onSession(await api<Me>('/auth/login', 'POST', v))); }}>
        <Field label="Adresse e-mail"><input className="field" name="email" type="email" required autoComplete="username" autoFocus /></Field>
        <Field label="Mot de passe"><input className="field" name="password" type="password" required autoComplete="current-password" /></Field>
        <Button type="submit" className="w-full" busy={busy}>Se connecter</Button>
        <Link to="/oubli" className="block text-center text-sm text-green-800 hover:underline dark:text-green-400">Mot de passe oublié ?</Link>
      </form>
    </Shell>
  );
}

type Enrolled = Me & { recovery_codes: string[] };

export function Mfa({ me, onSession, onLogout }: { me: Me; onSession: (me: Me) => void; onLogout: () => void }) {
  const { busy, run } = useAction();
  const [setup, setSetup] = useState<{ secret: string; qr: string }>();
  const [recovery, setRecovery] = useState(false);
  const [done, setDone] = useState<Enrolled>();

  useEffect(() => {
    if (me.mfa_enrolled) return;
    run(async () => {
      const { secret, uri } = await api<{ secret: string; uri: string }>('/auth/mfa/totp/setup', 'POST');
      setSetup({ secret, qr: await QRCode.toDataURL(uri, { width: 200, margin: 1 }) });
    });
  }, [me.mfa_enrolled, run]);

  if (done) {
    return (
      <Shell title="Conservez vos codes de secours">
        <p className="mb-3 text-sm">Chaque code ne sert qu'une fois, si vous perdez votre application d'authentification. Ils ne seront plus affichés.</p>
        <ul className="mb-4 grid grid-cols-2 gap-2 rounded-lg bg-gray-100 p-3 text-center font-mono text-sm dark:bg-neutral-800">
          {done.recovery_codes.map((c) => <li key={c}>{c}</li>)}
        </ul>
        <Button className="w-full" onClick={() => onSession(done)}>J'ai conservé mes codes</Button>
      </Shell>
    );
  }

  const verify = (e: FormEvent<HTMLFormElement>) => {
    const { code } = values(e);
    run(async () => {
      const result = await api<Enrolled>(recovery ? '/auth/mfa/recovery' : '/auth/mfa/totp/verify', 'POST', { code: code.replace(/\s/g, '') });
      if (result.recovery_codes?.length) setDone(result);
      else onSession(result);
    });
  };

  const useKey = () => run(async () => {
    const options = await api<PublicKeyCredentialRequestOptionsJSON>('/auth/mfa/webauthn/options', 'POST');
    const credential = (await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })) as PublicKeyCredential;
    onSession(await api<Me>('/auth/mfa/webauthn/verify', 'POST', { credential: credential.toJSON() }));
  });

  return (
    <Shell title={me.mfa_enrolled ? 'Vérification en deux étapes' : 'Activez la double authentification (obligatoire)'}>
      {!me.mfa_enrolled && setup && (
        <div className="mb-4 text-sm">
          <p className="mb-2">Scannez ce code avec votre application d'authentification, puis saisissez le code affiché.</p>
          <img src={setup.qr} alt="QR code d'enrôlement TOTP" width={200} height={200} className="mx-auto rounded bg-white" />
          <p className="mt-2 text-center text-xs text-gray-500">Saisie manuelle : <code className="break-all">{setup.secret}</code></p>
        </div>
      )}
      <form className="space-y-4" onSubmit={verify}>
        <Field label={recovery ? 'Code de secours' : 'Code à 6 chiffres'}>
          <input className="field text-center text-lg tracking-widest" name="code" required autoFocus autoComplete="one-time-code" inputMode={recovery ? 'text' : 'numeric'} />
        </Field>
        <Button type="submit" className="w-full" busy={busy}>Vérifier</Button>
      </form>
      <div className="mt-3 flex flex-col gap-1">
        {me.webauthn_enrolled && <Button variant="secondary" onClick={useKey} busy={busy}><KeyRound className="size-4" />Utiliser une clé de sécurité</Button>}
        {me.mfa_enrolled && <Button variant="ghost" onClick={() => setRecovery(!recovery)}>{recovery ? "Utiliser l'application" : 'Utiliser un code de secours'}</Button>}
        <Button variant="ghost" onClick={onLogout}>Annuler</Button>
      </div>
    </Shell>
  );
}

export function Forgot() {
  const { busy, run } = useAction();
  const toast = useToast();
  return (
    <Shell title="Réinitialiser le mot de passe">
      <form className="space-y-4" onSubmit={(e) => { const v = values(e); run(async () => toast((await api<{ message: string }>('/auth/password/forgot', 'POST', v)).message)); }}>
        <Field label="Adresse e-mail"><input className="field" name="email" type="email" required autoFocus /></Field>
        <Button type="submit" className="w-full" busy={busy}>Recevoir un lien</Button>
        <Link to="/" className="block text-center text-sm text-green-800 hover:underline dark:text-green-400">Retour à la connexion</Link>
      </form>
    </Shell>
  );
}

export function SetPassword({ onDone }: { onDone: () => void }) {
  const { busy, run } = useAction();
  const toast = useToast();
  const navigate = useNavigate();
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('token') ?? '');
  return (
    <Shell title="Définir votre mot de passe">
      <form className="space-y-4" onSubmit={(e) => {
        const { password, confirm } = values(e);
        if (password !== confirm) return toast('Les deux saisies diffèrent.', true);
        run(async () => { await api('/auth/password/reset', 'POST', { token, password }); onDone(); navigate('/'); }, 'Mot de passe enregistré. Connectez-vous.');
      }}>
        <Field label="Nouveau mot de passe" hint="12 caractères minimum. Une phrase de passe est idéale.">
          <input className="field" name="password" type="password" required minLength={12} maxLength={128} autoComplete="new-password" autoFocus />
        </Field>
        <Field label="Confirmation"><input className="field" name="confirm" type="password" required autoComplete="new-password" /></Field>
        <Button type="submit" className="w-full" busy={busy}>Enregistrer</Button>
      </form>
    </Shell>
  );
}
