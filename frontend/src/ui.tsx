/* Composants au format shadcn/ui (cva + tailwind-merge), sans dépendance à des styles injectés (CSP stricte). */
import { cva, type VariantProps } from 'class-variance-authority';
import { clsx, type ClassValue } from 'clsx';
import { AlertTriangle, CheckCircle2, Clock, Loader2, X, XCircle } from 'lucide-react';
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { twMerge } from 'tailwind-merge';
import type { Deadline } from './api';

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));

export const buttonStyle = cva(
  'inline-flex items-center justify-center gap-2 rounded-lg text-sm font-medium transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-green-600 disabled:pointer-events-none disabled:opacity-50',
  {
    variants: {
      variant: {
        primary: 'bg-green-800 text-white hover:bg-green-900 dark:bg-green-700 dark:hover:bg-green-600',
        secondary: 'border border-gray-300 bg-white hover:bg-gray-100 dark:border-neutral-700 dark:bg-neutral-900 dark:hover:bg-neutral-800',
        danger: 'bg-red-700 text-white hover:bg-red-800',
        warning: 'bg-orange-600 text-white hover:bg-orange-700',
        ghost: 'hover:bg-gray-100 dark:hover:bg-neutral-800',
      },
      size: { md: 'px-4 py-2', sm: 'px-2.5 py-1.5 text-xs', icon: 'size-9' },
    },
    defaultVariants: { variant: 'primary', size: 'md' },
  },
);

type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & VariantProps<typeof buttonStyle> & { busy?: boolean };
export function Button({ variant, size, className, busy, children, type = 'button', ...props }: ButtonProps) {
  return (
    <button type={type} className={cn(buttonStyle({ variant, size }), className)} {...props} disabled={busy || props.disabled}>
      {busy && <Loader2 className="size-4 animate-spin" />}{children}
    </button>
  );
}

export function Field({ label, error, hint, children, className }: { label: string; error?: string; hint?: string; children: ReactNode; className?: string }) {
  return (
    <label className={cn('block', className)}>
      <span className="mb-1 block text-sm font-medium">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-gray-500">{hint}</span>}
      {error && <span role="alert" className="mt-1 block text-xs text-red-600">{error}</span>}
    </label>
  );
}

export const LABELS: Record<string, string> = {
  low: 'Faible', medium: 'Moyenne', high: 'Élevée', critical: 'Critique', none: 'Aucun',
  draft: 'Brouillon', submitted: 'À valider', correction_requested: 'Corrections demandées', validated: 'Validé',
  rejected: 'Refusé', transmitted: 'Transmis au CERT', closed: 'Clôturé',
  declarant: 'Déclarant', rssi: 'RSSI', lecteur: 'Lecteur', admin: 'Administrateur',
  taken: 'Actions entreprises', containment: 'Mesures de confinement', remediation: 'Mesures de remédiation',
  recommendation: 'Recommandations', owner: "Responsable de l'incident", technical: 'Contact technique',
  observation: 'Observation', correction: 'Demande de corrections', validate: 'Validation', reject: 'Refus',
};
export const AUDIT_LABELS: Record<string, string> = {
  login: 'Connexion', logout: 'Déconnexion', login_failed: 'Échec de connexion', login_refused: 'Connexion refusée',
  mfa_failed: 'Échec MFA', mfa_enabled: 'MFA activé', mfa_reset: 'MFA réinitialisé', account_locked: 'Compte verrouillé',
  incident_created: "Création d'incident", incident_updated: 'Modification', incident_viewed: 'Consultation',
  incident_submitted: 'Soumission', incident_observation: 'Observation RSSI', incident_correction: 'Corrections demandées',
  incident_validate: 'Validation', incident_reject: 'Refus', incident_transmitted: 'Transmission au CERT',
  incident_closed: 'Clôture', attachment_added: 'Pièce jointe ajoutée', attachment_blocked: 'Fichier infecté bloqué',
  attachment_downloaded: 'Pièce jointe téléchargée', attachment_removed: 'Pièce jointe supprimée', pdf_exported: 'Export PDF',
  user_invited: 'Invitation', role_changed: 'Changement de rôle', user_disabled: 'Compte désactivé', user_enabled: 'Compte réactivé',
  user_updated: 'Compte modifié', organization_created: 'Organisation créée', organization_updated: 'Organisation modifiée',
  settings_changed: 'Paramètres modifiés', audit_exported: "Export du journal", password_set: 'Mot de passe défini',
  password_changed: 'Mot de passe changé', password_reset_requested: 'Réinitialisation demandée',
  password_change_failed: 'Échec de changement de mot de passe', reauth_failed: 'Échec de ré-authentification', profile_updated: 'Profil modifié',
  session_revoked: 'Session révoquée', webauthn_added: 'Clé de sécurité ajoutée', webauthn_removed: 'Clé de sécurité retirée',
  deadline_escalation_h20: 'Escalade RSSI (H+20)', deadline_overdue: 'Délai dépassé',
};
export const label = (key: string) => LABELS[key] ?? key;

const badge = 'inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium';
const TONES = {
  gray: 'bg-gray-100 text-gray-700 dark:bg-neutral-800 dark:text-neutral-300',
  green: 'bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-300',
  blue: 'bg-blue-100 text-blue-800 dark:bg-blue-950 dark:text-blue-300',
  amber: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300',
  orange: 'bg-orange-100 text-orange-800 dark:bg-orange-950 dark:text-orange-300',
  red: 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300',
};
export const Badge = ({ tone = 'gray', children }: { tone?: keyof typeof TONES; children: ReactNode }) => (
  <span className={cn(badge, TONES[tone])}>{children}</span>
);
const SEVERITY_TONE = { low: 'green', medium: 'amber', high: 'orange', critical: 'red' } as const;
const STATUS_TONE = { draft: 'gray', submitted: 'blue', correction_requested: 'orange', validated: 'green', rejected: 'red', transmitted: 'green', closed: 'gray' } as const;
export const SeverityBadge = ({ value }: { value: string }) => <Badge tone={SEVERITY_TONE[value as keyof typeof SEVERITY_TONE]}>{label(value)}</Badge>;
export const StatusBadge = ({ value }: { value: string }) => <Badge tone={STATUS_TONE[value as keyof typeof STATUS_TONE]}>{label(value)}</Badge>;

export const fmtDate = (value?: string | null) =>
  value ? new Date(value).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }) : '—';

function duration(seconds: number) {
  const s = Math.abs(seconds);
  return `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')} min ${String(s % 60).padStart(2, '0')} s`;
}

/** Compte à rebours basé sur le temps restant calculé par le serveur (l'horloge du poste n'est pas utilisée). */
export function Countdown({ deadline }: { deadline: Deadline }) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    setElapsed(0);
    if (deadline.remaining_seconds === null) return;
    const start = performance.now();
    const timer = window.setInterval(() => setElapsed(Math.floor((performance.now() - start) / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, [deadline]);
  if (deadline.state === 'none') return <span className="text-gray-400">Sans délai</span>;
  if (deadline.state === 'met') return <Badge tone="green"><CheckCircle2 className="size-3" />Délai respecté</Badge>;
  if (deadline.state === 'missed') return <Badge tone="red"><XCircle className="size-3" />Transmis hors délai</Badge>;
  const remaining = (deadline.remaining_seconds ?? 0) - elapsed;
  const tone = remaining <= 0 ? 'red' : deadline.state === 'warning' ? 'orange' : 'green';
  return (
    <Badge tone={tone}>
      {remaining <= 0 ? <AlertTriangle className="size-3" /> : <Clock className="size-3" />}
      <span className="tabular-nums">{remaining <= 0 ? `Dépassé de ${duration(remaining)}` : duration(remaining)}</span>
    </Badge>
  );
}

export function Modal({ title, open, onClose, children }: { title: string; open: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (open && !ref.current?.open) ref.current?.showModal();
    if (!open && ref.current?.open) ref.current.close();
  }, [open]);
  return (
    <dialog ref={ref} onClose={onClose} className="card m-auto w-[min(32rem,94vw)] text-inherit">
      {open && (
        <>
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">{title}</h2>
            <Button variant="ghost" size="icon" onClick={onClose} aria-label="Fermer"><X className="size-4" /></Button>
          </div>
          {children}
        </>
      )}
    </dialog>
  );
}

type Toast = { id: number; message: string; error: boolean };
const ToastContext = createContext<(message: string, error?: boolean) => void>(() => {});
export const useToast = () => useContext(ToastContext);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((message: string, error = false) => {
    const id = Date.now() + Math.random();
    setToasts((list) => [...list, { id, message, error }]);
    window.setTimeout(() => setToasts((list) => list.filter((t) => t.id !== id)), error ? 7000 : 4000);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="fixed bottom-4 right-4 z-50 flex w-[min(24rem,92vw)] flex-col gap-2" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} role={t.error ? 'alert' : 'status'} className={cn('rise flex gap-2 rounded-lg border-l-4 bg-white p-3 text-sm shadow-lg dark:bg-neutral-900', t.error ? 'border-red-600' : 'border-green-700')}>
            {t.error ? <XCircle className="size-5 shrink-0 text-red-600" /> : <CheckCircle2 className="size-5 shrink-0 text-green-700" />}
            {t.message}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

/** Exécute une action serveur avec état d'attente et message de résultat. */
export function useAction() {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const run = useCallback(async (action: () => Promise<unknown>, success?: string) => {
    setBusy(true);
    try {
      await action();
      if (success) toast(success);
      return true;
    } catch (e) {
      toast((e as Error).message, true);
      return false;
    } finally {
      setBusy(false);
    }
  }, [toast]);
  return { busy, run };
}

export const PageTitle = ({ title, subtitle, children }: { title: string; subtitle?: string; children?: ReactNode }) => (
  <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
    <div>
      <h1 className="text-2xl font-semibold text-gray-900 dark:text-white">{title}</h1>
      {subtitle && <p className="text-sm text-gray-500">{subtitle}</p>}
    </div>
    <div className="flex flex-wrap gap-2">{children}</div>
  </div>
);

export const Loading = ({ error }: { error?: string }) =>
  error ? <p role="alert" className="card text-red-600">{error}</p> : <Loader2 className="mx-auto mt-16 size-8 animate-spin text-green-700" />;
