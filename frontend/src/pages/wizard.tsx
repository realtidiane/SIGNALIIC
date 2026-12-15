import { zodResolver } from '@hookform/resolvers/zod';
import { Check, ChevronLeft, ChevronRight, Plus, Save, Send, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useFieldArray, useForm, type FieldPath } from 'react-hook-form';
import { useNavigate, useParams } from 'react-router';
import { z } from 'zod';
import { api, type Incident } from '../api';
import { Button, cn, Field, label, Loading, PageTitle, SeverityBadge, useAction } from '../ui';

// La CSP interdit eval : Zod ne doit pas tenter de compiler ses validateurs à la volée.
z.config({ jitless: true });

const short = z.string().max(120);
const long = z.string().max(5000);
const need = (s: z.ZodString) => s.refine((v) => v.trim().length > 0, 'Champ requis');
const past = z.string().refine((v) => !v || new Date(v).getTime() <= Date.now() + 5 * 60000, 'Date dans le futur');
const contact = z.object({ name: short, email: z.union([z.literal(''), z.email('Adresse invalide')]), phone: z.string().max(40) });

const schema = z.object({
  title: need(z.string().max(200)),
  type: need(z.string().max(60)),
  severity: z.enum(['low', 'medium', 'high', 'critical']),
  detected_at: past.refine((v) => v !== '', 'Champ requis'),
  started_at: past,
  description: need(long),
  systems: z.array(z.object({
    name: need(z.string().max(120)), system_type: z.string().max(60), ip_address: z.string().max(45),
    applications: z.string().max(500), services: z.string().max(500),
  })).min(1, 'Ajoutez au moins un système'),
  impact: z.object({
    availability: z.string(), confidentiality: z.string(), integrity: z.string(),
    users_affected: z.number('Nombre requis').int().min(0), consequences: long,
  }),
  actions: z.object({ taken: need(long), containment: long, remediation: long, recommendation: long }),
  contacts: z.object({
    owner: contact.extend({ name: need(short), email: z.email('Adresse requise') }),
    technical: contact, rssi: contact,
  }),
});
type Form = z.infer<typeof schema>;

const STEPS: { title: string; fields: FieldPath<Form>[] }[] = [
  { title: 'Informations', fields: ['title', 'type', 'severity', 'detected_at', 'started_at', 'description'] },
  { title: 'Systèmes', fields: ['systems'] },
  { title: 'Impact', fields: ['impact'] },
  { title: 'Mesures', fields: ['actions'] },
  { title: 'Contacts', fields: ['contacts'] },
  { title: 'Récapitulatif', fields: [] },
];
const TYPES = ['Rançongiciel', 'Intrusion', 'Hameçonnage', 'Déni de service', 'Fuite de données', 'Logiciel malveillant', 'Compromission de compte', 'Reconnaissance', 'Autre'];
const emptyContact = { name: '', email: '', phone: '' };
const emptySystem = { name: '', system_type: '', ip_address: '', applications: '', services: '' };
const EMPTY: Form = {
  title: '', type: '', severity: 'medium', detected_at: '', started_at: '', description: '', systems: [emptySystem],
  impact: { availability: 'none', confidentiality: 'none', integrity: 'none', users_affected: 0, consequences: '' },
  actions: { taken: '', containment: '', remediation: '', recommendation: '' },
  contacts: { owner: emptyContact, technical: emptyContact, rssi: emptyContact },
};

const toLocal = (iso: string | null) => (iso ? new Date(new Date(iso).getTime() - new Date(iso).getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '');
const toIso = (local: string) => (local ? new Date(local).toISOString() : null);

const toForm = (i: Incident): Form => ({
  title: i.title, type: i.type, severity: i.severity as Form['severity'], detected_at: toLocal(i.detected_at),
  started_at: toLocal(i.started_at), description: i.description, systems: i.systems.length ? i.systems : [emptySystem],
  impact: i.impact ?? EMPTY.impact,
  actions: { ...EMPTY.actions, ...i.actions },
  contacts: { ...EMPTY.contacts, ...(i.contacts as Partial<Form['contacts']>) },
});

/** Ce qui est envoyé au serveur : les lignes incomplètes restent locales, le reste est sauvegardé. */
const toPayload = (v: Form) => ({
  ...v,
  detected_at: toIso(v.detected_at),
  started_at: toIso(v.started_at),
  systems: v.systems.filter((s) => s.name.trim()),
  impact: { ...v.impact, users_affected: Number.isFinite(v.impact.users_affected) ? v.impact.users_affected : 0 },
});

export default function Wizard() {
  const params = useParams();
  const navigate = useNavigate();
  const { busy, run } = useAction();
  const [step, setStep] = useState(0);
  const [saved, setSaved] = useState('');
  const [ready, setReady] = useState(!params.id);
  const [loadError, setLoadError] = useState('');
  const id = useRef(params.id);
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const lastSent = useRef(JSON.stringify(toPayload(EMPTY)));
  const form = useForm<Form>({ resolver: zodResolver(schema), defaultValues: EMPTY, mode: 'onTouched' });
  const { register, control, trigger, getValues, reset, watch, formState: { errors } } = form;
  const systems = useFieldArray({ control, name: 'systems' });

  useEffect(() => {
    if (!params.id) return;
    api<Incident>(`/incidents/${params.id}`).then((incident) => {
      if (!incident.can.edit) return navigate(`/incidents/${incident.id}`, { replace: true });
      const values = toForm(incident);
      reset(values);
      lastSent.current = JSON.stringify(toPayload(values));
      setReady(true);
    }).catch((e: Error) => setLoadError(e.message));
  }, [params.id, navigate, reset]);

  /** Sauvegardes mises en file : jamais deux créations ni deux écritures croisées. */
  const save = useCallback(() => {
    const next = queue.current.catch(() => {}).then(async () => {
      const payload = toPayload(getValues());
      const serialized = JSON.stringify(payload);
      if (serialized === lastSent.current) return;
      setSaved('Enregistrement…');
      try {
        const incident = await api<Incident>(id.current ? `/incidents/${id.current}` : '/incidents', id.current ? 'PATCH' : 'POST', payload);
        if (!id.current) window.history.replaceState(window.history.state, '', `/declaration/${incident.id}`);
        id.current = incident.id;
        lastSent.current = serialized;
        setSaved(`Brouillon enregistré à ${new Date().toLocaleTimeString('fr-FR')}`);
      } catch (e) {
        setSaved(`Non enregistré : ${(e as Error).message}`);
        throw e;
      }
    });
    queue.current = next;
    return next;
  }, [getValues]);

  useEffect(() => {
    if (!ready) return;
    let timer = 0;
    const subscription = watch(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => save().catch(() => {}), 1500);
    });
    return () => {
      window.clearTimeout(timer);
      subscription.unsubscribe();
      save().catch(() => {}); // dernière saisie en quittant la page
    };
  }, [ready, watch, save]);

  if (!ready) return <Loading error={loadError} />;

  const next = async () => {
    if (await trigger(STEPS[step].fields, { shouldFocus: true })) {
      save().catch(() => {});
      setStep(step + 1);
    }
  };

  const submit = () => run(async () => {
    if (!(await trigger())) {
      const invalid = STEPS.findIndex((s) => s.fields.some((f) => form.getFieldState(f).error));
      setStep(Math.max(invalid, 0));
      throw new Error('Complétez les champs signalés.');
    }
    await save();
    await api(`/incidents/${id.current}/submit`, 'POST');
    navigate(`/incidents/${id.current}`);
  }, 'Déclaration transmise au RSSI pour validation.');

  const values = step === 5 ? getValues() : null;
  const levels = ['none', 'low', 'medium', 'high'].map((v) => <option key={v} value={v}>{label(v)}</option>);

  return (
    <>
      <PageTitle title="Déclaration d'incident" subtitle={saved || 'Le brouillon est enregistré automatiquement.'} />
      <ol className="mb-2 grid grid-cols-6 gap-1 text-center text-xs">
        {STEPS.map((s, n) => (
          <li key={s.title}>
            <button type="button" onClick={() => setStep(n)} aria-current={n === step ? 'step' : undefined} className={cn('w-full truncate py-1', n === step ? 'font-semibold text-green-800 dark:text-green-400' : 'text-gray-500')}>
              <span className="hidden sm:inline">{n + 1}. {s.title}</span><span className="sm:hidden">{n + 1}</span>
            </button>
          </li>
        ))}
      </ol>
      <div className="mb-4 h-2 overflow-hidden rounded-full bg-gray-200 dark:bg-neutral-800" role="progressbar" aria-valuenow={step + 1} aria-valuemin={1} aria-valuemax={6}>
        <div className="h-full bg-green-600 transition-all" style={{ width: `${((step + 1) / 6) * 100}%` }} />
      </div>

      <form className="card rise space-y-4" key={step} onSubmit={(e) => e.preventDefault()}>
        {step === 0 && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field className="sm:col-span-2" label="Nom de l'incident *" error={errors.title?.message}><input className="field" {...register('title')} /></Field>
            <Field label="Type d'incident *" error={errors.type?.message}>
              <select className="field" {...register('type')}><option value="">Choisir…</option>{TYPES.map((t) => <option key={t}>{t}</option>)}</select>
            </Field>
            <Field label="Gravité *" hint="Élevée et critique déclenchent le délai de 24 h.">
              <select className="field" {...register('severity')}>{['low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{label(s)}</option>)}</select>
            </Field>
            <Field label="Détection *" error={errors.detected_at?.message}><input type="datetime-local" className="field" {...register('detected_at')} /></Field>
            <Field label="Début estimé" error={errors.started_at?.message}><input type="datetime-local" className="field" {...register('started_at')} /></Field>
            <Field className="sm:col-span-2" label="Description détaillée *" error={errors.description?.message}><textarea className="field" rows={6} {...register('description')} /></Field>
          </div>
        )}
        {step === 1 && (
          <>
            {systems.fields.map((f, n) => (
              <fieldset key={f.id} className="grid gap-3 rounded-lg border border-gray-200 p-3 sm:grid-cols-3 dark:border-neutral-800">
                <legend className="px-1 text-sm font-medium">Système {n + 1}</legend>
                <Field label="Nom du système *" error={errors.systems?.[n]?.name?.message}><input className="field" {...register(`systems.${n}.name`)} /></Field>
                <Field label="Type de système"><input className="field" {...register(`systems.${n}.system_type`)} /></Field>
                <Field label="Adresse IP (fictive)"><input className="field" placeholder="192.0.2.10" {...register(`systems.${n}.ip_address`)} /></Field>
                <Field label="Applications concernées"><input className="field" {...register(`systems.${n}.applications`)} /></Field>
                <Field label="Services impactés"><input className="field" {...register(`systems.${n}.services`)} /></Field>
                <div className="flex items-end"><Button variant="ghost" size="sm" onClick={() => systems.remove(n)}><Trash2 className="size-4 text-red-600" />Retirer</Button></div>
              </fieldset>
            ))}
            {errors.systems?.root?.message && <p role="alert" className="text-xs text-red-600">{errors.systems.root.message}</p>}
            <Button variant="secondary" onClick={() => systems.append(emptySystem)}><Plus className="size-4" />Ajouter un système</Button>
          </>
        )}
        {step === 2 && (
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label="Impact sur la disponibilité"><select className="field" {...register('impact.availability')}>{levels}</select></Field>
            <Field label="Impact sur la confidentialité"><select className="field" {...register('impact.confidentiality')}>{levels}</select></Field>
            <Field label="Impact sur l'intégrité"><select className="field" {...register('impact.integrity')}>{levels}</select></Field>
            <Field label="Utilisateurs concernés" error={errors.impact?.users_affected?.message}><input type="number" min={0} className="field" {...register('impact.users_affected', { valueAsNumber: true })} /></Field>
            <Field className="sm:col-span-3" label="Conséquences opérationnelles"><textarea className="field" rows={5} {...register('impact.consequences')} /></Field>
          </div>
        )}
        {step === 3 && (['taken', 'containment', 'remediation', 'recommendation'] as const).map((k) => (
          <Field key={k} label={label(k) + (k === 'taken' ? ' *' : '')} error={errors.actions?.[k]?.message}><textarea className="field" rows={3} {...register(`actions.${k}`)} /></Field>
        ))}
        {step === 4 && (['owner', 'technical', 'rssi'] as const).map((k) => (
          <fieldset key={k} className="grid gap-3 sm:grid-cols-3">
            <legend className="mb-1 text-sm font-semibold">{k === 'rssi' ? 'Contact RSSI' : label(k)}{k === 'owner' && ' *'}</legend>
            <Field label="Nom" error={errors.contacts?.[k]?.name?.message}><input className="field" {...register(`contacts.${k}.name`)} /></Field>
            <Field label="E-mail professionnel" error={errors.contacts?.[k]?.email?.message}><input type="email" className="field" {...register(`contacts.${k}.email`)} /></Field>
            <Field label="Téléphone"><input className="field" {...register(`contacts.${k}.phone`)} /></Field>
          </fieldset>
        ))}
        {values && (
          <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
            {[
              ['Nom', values.title], ['Type', values.type], ['Détection', values.detected_at.replace('T', ' ')], ['Début estimé', values.started_at.replace('T', ' ')],
              ['Description', values.description],
              ['Systèmes', values.systems.map((s) => [s.name, s.system_type, s.ip_address, s.applications, s.services].filter(Boolean).join(' · ')).join('\n')],
              ['Impact', `Disponibilité : ${label(values.impact.availability)}\nConfidentialité : ${label(values.impact.confidentiality)}\nIntégrité : ${label(values.impact.integrity)}\nUtilisateurs : ${values.impact.users_affected}`],
              ['Conséquences', values.impact.consequences],
              ...(['taken', 'containment', 'remediation', 'recommendation'] as const).map((k) => [label(k), values.actions[k]]),
              ...(['owner', 'technical', 'rssi'] as const).map((k) => [k === 'rssi' ? 'Contact RSSI' : label(k), [values.contacts[k].name, values.contacts[k].email, values.contacts[k].phone].filter(Boolean).join(' · ')]),
            ].map(([name, value]) => (
              <div key={name}><dt className="text-xs uppercase text-gray-500">{name}</dt><dd className="whitespace-pre-wrap break-words">{value || '—'}</dd></div>
            ))}
            <div><dt className="text-xs uppercase text-gray-500">Gravité</dt><dd><SeverityBadge value={values.severity} /></dd></div>
            <p className="text-gray-500 sm:col-span-2">Les pièces jointes s'ajoutent depuis la fiche de l'incident.</p>
          </dl>
        )}
      </form>

      <div className="mt-4 flex flex-wrap justify-between gap-2">
        <Button variant="secondary" disabled={step === 0} onClick={() => setStep(step - 1)}><ChevronLeft className="size-4" />Précédent</Button>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" busy={busy} onClick={() => run(async () => { await save(); if (id.current) navigate(`/incidents/${id.current}`); else throw new Error('Saisissez au moins une information.'); }, 'Brouillon enregistré.')}><Save className="size-4" />Enregistrer le brouillon</Button>
          {step < 5
            ? <Button onClick={next}>Suivant<ChevronRight className="size-4" /></Button>
            : <Button busy={busy} onClick={submit}><Send className="size-4" />Transmettre pour validation</Button>}
          {step < 5 && <Button variant="ghost" onClick={() => setStep(5)}><Check className="size-4" />Récapitulatif</Button>}
        </div>
      </div>
    </>
  );
}
