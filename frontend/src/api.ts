import { useCallback, useEffect, useState } from 'react';

export type Deadline = { deadline_at: string | null; remaining_seconds: number | null; state: string };
export type Summary = {
  id: string; reference: string; title: string; type: string; severity: string; status: string;
  detected_at: string | null; created_at: string; author: string; deadline: Deadline;
};
export type Contact = { name: string; email: string; phone: string };
export type System = { name: string; system_type: string; ip_address: string; applications: string; services: string };
export type Impact = { availability: string; confidentiality: string; integrity: string; users_affected: number; consequences: string };
export type Incident = Summary & {
  started_at: string | null; description: string; submitted_at: string | null; validated_at: string | null;
  transmitted_at: string | null; organization: string; systems: System[]; impact: Impact | null;
  actions: Record<string, string>; contacts: Record<string, Contact>;
  attachments: { id: string; name: string; size: number; mime: string; created_at: string }[];
  validations: { decision: string; comment: string; user: string; at: string }[];
  can: { edit: boolean; review: boolean; transmit: boolean; close: boolean; attach: boolean };
};
export type Me = {
  mfa_verified: boolean; mfa_enrolled: boolean; webauthn_enrolled: boolean; csrf_token: string;
  user: { id: string; email: string; full_name: string; role: 'declarant' | 'rssi' | 'lecteur' | 'admin'; org_id: string; org_name: string };
};

let csrf = '';
export const setCsrf = (token: string) => { csrf = token; };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export async function api<T = unknown>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== 'GET') headers['x-csrf-token'] = csrf;
  const isForm = body instanceof FormData;
  if (body !== undefined && !isForm) headers['content-type'] = 'application/json';
  const response = await fetch('/api' + path, {
    method, headers, body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    if (response.status === 401 && !path.startsWith('/auth/')) window.dispatchEvent(new Event('session-lost'));
    throw new ApiError(response.status, typeof data?.detail === 'string' ? data.detail : `Erreur ${response.status}`);
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

/** Charge une ressource ; `reload` la redemande, `every` la rafraîchit périodiquement. */
export function useApi<T>(path: string, every = 0) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let alive = true;
    const load = () => api<T>(path)
      .then((d) => { if (alive) { setData(d); setError(''); } })
      .catch((e: Error) => { if (alive) setError(e.message); });
    load();
    const timer = every ? window.setInterval(load, every) : 0;
    return () => { alive = false; window.clearInterval(timer); };
  }, [path, tick, every]);
  return { data, setData, error, reload };
}
