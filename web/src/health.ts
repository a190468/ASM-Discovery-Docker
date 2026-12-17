export interface Health {
  status: string;
  version: string;
  commit: string;
  time: string;
}

/** Consulta GET /healthz do asm-server. */
export async function fetchHealth(fetchFn: typeof fetch = fetch, signal?: AbortSignal): Promise<Health> {
  const res = await fetchFn('/healthz', { signal, headers: { Accept: 'application/json' } });
  if (!res.ok) {
    throw new Error(`healthz devolveu ${res.status}`);
  }
  return (await res.json()) as Health;
}
