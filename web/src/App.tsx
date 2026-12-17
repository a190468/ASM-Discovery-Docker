import { useEffect, useState } from 'react';
import { fetchHealth, type Health } from './health';

type State = { kind: 'loading' } | { kind: 'ok'; health: Health } | { kind: 'error'; message: string };

/**
 * Tela provisória do esqueleto: mostra se o asm-server responde.
 * As telas reais (Aparelhos, Histórico, Sondar portas) chegam no PR de interface do Marco 1.
 */
export function App({ fetchFn = fetch }: { fetchFn?: typeof fetch }) {
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    const ctrl = new AbortController();
    fetchHealth(fetchFn, ctrl.signal)
      .then((health) => setState({ kind: 'ok', health }))
      .catch((err: unknown) => {
        if (ctrl.signal.aborted) return;
        setState({ kind: 'error', message: err instanceof Error ? err.message : String(err) });
      });
    return () => ctrl.abort();
  }, [fetchFn]);

  return (
    <main className="mx-auto flex min-h-screen max-w-xl flex-col justify-center gap-4 p-6">
      <h1 className="text-2xl font-semibold">ASM-Discovery</h1>
      <p className="text-slate-600">Esqueleto da interface web. As telas do Marco 1 chegam nos próximos PRs.</p>
      <section aria-live="polite" className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
        {state.kind === 'loading' && <p>Verificando o servidor…</p>}
        {state.kind === 'ok' && (
          <p>
            <span className="font-medium text-emerald-700">Servidor online</span>{' '}
            <span className="text-slate-500">
              ({state.health.version}, {state.health.commit})
            </span>
          </p>
        )}
        {state.kind === 'error' && (
          <p className="font-medium text-red-700" role="alert">
            Servidor indisponível: {state.message}
          </p>
        )}
      </section>
    </main>
  );
}
