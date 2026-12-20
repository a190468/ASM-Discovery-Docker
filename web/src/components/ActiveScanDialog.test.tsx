import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type ActiveRun, type ActiveScanState } from '../api';
import { LangProvider } from '../i18n/i18n';
import { ActiveScanDialog } from './ActiveScanDialog';

type Call = { url: string; method: string; body?: string };

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function fetcher(routes: (c: Call) => Response | undefined) {
  const calls: Call[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const c = { url: String(input), method: init?.method ?? 'GET', body: init?.body as string | undefined };
    calls.push(c);
    return routes(c) ?? new Response(null, { status: 404 });
  });
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

const ready: ActiveScanState = {
  blocker: '',
  ip: '192.168.1.20',
  agent: { agent_id: 'ag1', hostname: 'pi-cliente', connected: true, active_scan_enabled: true },
  ai_ready: true,
  can_run: true,
  run: null,
};

const done: ActiveRun = {
  id: 'r1',
  state: 'done',
  device_id: 'd1',
  device_name: 'Câmera',
  started_at: '2026-12-20T10:00:00Z',
  step: 'Scan concluído e gravado no histórico do aparelho (origem Análise).',
  checks: 3,
  max_checks: 15,
  turns: 2,
  cost_usd: 0.42,
  log: [{ at: '2026-12-20T10:00:01Z', kind: 'sent', text: 'Enviado ao Claude (verificação 1): porta 80 aberta' }],
  report: {
    summary: 'A câmera mostra a página de login sem HTTPS.',
    findings: [
      {
        title: 'Painel web sem HTTPS',
        severity: 'alta',
        evidence: 'HTTP/1.1 200 OK',
        plain_explanation: 'A senha passa aberta na rede.',
        recommendation: 'Ligue o HTTPS.',
      },
    ],
    not_verified: [],
    high: 1,
    medium: 0,
    checks: 3,
    served_model: 'claude-opus-5-5',
    cost_usd: 0.42,
    analysis_id: 7,
    saved: true,
  },
};

function show(api: ReturnType<typeof makeApi>, onOpenSettings = vi.fn()) {
  return render(
    <LangProvider initial="pt">
      <ActiveScanDialog api={api} deviceId="d1" deviceName="Câmera" liveKey={0} onClose={() => undefined} onOpenSettings={onOpenSettings} />
    </LangProvider>,
  );
}

describe('ActiveScanDialog', () => {
  it('só libera o executar depois da declaração e manda authorized', async () => {
    const { api, calls } = fetcher((c) => {
      if (c.method === 'GET') return json(ready);
      if (c.method === 'POST' && c.url.endsWith('/active-scan')) return json({ ...done, state: 'running', report: undefined });
      return undefined;
    });
    show(api);
    const run = await screen.findByRole('button', { name: 'Entendi, executar' });
    expect(run).toBeDisabled();
    expect(screen.getByText(/pi-cliente/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox'));
    expect(run).toBeEnabled();
    fireEvent.click(run);
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true));
    const post = calls.find((c) => c.method === 'POST')!;
    expect(JSON.parse(post.body!)).toEqual({ lang: 'pt', authorized: true });
  });

  it('com o kill-switch desligado explica como ligar e não deixa marcar', async () => {
    const { api } = fetcher(() =>
      json({
        ...ready,
        blocker: 'kill_switch',
        can_run: false,
        agent: { ...ready.agent!, active_scan_enabled: false },
      }),
    );
    show(api);
    expect(await screen.findByText(/policy\.yaml/)).toBeInTheDocument();
    expect(screen.getByRole('checkbox')).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Entendi, executar' })).toBeDisabled();
  });

  it('sem chave da IA oferece abrir os Ajustes', async () => {
    const { api } = fetcher(() => json({ ...ready, blocker: 'ai_off', ai_ready: false, can_run: false }));
    const onOpen = vi.fn();
    show(api, onOpen);
    expect(await screen.findByText(/Ligue a análise com Claude/)).toBeInTheDocument();
    const buttons = screen.getAllByRole('button').filter((b) => /Ajustes/.test(b.textContent ?? ''));
    expect(buttons.length).toBe(1);
    fireEvent.click(buttons[0]!);
    expect(onOpen).toHaveBeenCalled();
  });

  it('mostra o resultado e a evidência ao clicar na linha', async () => {
    const { api } = fetcher(() => json({ ...ready, run: done }));
    show(api);
    expect(await screen.findByText('Painel web sem HTTPS')).toBeInTheDocument();
    expect(screen.getByText('A câmera mostra a página de login sem HTTPS.')).toBeInTheDocument();
    expect(screen.queryByText('HTTP/1.1 200 OK')).not.toBeInTheDocument();
    fireEvent.click(screen.getByText('Painel web sem HTTPS'));
    expect(screen.getByText(/HTTP\/1\.1 200 OK/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Parar' })).not.toBeInTheDocument();
  });

  it('durante o scan mostra Parar e chama a rota de parar', async () => {
    const { api, calls } = fetcher((c) => {
      if (c.method === 'GET') return json({ ...ready, run: { ...done, state: 'running', report: undefined } });
      if (c.url.endsWith('/stop')) return new Response(null, { status: 204 });
      return undefined;
    });
    show(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Parar' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/active-scan/stop'))).toBe(true));
  });
});
