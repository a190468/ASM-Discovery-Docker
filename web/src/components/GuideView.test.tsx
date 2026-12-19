import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type Guide, type GuideStep } from '../api';
import { LangProvider } from '../i18n/i18n';
import { GuideView } from './GuideView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const tx = (pt: string) => ({ pt, en: pt });
const keys: GuideStep['key'][] = ['discover', 'identify', 'ports', 'risks', 'claude', 'network_ok'];

function guide(over: Partial<Guide> = {}): Guide {
  return {
    network_id: 'net_default',
    network_name: 'Casa',
    computed_at: '2026-12-19T10:00:00Z',
    steps: keys.map((key, i) => ({
      n: i + 1,
      key,
      ok: i === 0,
      optional: i === 4,
      live: [{ color: i === 0 ? 'green' : 'orange', text: tx(i === 0 ? '12 aparelhos online' : '3 sem nome') }],
    })),
    criteria: [
      { key: 'dhcp', state: 'pending', title: tx('Comparar com DHCP: 95% ou mais'), detail: tx('ainda não feito'), action: 'comparar' },
      { key: 'passwords', state: 'confirm', title: tx('Senhas de fábrica trocadas'), detail: tx('confirme à mão'), action: 'marcar' },
      { key: 'risks', state: 'ok', title: tx('Sem riscos altos'), detail: tx('nenhum'), action: 'riscos' },
    ],
    ok_count: 1,
    done_steps: 1,
    first_pending_device_id: 'dev_tv',
    badge: '',
    valid_days: 30,
    ...over,
  };
}

function setup(g: Guide, opts: { canRun?: boolean; initialStep?: number } = {}) {
  const calls: { url: string; method: string; body?: string }[] = [];
  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    calls.push({ url, method, body: init?.body as string | undefined });
    if (url.endsWith('/guide') && method === 'GET') return json(g);
    if (url.endsWith('/guide/runs')) return json({ runs: g.last ? [g.last] : [] });
    if (url.endsWith('/guide/conclude'))
      return json({
        run: {
          id: 1,
          done_at: '2026-12-19T10:00:00Z',
          username: 'ana',
          ok_count: 1,
          total: 10,
          days_since: 0,
          valid_until: '2027-01-18T10:00:00Z',
          expired: false,
        },
        snapshot: g,
      });
    return new Response(null, { status: 204 });
  });
  const onAction = vi.fn();
  const onChanged = vi.fn();
  render(
    <LangProvider initial="pt">
      <GuideView
        api={makeApi(fetchFn as unknown as typeof fetch)}
        networkId="net_default"
        networkName="Casa"
        canRun={opts.canRun ?? true}
        username="ana"
        refreshKey={0}
        onAction={onAction}
        onChanged={onChanged}
        initialStep={opts.initialStep}
      />
    </LangProvider>,
  );
  return { calls, onAction, onChanged };
}

describe('GuideView', () => {
  it('abre na etapa salva, mostra o que o app vê e pula com motivo', async () => {
    const { calls, onChanged } = setup(guide(), { initialStep: 2 });
    const root = await screen.findByTestId('guide');
    expect(root).toHaveAttribute('data-step', '2');
    expect(screen.getByTestId('guide-live')).toHaveTextContent('3 sem nome');
    fireEvent.click(screen.getByRole('button', { name: 'Pular…' }));
    const dlg = await screen.findByRole('dialog');
    fireEvent.change(within(dlg).getByRole('textbox'), { target: { value: 'cliente não sabe os donos' } });
    fireEvent.click(within(dlg).getByRole('button', { name: 'Pular' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/guide/skip') && c.method === 'PUT')).toBe(true));
    const body = JSON.parse(calls.find((c) => c.url.endsWith('/guide/skip'))!.body!);
    expect(body).toEqual({ step: 2, reason: 'cliente não sabe os donos' });
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it('na etapa 6 cada critério tem o botão da tela que corrige', async () => {
    const { onAction } = setup(guide(), { initialStep: 6 });
    const dhcp = await screen.findByTestId('guide-crit-dhcp');
    expect(dhcp).toHaveAttribute('data-state', 'pending');
    expect(dhcp).toHaveTextContent('PENDENTE');
    fireEvent.click(within(dhcp).getByRole('button'));
    expect(onAction).toHaveBeenCalledWith('comparar');
    expect(screen.getByTestId('guide-crit-passwords')).toHaveTextContent('CONFIRMAR');
    expect(screen.getByTestId('guide-crit-risks')).toHaveAttribute('data-state', 'ok');
  });

  it('concluir com pendência exige motivo e manda técnico e cliente', async () => {
    const { calls } = setup(guide({ client_hint: 'Padaria Sol' }), { initialStep: 6 });
    fireEvent.click(await screen.findByRole('button', { name: 'Concluir verificação' }));
    const dlg = await screen.findByRole('dialog');
    const ok = within(dlg).getByRole('button', { name: 'Concluir assim' });
    expect(ok).toBeDisabled();
    expect(within(dlg).getByDisplayValue('ana')).toBeInTheDocument();
    expect(within(dlg).getByDisplayValue('Padaria Sol')).toBeInTheDocument();
    const boxes = within(dlg).getAllByRole('textbox');
    fireEvent.change(boxes[boxes.length - 1]!, { target: { value: 'DHCP sem acesso ao roteador' } });
    fireEvent.click(ok);
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/guide/conclude'))).toBe(true));
    expect(JSON.parse(calls.find((c) => c.url.endsWith('/guide/conclude'))!.body!)).toEqual({
      technician: 'ana',
      client: 'Padaria Sol',
      reason: 'DHCP sem acesso ao roteador',
    });
    expect(await screen.findByTestId('guide-done')).toHaveTextContent('Verificação concluída');
  });

  it('verificação recente abre no Rede OK; sem permissão não pula', async () => {
    const last = {
      id: 3,
      done_at: '2026-12-10T10:00:00Z',
      username: 'ana',
      ok_count: 9,
      total: 10,
      days_since: 9,
      valid_until: '2027-01-09T10:00:00Z',
      expired: false,
    };
    setup(guide({ last, badge: 'ok' }), { canRun: false, initialStep: 2 });
    expect(await screen.findByTestId('guide')).toHaveAttribute('data-step', '6');
    // 9 de 10: recente, mas com pendência, então laranja.
    expect(screen.getByTestId('guide-banner')).toHaveAttribute('data-green', 'false');
    expect(screen.getByTestId('guide-banner')).toHaveTextContent('concluída com 1 pendência');
    expect(screen.queryByRole('button', { name: 'Pular…' })).toBeNull();
  });

  it('Exportar relatório abre a pré-visualização da foto da conclusão, em PT ou EN', async () => {
    const last = {
      id: 3,
      done_at: '2026-12-10T10:00:00Z',
      username: 'ana',
      technician: 'Ana',
      ok_count: 9,
      total: 10,
      days_since: 9,
      valid_until: '2027-01-09T10:00:00Z',
      expired: false,
    };
    setup(guide({ last, badge: 'ok' }));
    fireEvent.click(await screen.findByTestId('guide-report-button'));
    const frame = await screen.findByTestId('guide-report-frame');
    expect(frame.getAttribute('src')).toBe('/api/networks/net_default/guide/runs/3/report?lang=pt');
    expect(screen.getByTestId('guide-report-download').getAttribute('href')).toContain('download=1');
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(screen.getByTestId('guide-report-frame').getAttribute('src')).toContain('lang=en');
  });

  it('sem verificação concluída o relatório fica desligado', async () => {
    setup(guide(), { initialStep: 1 });
    expect(await screen.findByTestId('guide-report-button')).toBeDisabled();
  });

  it('etapa travada diz o que falta para liberar o Próximo e o "?" explica como seguir', async () => {
    setup(guide(), { initialStep: 2 });
    const hint = await screen.findByTestId('guide-next-hint');
    expect(hint).toHaveTextContent('Para liberar o Próximo, falta: 3 sem nome.');
    expect(hint).toHaveTextContent('Pular…');
    expect(screen.queryByTestId('guide-next-help')).toBeNull();
    fireEvent.click(screen.getByTestId('guide-next-help-button'));
    expect(screen.getByTestId('guide-next-help')).toHaveTextContent('lista à esquerda');
    // Etapa 1 está ok: sem aviso.
    fireEvent.click(screen.getByTestId('guide-step-1'));
    expect(screen.queryByTestId('guide-next-hint')).toBeNull();
  });
});
