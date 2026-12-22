import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type Isolation } from '../api';
import { LangProvider } from '../i18n/i18n';
import { GuestView } from './GuestView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const at = '2026-12-18T10:00:00Z';

const leaking: Isolation = {
  main_subnet: '192.168.0.0/24',
  targets: 3,
  running: false,
  guest_name: 'Casa_Visitas',
  detect: {
    at,
    agent_id: 'agt_1',
    interface: 'wlan1',
    guest_ip: '192.168.60.23',
    guest_subnet: '192.168.60.0/24',
    guest_gateway_ip: '192.168.60.1',
    state: 'other',
  },
  last: {
    id: 1,
    test_id: 'iso_1',
    guest_name: 'Casa_Visitas',
    interface: 'wlan1',
    guest_subnet: '192.168.60.0/24',
    started_at: at,
    finished_at: at,
    result: 'leaks',
    tested: 3,
    reachable: 2,
    same_subnet: false,
    rows: [
      { ip: '192.168.0.1', router: true, ping: true, open: [80], tested: [80, 443], verdict: 'yes' },
      { ip: '192.168.0.50', device_id: 'dev_imp', ping: false, open: [9100], tested: [9100], verdict: 'yes' },
      { ip: '192.168.0.60', device_id: 'dev_tv', ping: false, open: [], tested: [8008], verdict: 'no' },
    ],
  },
};

function setup(data: Isolation, canRun = true) {
  const calls: { url: string; method: string; body?: string }[] = [];
  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    calls.push({ url, method, body: init?.body as string | undefined });
    if (url.endsWith('/isolation') && method === 'GET') return json(data);
    if (url.endsWith('/isolation/test')) return json({ test_id: 'iso_2' }, 202);
    return new Response(null, { status: 204 });
  });
  const onBusy = vi.fn();
  render(
    <LangProvider initial="pt">
      <GuestView
        api={makeApi(fetchFn as unknown as typeof fetch)}
        networkId="net_default"
        networkName="Casa"
        devices={[]}
        canRun={canRun}
        refreshKey={0}
        busy={false}
        onBusy={onBusy}
      />
    </LangProvider>,
  );
  return { calls, onBusy };
}

describe('GuestView', () => {
  it('mostra o vazamento, a matriz e manda o teste com o nome da rede', async () => {
    const { calls, onBusy } = setup(leaking);
    const verdict = await screen.findByTestId('guest-verdict');
    expect(verdict).toHaveAttribute('data-result', 'leaks');
    expect(verdict).toHaveTextContent('2');
    expect(screen.getByTestId('guest-state')).toHaveAttribute('data-state', 'other');

    fireEvent.click(screen.getByRole('button', { name: 'Ver detalhes' }));
    const matrix = screen.getByTestId('guest-matrix');
    expect(within(matrix).getByText('Roteador principal')).toBeInTheDocument();
    expect(within(matrix).getAllByText('respondeu')).toHaveLength(2);
    expect(within(matrix).getByText('bloqueado')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Testar de novo' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/isolation/test'))).toBe(true));
    expect(JSON.parse(calls.find((c) => c.url.endsWith('/isolation/test'))!.body!)).toEqual({
      guest_name: 'Casa_Visitas',
      detect_only: false,
    });
    expect(onBusy).toHaveBeenCalledWith(true);

    fireEvent.click(screen.getByTestId('guest-help-button'));
    expect(screen.getByTestId('guest-help')).toBeInTheDocument();
  });

  const deco = (ssid?: string): Isolation => ({
    targets: 3,
    running: false,
    detect: { at, agent_id: 'agt_1', interface: 'wlo1', guest_ip: '192.168.68.129', guest_subnet: '192.168.68.0/24', ssid, state: 'main' },
  });
  const typeName = async (name: string) => fireEvent.change(await screen.findByRole('textbox'), { target: { value: name } });

  it('mesma faixa e mesmo roteador: mostra o Wi-Fi da placa e só libera o teste com o nome certo', async () => {
    const { calls } = setup(deco('napster_Guest'));
    expect(await screen.findByText('Mesma faixa e mesmo roteador da rede principal')).toBeInTheDocument();
    expect(screen.getByTestId('guest-state')).toHaveTextContent('napster_Guest');
    expect(screen.getByRole('button', { name: 'Testar mesmo assim' })).toBeDisabled();
    await typeName('NAPSTER_guest ');
    fireEvent.click(screen.getByRole('button', { name: 'Testar mesmo assim' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/isolation/test'))).toBe(true));
  });

  it('placa em outro Wi-Fi: avisa e não deixa testar', async () => {
    setup(deco('napster'));
    await typeName('napster_Guest');
    expect(screen.getByText('A placa não está no Wi-Fi de visitantes')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Testar mesmo assim' })).toBeDisabled();
  });

  it('sem conseguir ler o Wi-Fi, vale o nome digitado, com aviso', async () => {
    setup(deco());
    await typeName('napster_Guest');
    expect(screen.getByTestId('guest-state')).toHaveTextContent('Não consegui ler em qual Wi-Fi');
    expect(screen.getByRole('button', { name: 'Testar mesmo assim' })).toBeEnabled();
  });

  it('a matriz mostra quem só respondeu ao ARP', async () => {
    const rows = [{ ip: '192.168.0.60', ping: false, arp: true, verdict: 'yes' as const }];
    setup({ ...leaking, last: { ...leaking.last!, rows, same_subnet: true } });
    fireEvent.click(await screen.findByRole('button', { name: 'Ver detalhes' }));
    expect(screen.getByTestId('guest-matrix')).toHaveTextContent('ARP ✕');
  });

  it('sem interface configurada e sem permissão não mostra o botão de testar', async () => {
    setup({ targets: 0, running: false, detect: { at, agent_id: 'agt_1', error: 'no_guest_interface', state: 'none' } }, false);
    expect(await screen.findByText('O agente não tem interface de visitantes configurada')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Testar/ })).toBeNull();
  });
});
