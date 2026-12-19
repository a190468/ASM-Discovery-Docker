import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type DHCPCompare } from '../api';
import { LangProvider } from '../i18n/i18n';
import { DHCPView } from './DHCPView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const result: DHCPCompare = {
  at: '2026-12-19T10:00:00Z',
  by: 'admin',
  file_name: 'roteador.txt',
  total: 28,
  matched: 26,
  never: 1,
  absent: 1,
  app_only: 1,
  percent: 93,
  ok: false,
  rows: [
    { status: 'dhcp', ip: '192.168.0.77', mac: 'aa:aa:aa:aa:aa:77' },
    { status: 'absent', device_id: 'dev_tv', ip: '192.168.0.50', name: 'TV da sala' },
    { status: 'app_only', device_id: 'dev_nas', ip: '192.168.0.5', name: 'NAS' },
    { status: 'ok', device_id: 'dev_ok', ip: '192.168.0.10', name: 'iPhone da Ana' },
  ],
};

function setup(last: DHCPCompare | null, opts: { canRun?: boolean; compare?: Response } = {}) {
  const calls: { url: string; method: string; body?: string }[] = [];
  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    calls.push({ url, method, body: init?.body as string | undefined });
    if (url.endsWith('/dhcp') && method === 'GET') return json({ last, goal: 95 });
    if (url.endsWith('/dhcp/compare')) return opts.compare ?? json({ ...result, ok: true, percent: 100, matched: 28 });
    return new Response(null, { status: 204 });
  });
  const onDevice = vi.fn();
  render(
    <LangProvider initial="pt">
      <DHCPView
        api={makeApi(fetchFn as unknown as typeof fetch)}
        networkId="net_default"
        networkName="Casa"
        canRun={opts.canRun ?? true}
        refreshKey={0}
        onDevice={onDevice}
      />
    </LangProvider>,
  );
  return { calls, onDevice };
}

describe('DHCPView', () => {
  it('mostra a cobertura abaixo da meta e os grupos com o que fazer', async () => {
    const { onDevice } = setup(result);
    const cov = await screen.findByTestId('dhcp-coverage');
    expect(cov).toHaveAttribute('data-ok', 'false');
    expect(cov).toHaveTextContent('26 de 28');
    expect(cov).toHaveTextContent('93%');
    expect(within(cov).getByText('Abaixo da meta de 95%')).toBeInTheDocument();
    expect(within(screen.getByTestId('dhcp-group-dhcp')).getByText('192.168.0.77')).toBeInTheDocument();
    expect(screen.getByTestId('dhcp-group-absent')).toHaveTextContent('Varrer agora');
    // "Vistos nos dois" começa recolhido.
    expect(screen.queryByText('iPhone da Ana')).toBeNull();
    fireEvent.click(within(screen.getByTestId('dhcp-group-ok')).getByRole('button', { name: 'Mostrar' }));
    expect(screen.getByText('iPhone da Ana')).toBeInTheDocument();
    fireEvent.doubleClick(screen.getByText('TV da sala'));
    expect(onDevice).toHaveBeenCalledWith('dev_tv');
  });

  it('colar a lista manda o texto e mostra o novo resultado', async () => {
    const { calls } = setup(null);
    expect(await screen.findByTestId('dhcp-empty')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Colar a lista' }));
    fireEvent.change(screen.getByTestId('dhcp-paste'), { target: { value: '192.168.0.10 aa:aa:aa:aa:aa:01' } });
    fireEvent.click(screen.getByRole('button', { name: 'Comparar' }));
    expect(await screen.findByText('Dentro da meta')).toBeInTheDocument();
    const post = calls.find((c) => c.url.endsWith('/dhcp/compare'))!;
    expect(JSON.parse(post.body!)).toEqual({ file_name: '', text: '192.168.0.10 aa:aa:aa:aa:aa:01' });
  });

  it('arquivo sem IP nem MAC explica o que copiar', async () => {
    setup(null, { compare: json({ error: 'no_entries' }, 422) });
    await screen.findByTestId('dhcp-empty');
    const file = new File(['nada aqui'], 'lista.txt', { type: 'text/plain' });
    fireEvent.change(screen.getByTestId('dhcp-file'), { target: { files: [file] } });
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Não encontrei nenhum IP ou MAC'));
  });

  it('sem permissão não mostra os botões de comparar', async () => {
    setup(result, { canRun: false });
    await screen.findByTestId('dhcp-coverage');
    expect(screen.queryByRole('button', { name: 'Colar a lista' })).toBeNull();
  });

  it('avisa quando a lista veio sem MAC (cruzada só pelo IP)', async () => {
    setup({ ...result, no_mac: 28 });
    expect(await screen.findByTestId('dhcp-no-mac')).toHaveTextContent('28 de 28 linhas da lista vieram sem MAC');
  });
});
