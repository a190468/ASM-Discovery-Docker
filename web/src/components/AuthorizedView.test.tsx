import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type Approvals } from '../api';
import { LangProvider } from '../i18n/i18n';
import { device } from '../test/fixtures';
import { AuthorizedView } from './AuthorizedView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const now = new Date().toISOString();
const old = new Date(Date.now() - 10 * 24 * 3600 * 1000).toISOString();

const devices = [
  device({ id: 'tv', ip: '192.168.0.20', name: 'TV da sala', type: 'TV', owner: 'Ana' }),
  device({ id: 'novo', ip: '192.168.0.40', mac: '02:00:00:00:00:41', private_mac: true, type: 'Computador', first_seen_at: now }),
  device({ id: 'antigo', ip: '192.168.0.40', mac: '02:00:00:00:00:40', private_mac: true, name: 'Notebook da Ana', state: 'absent', last_seen_at: old }),
  device({ id: 'intruso', ip: '192.168.0.66', mac: 'aa:00:00:00:00:66' }),
];

const approvals: Approvals = {
  baseline: { approved_at: old, approved_by: 'Cliente', technician: 'Téc', note: '', device_count: 2 },
  counts: { authorized: 2, pending: 1, unrecognized: 1, absent: 1 },
  devices: [
    { device_id: 'tv', status: 'authorized', decided_at: old, decided_by: 'Cliente', note: '' },
    { device_id: 'antigo', status: 'authorized', decided_at: old, decided_by: 'Cliente', note: '' },
    { device_id: 'novo', status: 'pending', decided_at: now, decided_by: '', note: '', flagged_at: now },
    { device_id: 'intruso', status: 'unrecognized', decided_at: now, decided_by: 'Bia', note: '' },
  ],
  merges: [{ old_id: 'antigo', new_id: 'novo', score: 6, why: ['hostname', 'type', 'ip'], confidence: 'high' }],
};

function setup(canApprove = true) {
  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith('/approvals') && (!init || init.method === 'GET')) return json(approvals);
    return new Response(null, { status: 204 });
  });
  const onChanged = vi.fn();
  render(
    <LangProvider initial="pt">
      <AuthorizedView
        api={makeApi(fetchFn as unknown as typeof fetch)}
        networkId="net_default"
        networkName="Casa"
        devices={devices}
        canApprove={canApprove}
        refreshKey={0}
        onChanged={onChanged}
      />
    </LangProvider>,
  );
  return { fetchFn, onChanged };
}

function bodyOf(fetchFn: ReturnType<typeof vi.fn>, path: string): unknown {
  const call = fetchFn.mock.calls.find(([u, i]) => String(u) === path && (i as RequestInit | undefined)?.method === 'POST');
  return call ? JSON.parse(String((call[1] as RequestInit).body)) : undefined;
}

describe('AuthorizedView', () => {
  it('mostra contagens, seções e a sugestão de mesclagem', async () => {
    setup();
    expect(await screen.findByText('Aparelhos autorizados')).toBeInTheDocument();
    expect(screen.getByRole('article', { name: 'NOVOS' })).toHaveTextContent('2');
    expect(screen.getByRole('article', { name: 'NOVOS' })).toHaveTextContent('1 não reconhecido');
    expect(screen.getByRole('region', { name: 'NOVOS DESDE A APROVAÇÃO' })).toHaveTextContent('Pode ser "Notebook da Ana" · mesclar?');
    expect(screen.getByRole('region', { name: 'NÃO RECONHECIDOS' })).toHaveTextContent('192.168.0.66');
    expect(screen.getByRole('region', { name: 'AUSENTES HÁ 7 DIAS OU MAIS' })).toHaveTextContent('Notebook da Ana');
    expect(screen.getByTestId('merge')).toHaveTextContent('Bate: hostname, tipo, IP · confiança alta');
    expect(screen.getByRole('button', { name: 'Nova aprovação…' })).toBeInTheDocument();
  });

  it('autorizar exige nome e responsável e manda os campos', async () => {
    const { fetchFn, onChanged } = setup();
    const novos = await screen.findByRole('region', { name: 'NOVOS DESDE A APROVAÇÃO' });
    fireEvent.click(within(novos).getByRole('button', { name: 'Autorizar' }));
    const dlg = screen.getByRole('dialog');
    const ok = within(dlg).getByRole('button', { name: 'Autorizar' });
    expect(ok).toBeDisabled();
    fireEvent.change(within(dlg).getByLabelText('Nome'), { target: { value: 'Notebook novo' } });
    fireEvent.change(within(dlg).getByLabelText('Responsável'), { target: { value: 'Ana' } });
    fireEvent.click(ok);
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(bodyOf(fetchFn, '/api/devices/novo/approval')).toEqual({
      status: 'authorized', name: 'Notebook novo', owner: 'Ana', decided_by: 'Ana', note: '',
    });
  });

  it('mescla o novo no antigo e recusa a sugestão', async () => {
    const { fetchFn } = setup();
    const card = await screen.findByTestId('merge');
    fireEvent.click(within(card).getByRole('button', { name: 'Mesclar' }));
    const dlg = screen.getByRole('dialog');
    expect(dlg).toHaveTextContent('192.168.0.40 · 02:00:00:00:00:41');
    fireEvent.click(within(dlg).getByRole('button', { name: 'Mesclar' }));
    await vi.waitFor(() => expect(bodyOf(fetchFn, '/api/networks/net_default/merges')).toEqual({ from: 'novo', to: 'antigo', why: ['hostname', 'type', 'ip'] }));
    fireEvent.click(within(screen.getByTestId('merge')).getByRole('button', { name: 'São diferentes' }));
    await vi.waitFor(() => expect(bodyOf(fetchFn, '/api/networks/net_default/merge-rejects')).toEqual({ a: 'antigo', b: 'novo' }));
  });

  it('explica a sugestão de duas placas da mesma máquina e junta', async () => {
    const saved = approvals.merges;
    approvals.merges = [{ old_id: 'tv', new_id: 'intruso', score: 5, why: ['cards'], confidence: 'high' }];
    try {
      const { fetchFn } = setup();
      const card = await screen.findByTestId('card-merge');
      expect(card).toHaveTextContent('192.168.0.20');
      expect(card).toHaveTextContent('192.168.0.66');
      expect(card).toHaveTextContent('O que fazer: confira na máquina');
      expect(screen.queryByTestId('merge')).not.toBeInTheDocument();
      fireEvent.click(within(card).getByRole('button', { name: 'Juntar' }));
      const dlg = screen.getByRole('dialog');
      expect(dlg).toHaveTextContent('com os IPs 192.168.0.20 e 192.168.0.66');
      expect(dlg).toHaveTextContent('Não dá para separar depois');
      fireEvent.click(within(dlg).getByRole('button', { name: 'Juntar' }));
      await vi.waitFor(() => expect(bodyOf(fetchFn, '/api/networks/net_default/merges')).toEqual({ from: 'intruso', to: 'tv', why: ['cards'] }));
    } finally {
      approvals.merges = saved;
    }
  });

  it('sem o papel de admin, só mostra a lista', async () => {
    setup(false);
    await screen.findByText('Aparelhos autorizados');
    expect(screen.queryByRole('button', { name: 'Autorizar' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Nova aprovação…' })).not.toBeInTheDocument();
  });
});
