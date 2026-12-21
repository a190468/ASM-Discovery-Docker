import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { api as makeApi, type Site, type SiteRouter } from '../api';
import { LangProvider } from '../i18n/i18n';
import { NewRouterBanner, NewRouterDialog } from './NewRouterDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const oldR: SiteRouter = { id: 'rtr_old', nickname: 'Loja', subnet: '192.168.0.0/24', gateway_mac: '00:11:22:33:44:55', devices: 20, created_at: 'x' };
const newR: SiteRouter = {
  id: 'rtr_new',
  subnet: '192.168.0.0/24',
  gateway_mac: '66:77:88:99:aa:bb',
  vendor: 'TP-Link',
  devices: 3,
  pending: true,
  created_at: 'y',
  scopes: [{ agent_id: 'agt_1', hostname: 'raspberry', interface: 'eth0.20', vlan_id: 20 }],
};
const dest = { id: 'net_b', name: 'Padaria' } as Site;

function setup(fail: false | 'internal' | 'router_exists' = false) {
  const calls: { method: string; url: string; body: string }[] = [];
  const fn = async (url: string, init?: RequestInit) => {
    calls.push({ method: init?.method ?? 'GET', url, body: String(init?.body ?? '') });
    if (fail) return json({ error: fail }, fail === 'internal' ? 500 : 409);
    if (url.endsWith('/replace')) return json({ id: 'rtr_old', merged: 2, moved: 1 });
    return json({ id: 'rtr_new' });
  };
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

function view(api: ReturnType<typeof makeApi>, onDone: (m: string) => void, sites: Site[] = [dest]) {
  return render(
    <LangProvider>
      <NewRouterDialog api={api} networkId="net_default" router={newR} routers={[oldR, newR]} sites={sites} onDone={onDone} onClose={() => undefined} />
    </LangProvider>,
  );
}

describe('NewRouterDialog', () => {
  it('mostra o roteador e confirma como um a mais', async () => {
    const { api, calls } = setup();
    let done = '';
    view(api, (m) => (done = m));
    expect(screen.getByText(/66:77:88:99:aa:bb \(TP-Link\)/)).toBeTruthy();
    expect(screen.getByText('Visto por raspberry em eth0.20 (VLAN 20)')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(done).toMatch(/um a mais/));
    expect(calls[0]).toMatchObject({ method: 'POST', url: '/api/sites/net_default/routers/rtr_new/confirm' });
  });

  it('substituiu outro: manda o roteador antigo escolhido', async () => {
    const { api, calls } = setup();
    let done = '';
    view(api, (m) => (done = m));
    fireEvent.click(screen.getByLabelText(/Substituiu um roteador/));
    expect((screen.getByLabelText('Roteador antigo') as HTMLSelectElement).value).toBe('rtr_old');
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(done).toMatch(/2 aparelho/));
    expect(calls[0]).toMatchObject({ url: '/api/sites/net_default/routers/rtr_new/replace', body: JSON.stringify({ old_router_id: 'rtr_old' }) });
  });

  it('é de outro local: move; sem destino a opção fica desligada', async () => {
    const { api, calls } = setup();
    let done = '';
    const r = view(api, (m) => (done = m));
    fireEvent.click(screen.getByLabelText(/É de outro local/));
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(done).toMatch(/Padaria/));
    expect(calls[0]).toMatchObject({ url: '/api/sites/net_default/routers/rtr_new/move', body: JSON.stringify({ network_id: 'net_b' }) });
    r.unmount();
    view(api, () => undefined, []);
    expect((screen.getByLabelText(/É de outro local/) as HTMLInputElement).disabled).toBe(true);
  });

  it('erro mantém o diálogo aberto com aviso', async () => {
    const { api } = setup('internal');
    view(api, () => undefined);
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar' }));
    expect(await screen.findByText(/Não consegui gravar/)).toBeTruthy();
  });

  it('é de outro local que já tem um roteador igual: explica', async () => {
    const { api } = setup('router_exists');
    view(api, () => undefined);
    fireEvent.click(screen.getByLabelText(/outro local/));
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar' }));
    expect(await screen.findByText(/já tem um roteador com esta identificação/)).toBeTruthy();
  });
});

describe('NewRouterBanner', () => {
  it('só o admin vê Responder', () => {
    const { rerender } = render(
      <LangProvider>
        <NewRouterBanner router={newR} more={0} canAnswer onAnswer={() => undefined} />
      </LangProvider>,
    );
    expect(screen.getByRole('button', { name: 'Responder…' })).toBeTruthy();
    rerender(
      <LangProvider>
        <NewRouterBanner router={newR} more={1} canAnswer={false} onAnswer={() => undefined} />
      </LangProvider>,
    );
    expect(screen.queryByRole('button', { name: 'Responder…' })).toBeNull();
    expect(screen.getByText(/O admin do local/)).toBeTruthy();
  });
});
