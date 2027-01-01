import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { api as makeApi, type Site } from '../api';
import { LangProvider } from '../i18n/i18n';
import { SitesDialog } from './SitesDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const site = (id: string, name: string, extra: Partial<Site> = {}): Site => ({
  id,
  name,
  contact: '',
  address: '',
  notes: '',
  archived: false,
  color: 0,
  role: 'admin',
  routers: 1,
  devices: 12,
  agents: 1,
  agents_online: 1,
  ...extra,
});

function setup(opts: { canCreate?: boolean; role?: Site['role']; lastSite?: boolean; routerExists?: boolean; imported?: boolean; badFile?: boolean; inUse?: boolean } = {}) {
  const calls: { method: string; url: string; body: string }[] = [];
  let sites = [
    site('net_default', 'Casa', { role: opts.role ?? 'admin', delete_block: 'main' }),
    site('net_b', 'Padaria', { color: 1, agents: 0, agents_online: 0 }),
  ];
  const fn = async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    const body = String(init?.body ?? '');
    calls.push({ method, url, body });
    if (url === '/api/sites' && method === 'GET') return json({ sites, can_create: opts.canCreate ?? true });
    if (url === '/api/sites/import/preview') {
      if (opts.badFile) return json({ error: 'bad_file' }, 422);
      return json({
        name: 'Loja',
        exported_at: '2026-12-25T12:00:00.000Z',
        routers: [
          { id: 'rtr_loja', subnet: '192.168.15.0/24', devices: 9 },
          { id: 'rtr_casa', subnet: '192.168.68.0/24', devices: 35 },
        ],
      });
    }
    if (url.startsWith('/api/sites/import')) {
      if (!url.includes('duplicate=1')) return json({ error: 'already_imported', id: 'net_default', name: 'Casa' }, 409);
      sites = [...sites, site('net_imp', 'Loja', { devices: 9, agents: 0, agents_online: 0 })];
      return json({ id: 'net_imp', name: 'Loja', exported_at: '2026-12-25T12:00:00.000Z', routers: 1, devices: 9, events: 30 }, 201);
    }
    if (url === '/api/sites' && method === 'POST') {
      sites = [...sites, site('net_new', JSON.parse(body).name, { routers: 0, devices: 0, agents: 0, agents_online: 0, color: 2 })];
      return json({ id: 'net_new', name: JSON.parse(body).name }, 201);
    }
    if (url.endsWith('/routers/rtr_1/delete')) {
      if (opts.inUse) return json({ error: 'router_in_use' }, 409);
      return json({ name: '192.168.0.0/24', routers: 1, devices: 12, events: 3 });
    }
    if (url.endsWith('/delete')) {
      const id = url.split('/')[3];
      const gone = sites.find((s) => s.id === id)!;
      sites = sites.filter((s) => s.id !== id);
      return json({ name: gone.name, routers: gone.routers, devices: gone.devices, events: 3 });
    }
    if (url.endsWith('/routers'))
      return json({ routers: [{ id: 'rtr_1', subnet: '192.168.0.0/24', gateway_mac: 'aa:bb:cc:00:11:22', devices: 12 }] });
    if (url.endsWith('/move') && opts.routerExists) return json({ error: 'router_exists' }, 409);
    if (url.endsWith('/move')) return json({ id: 'rtr_1', network_id: JSON.parse(body).network_id });
    if (url.endsWith('/archived')) {
      if (opts.lastSite) return json({ error: 'last_site' }, 409);
      const id = url.split('/')[3];
      sites = sites.map((s) => (s.id === id ? { ...s, archived: JSON.parse(body).archived } : s));
      return json({ id, archived: true });
    }
    if (url.startsWith('/api/sites/') && method === 'PUT') {
      const id = url.split('/')[3];
      const d = JSON.parse(body);
      sites = sites.map((s) => (s.id === id ? { ...s, ...d } : s));
      return json({ id, name: d.name });
    }
    return json({ error: 'not_found' }, 404);
  };
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

function view(api: ReturnType<typeof makeApi>, onChanged: () => void = () => undefined) {
  return render(
    <LangProvider>
      <SitesDialog api={api} currentId="net_default" onChanged={onChanged} onOpen={() => undefined} onClose={() => undefined} />
    </LangProvider>,
  );
}

/** Abre o menu (Mais, por padrão) e clica numa ação dele. */
async function menu(item: string, label = 'Mais') {
  fireEvent.click(await screen.findByRole('button', { name: label }));
  fireEvent.click(screen.getByRole('menuitem', { name: item }));
}
const rowMenu = 'Outras ações de 192.168.0.0/24';
const details = async () => fireEvent.click(await screen.findByRole('button', { name: /Dados da rede/ }));

describe('SitesDialog', () => {
  it('mostra as faixas e grava contato e notas', async () => {
    const { calls, api } = setup();
    let changed = 0;
    view(api, () => changed++);
    expect(await screen.findByText('192.168.0.0/24')).toBeTruthy();
    expect(screen.getAllByText(/Agente online/).length).toBeGreaterThan(0);
    expect(screen.queryByLabelText('Contato')).toBeNull();
    await details();
    fireEvent.change(screen.getByLabelText('Contato'), { target: { value: 'Ana (41) 9999-0000' } });
    fireEvent.change(screen.getByLabelText('Notas'), { target: { value: 'Visita de manhã' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(changed).toBe(1));
    const put = calls.find((c) => c.method === 'PUT' && c.url === '/api/sites/net_default');
    expect(JSON.parse(put!.body)).toEqual({ name: 'Casa', contact: 'Ana (41) 9999-0000', address: '', notes: 'Visita de manhã' });
  });

  it('cria uma rede nova e já a seleciona', async () => {
    const { api } = setup();
    view(api);
    fireEvent.click(await screen.findByRole('button', { name: '+ Nova rede' }));
    fireEvent.change(screen.getByLabelText('Nome da rede nova'), { target: { value: 'Clínica Vida' } });
    fireEvent.click(screen.getByRole('button', { name: 'Criar' }));
    expect(await screen.findByRole('option', { name: /Clínica Vida/, selected: true })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Clínica Vida' })).toBeTruthy();
  });

  it('exclui só com o nome digitado e avisa o App', async () => {
    const { calls, api } = setup();
    let changed = 0;
    view(api, () => changed++);
    fireEvent.click(await screen.findByRole('option', { name: /Padaria/ }));
    await screen.findByRole('heading', { name: 'Padaria' });
    await menu('Excluir rede…');
    const confirm = (await screen.findByRole('button', { name: 'Excluir para sempre' })) as HTMLButtonElement;
    expect(screen.getByText('1 roteador e 12 aparelhos')).toBeTruthy();
    const input = screen.getByLabelText(/Para confirmar, digite o nome da rede/);
    fireEvent.change(input, { target: { value: 'padaria' } });
    expect(confirm.disabled).toBe(true);
    fireEvent.submit(input);
    expect(calls.some((c) => c.url.endsWith('/delete'))).toBe(false);
    fireEvent.change(input, { target: { value: 'Padaria' } });
    fireEvent.click(confirm);
    expect((await screen.findByRole('status')).textContent).toContain('Rede excluída: Padaria (12 aparelhos)');
    expect(calls.find((c) => c.url.endsWith('/delete'))).toMatchObject({ method: 'POST', url: '/api/sites/net_b/delete', body: '{"name":"Padaria"}' });
    expect(screen.queryByRole('option', { name: /Padaria/ })).toBeNull();
    expect(changed).toBe(1);
  });

  it('explica por que a rede principal não pode ser excluída', async () => {
    const { api } = setup();
    view(api);
    await menu('Excluir rede…');
    expect(await screen.findByText(/Esta é a rede principal/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Excluir para sempre' })).toBeNull();
  });

  it('arquiva e explica quando é a única rede ativa', async () => {
    const { api } = setup({ lastSite: true });
    view(api);
    await menu('Arquivar');
    expect(await screen.findByText('Esta é a única rede ativa. Crie ou desarquive outra antes de arquivar.')).toBeTruthy();
  });

  it('quem não é admin vê os dados sem editar e não cria redes', async () => {
    const { api } = setup({ canCreate: false, role: 'technician' });
    view(api);
    await details();
    expect(screen.getByText('Só o admin da rede altera estes dados.')).toBeTruthy();
    expect((screen.getByLabelText('Contato') as HTMLInputElement).disabled).toBe(true);
    expect(screen.queryByRole('button', { name: '+ Nova rede' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Mais' })).toBeNull();
    expect(screen.queryByRole('button', { name: rowMenu })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remover esta faixa…' })).toBeNull();
  });

  it('move um roteador para outra rede em que é admin', async () => {
    const { api, calls } = setup();
    let changed = 0;
    view(api, () => changed++);
    await screen.findByText('192.168.0.0/24');
    await menu('Mover para outra rede…', rowMenu);
    expect((screen.getByLabelText('Rede de destino') as HTMLSelectElement).value).toBe('net_b');
    fireEvent.click(screen.getByRole('button', { name: 'Mover' }));
    expect(await screen.findByText('Roteador movido para Padaria.')).toBeTruthy();
    expect(calls.find((c) => c.url.endsWith('/move'))).toMatchObject({
      method: 'POST',
      url: '/api/sites/net_default/routers/rtr_1/move',
      body: JSON.stringify({ network_id: 'net_b' }),
    });
    expect(changed).toBeGreaterThan(0);
  });

  it('explica por que não move para uma rede com roteador igual', async () => {
    const { api } = setup({ routerExists: true });
    view(api);
    await screen.findByText('192.168.0.0/24');
    await menu('Mover para outra rede…', rowMenu);
    fireEvent.click(screen.getByRole('button', { name: 'Mover' }));
    expect(await screen.findByText(/já tem este mesmo roteador/)).toBeTruthy();
  });

  it('importa uma rede, avisa quando ela já está no servidor e só repete com confirmação', async () => {
    const { calls, api } = setup({ imported: true });
    view(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Importar…' }));
    const go = screen.getByRole('button', { name: 'Importar' });
    expect(go).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Arquivo da rede'), { target: { files: [new File(['x'], 'loja.asmrede')] } });
    fireEvent.click(await screen.findByLabelText(/192\.168\.68\.0/));
    fireEvent.click(screen.getByLabelText(/192\.168\.15\.0/));
    expect(go).toBeDisabled();
    expect(screen.getByText('Escolha pelo menos uma faixa.')).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/192\.168\.15\.0/));
    fireEvent.click(go);
    expect(await screen.findByRole('alert')).toHaveTextContent('Esta rede já está neste servidor, com o nome Casa');
    fireEvent.change(screen.getByLabelText('Nome da rede (opcional)'), { target: { value: 'Loja' } });
    fireEvent.click(screen.getByRole('button', { name: 'Importar mesmo assim' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Rede importada: 9 aparelhos, como estavam em ');
    expect(calls.filter((c) => c.url.startsWith('/api/sites/import')).map((c) => c.url)).toEqual([
      '/api/sites/import/preview',
      '/api/sites/import?router=rtr_loja',
      '/api/sites/import?router=rtr_loja&name=Loja&duplicate=1',
    ]);
    expect(screen.queryByRole('dialog', { name: 'Importar rede' })).toBeNull();
  });

  it('explica o arquivo que não serve', async () => {
    const { api } = setup({ badFile: true });
    view(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Importar…' }));
    fireEvent.change(screen.getByLabelText('Arquivo da rede'), { target: { files: [new File(['x'], 'lista.csv')] } });
    expect(await screen.findByRole('alert')).toHaveTextContent('O CSV não serve aqui.');
    expect(screen.getByRole('button', { name: 'Importar' })).toBeDisabled();
  });

  it('sem ser admin nem dono, não mostra exportar nem importar', async () => {
    const { api } = setup({ canCreate: false, role: 'technician' });
    view(api);
    await screen.findByText('192.168.0.0/24');
    expect(screen.queryByRole('button', { name: 'Exportar rede…' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Importar…' })).toBeNull();
  });

  it('remove só uma faixa, depois de confirmar', async () => {
    const { calls, api } = setup();
    let changed = 0;
    view(api, () => changed++);
    fireEvent.click(await screen.findByRole('button', { name: 'Remover esta faixa…' }));
    expect(screen.getByText('192.168.0.0/24 e 12 aparelhos')).toBeTruthy();
    expect(calls.some((c) => c.url.endsWith('/delete'))).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Remover para sempre' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Faixa removida: 192.168.0.0/24 (12 aparelhos).');
    expect(calls.find((c) => c.url.endsWith('/delete'))).toMatchObject({ method: 'POST', url: '/api/sites/net_default/routers/rtr_1/delete' });
    expect(changed).toBe(1);
  });

  it('explica quando o agente voltou a ver a faixa', async () => {
    const { api } = setup({ inUse: true });
    view(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Remover esta faixa…' }));
    fireEvent.click(screen.getByRole('button', { name: 'Remover para sempre' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('O agente voltou a ver esta faixa');
  });

  it('Esc fecha só o menu, e Renomear abre os dados da rede', async () => {
    const { api } = setup();
    view(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Mais' }));
    fireEvent.keyDown(screen.getByRole('menuitem', { name: 'Renomear…' }), { key: 'Escape' });
    expect(screen.queryByRole('menu')).toBeNull();
    expect(screen.getByRole('dialog', { name: 'Redes' })).toBeTruthy();
    await menu('Renomear…');
    expect((screen.getByLabelText('Nome') as HTMLInputElement).value).toBe('Casa');
  });
});
