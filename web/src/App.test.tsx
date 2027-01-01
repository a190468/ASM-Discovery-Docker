import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Device, Me, ScanAuth, Summary } from './api';
import { App } from './App';
import { device } from './test/fixtures';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const meDefault: Me = {
  user: { id: 'usr_1', username: 'andre', is_owner: true },
  networks: [{ id: 'net_default', name: 'Rede padrão', role: 'admin', can: ['network.view', 'scan.run', 'network.manage'] }],
};

const devices: Device[] = [
  device({
    id: 'd1',
    ip: '192.168.0.1',
    name: 'Roteador Sala',
    type: 'Roteador',
    is_gateway: true,
    rtt_ms: 0.8,
    ports_checked_at: 'x',
    ports: [
      { port: 80, proto: 'tcp' },
      { port: 53, proto: 'udp' },
    ],
  }),
  device({ id: 'd2', ip: '192.168.0.10', type: 'Celular', private_mac: true }),
  device({ id: 'd3', ip: '192.168.0.40', name: 'Echo', type: 'Dispositivo IoT', state: 'absent' }),
];

const summary: Summary = {
  scans: [
    { observed_at: 'a', online: 3, total: 3, types: 2, open_ports: 1, avg_rtt_ms: 2, rtt_count: 1 },
    { observed_at: 'b', online: 2, total: 3, types: 2, open_ports: 2, avg_rtt_ms: 3, rtt_count: 1 },
  ],
  types: [
    { type: 'Roteador', count: 1 },
    { type: 'Celular', count: 1 },
  ],
};

/** Servidor falso: 401 até o login dar certo. */
function server(opts: { needsAdmin?: boolean; logged?: boolean; me?: Me; here?: string; slow?: Promise<void>; noAgent?: boolean; scanAuth?: ScanAuth[] } = {}) {
  const me = opts.me ?? meDefault;
  let logged = !!opts.logged;
  let readAll = false;
  let autoScan = true;
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === '/api/me') return logged ? json(me) : json({ error: 'unauthenticated' }, 401);
    if (url === '/api/auth/setup') return json({ needs_admin: !!opts.needsAdmin });
    if (url === '/api/auth/login') {
      const body = JSON.parse(String(init?.body)) as { password: string };
      if (body.password !== 'senha-certa-123') return json({ error: 'invalid_credentials' }, 401);
      logged = true;
      return json(me);
    }
    if (url === '/api/sites') {
      const sites = me.networks.map((n, i) => ({ ...n, contact: '', address: '', notes: '', archived: false, color: i, routers: 1, devices: 1, agents: 0, agents_online: 0, agent_here: n.id === opts.here }));
      return json({ sites, can_create: true });
    }
    if (opts.slow && url === '/api/networks/net_tata/devices') {
      await opts.slow;
      return json({ devices: [device({ id: 'dt', ip: '10.0.0.9', name: 'Só da Tata', type: 'Roteador' })] });
    }
    if (url.endsWith('/devices')) return json({ devices });
    if (url.endsWith('/summary')) return json(summary);
    if (url.endsWith('/agents') && opts.noAgent) return json({ agents: [] });
    if (url.endsWith('/agents')) return json({ agents: [{ id: 'agt_1', status: 'online', connected: true, buffered: 0 }] });
    if (opts.scanAuth && url.endsWith('/scan-auth')) return json({ networks: opts.scanAuth });
    if (url.endsWith('/scan')) return json({ error: 'no_agent' }, 409);
    if (url === '/api/me/prefs') return json({ prefs: {} });
    if (url === '/api/networks/net_default' && init?.method === 'PUT') {
      const { name } = JSON.parse(String(init.body)) as { name: string };
      return json({ id: 'net_default', name });
    }
    if (url.endsWith('/auto-scan')) {
      if (init?.method === 'PUT') autoScan = (JSON.parse(String(init.body)) as { enabled: boolean }).enabled;
      return json({ enabled: autoScan });
    }
    if (url.includes('/events/read')) {
      readAll = true;
      return new Response(null, { status: 204 });
    }
    if (url.includes('/events?')) {
      const at = new Date().toISOString();
      const lines = [
        { at, kind: 'new', text: 'Apareceu na rede pela primeira vez', unread: !readAll },
        { at, kind: 'ports_opened', text: 'Porta(s) aberta(s): 22', unread: !readAll },
      ];
      return json({
        groups: [{ device_id: 'dev_tv', name: 'TV da Sala', ip: '192.168.1.20', mac: '', absent: false, unread: readAll ? 0 : 2, lines }],
        unread: readAll ? 0 : 2,
        read_until: at,
        newest: at,
      });
    }
    return json({ error: 'not_found' }, 404);
  });
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

describe('App', () => {
  it('a estrela grava o favorito e volta atrás se o servidor recusar', async () => {
    const base = server({ logged: true });
    let favorite = false;
    let fail = false;
    const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === '/api/devices/d1' && init?.method === 'PUT') {
        if (fail) return json({ error: 'internal' }, 500);
        favorite = (JSON.parse(String(init.body)) as { favorite: boolean }).favorite;
        return json({ changed: 1 });
      }
      if (url.endsWith('/devices')) return json({ devices: devices.map((d) => (d.id === 'd1' ? { ...d, favorite } : d)) });
      return base(input, init);
    });
    render(<App fetchFn={fetchFn} />);
    const star = () => screen.getByRole('button', { name: 'Favorito: Roteador Sala' });
    await waitFor(() => expect(star()).toHaveAttribute('aria-pressed', 'false'));
    fireEvent.click(star());
    await waitFor(() => expect(star()).toHaveAttribute('aria-pressed', 'true'));
    expect(favorite).toBe(true);

    fail = true;
    fireEvent.click(star());
    expect(await screen.findByText('Não consegui mudar o favorito. Tente de novo.')).toBeInTheDocument();
    expect(star()).toHaveAttribute('aria-pressed', 'true');
  });

  it('mostra o primeiro acesso quando não há administrador', async () => {
    render(<App fetchFn={server({ needsAdmin: true })} />);
    expect(await screen.findByText('Primeiro acesso')).toBeInTheDocument();
    expect(screen.getByText('scripts/primeiro-acesso.sh')).toBeInTheDocument();
  });

  it('recusa senha errada e entra com a certa, mostrando a lista agrupada', async () => {
    render(<App fetchFn={server()} />);
    fireEvent.change(await screen.findByLabelText('Usuário'), { target: { value: 'andre' } });
    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'errada' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Usuário ou senha incorretos.');

    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'senha-certa-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));

    const rede = await screen.findByRole('region', { name: 'Rede' });
    expect(within(rede).getByText('Roteador Sala')).toBeInTheDocument();
    expect(within(rede).getByText('GATEWAY')).toBeInTheDocument();
    expect(within(rede).getByText('53/udp')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Celulares e tablets' })).toHaveTextContent('Celular · MAC privado');
    // Ausentes começa recolhido.
    const fora = screen.getByRole('region', { name: 'Ausentes e só no roteador' });
    expect(within(fora).queryByText('Echo')).not.toBeInTheDocument();
    // Cartões.
    expect(screen.getByRole('article', { name: 'Aparelhos online' })).toHaveTextContent('2 / 3');
    expect(screen.getByRole('article', { name: 'Aparelhos online' })).toHaveTextContent('1 ausente');
  });

  it('filtra, busca e troca o idioma sem recarregar', async () => {
    render(<App fetchFn={server()} />);
    fireEvent.change(await screen.findByLabelText('Usuário'), { target: { value: 'andre' } });
    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'senha-certa-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));
    await screen.findByRole('region', { name: 'Rede' });

    fireEvent.click(screen.getByRole('button', { name: /^Offline/ }));
    expect(screen.queryByRole('region', { name: 'Rede' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Offline/ })).toHaveTextContent('Offline 1');

    fireEvent.click(screen.getByRole('button', { name: /^Todos/ }));
    fireEvent.change(screen.getByPlaceholderText('Buscar nome, tipo, IP…'), { target: { value: 'sala' } });
    expect(screen.getByRole('button', { name: /^Todos/ })).toHaveTextContent('Todos 1');

    fireEvent.click(screen.getByRole('button', { name: 'Idioma: Português' }));
    expect(screen.getByRole('button', { name: 'Scan now' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Network' })).toBeInTheDocument();
  });

  it('rede nova: a pergunta abre sozinha uma vez e depois fica só a faixa', async () => {
    const me: Me = { ...meDefault, networks: [{ ...meDefault.networks[0]!, can: ['network.view', 'scan.run', 'scan.authorize'] }] };
    const pending: ScanAuth = { key: 'k', status: 'pending', subnet: '192.168.50.0/24', ai_allowed: null, here: true };
    render(<App fetchFn={server({ logged: true, me, scanAuth: [pending] })} />);
    const ask = await screen.findByRole('dialog', { name: 'Você tem autorização para varrer esta rede?' });
    fireEvent.click(within(ask).getByRole('button', { name: 'Responder depois' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Responder…' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('192.168.50.0/24');
  });

  it('avisa quando não há agente para varrer', async () => {
    render(<App fetchFn={server()} />);
    fireEvent.change(await screen.findByLabelText('Usuário'), { target: { value: 'andre' } });
    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'senha-certa-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Varrer agora' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Nenhum agente conectado nesta rede.');
  });

  it('mostra os eventos não lidos no sino e marca tudo como lido', async () => {
    render(<App fetchFn={server()} />);
    fireEvent.change(await screen.findByLabelText('Usuário'), { target: { value: 'andre' } });
    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'senha-certa-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(await screen.findByTestId('event-count')).toHaveTextContent('2');
    fireEvent.click(screen.getByTestId('topbar-eventos'));
    const panel = await screen.findByRole('dialog', { name: 'Eventos' });
    expect(within(panel).getByText('TV da Sala')).toBeInTheDocument();
    expect(within(panel).getByText('2 novos')).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Marcar tudo como lido' }));
    await waitFor(() => expect(screen.queryByTestId('event-count')).not.toBeInTheDocument());
  });

  it('desliga a repetição a cada 10 min e mostra "Pausado" no cartão', async () => {
    const fetchFn = server();
    render(<App fetchFn={fetchFn} />);
    fireEvent.change(await screen.findByLabelText('Usuário'), { target: { value: 'andre' } });
    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'senha-certa-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));
    const sw = await screen.findByRole('switch');
    await waitFor(() => expect(sw).toHaveAttribute('aria-checked', 'true'));
    expect(sw).toHaveTextContent('Repetir a cada 10 min');
    fireEvent.click(sw);
    await waitFor(() => expect(sw).toHaveTextContent('Repetição desligada'));
    expect(screen.getByTestId('agent-card-title')).toHaveTextContent('Pausado');
    expect(fetchFn).toHaveBeenCalledWith('/api/networks/net_default/auto-scan', expect.objectContaining({ method: 'PUT' }));
  });

  it('renomeia a rede pelo menu do seletor', async () => {
    render(<App fetchFn={server()} />);
    fireEvent.change(await screen.findByLabelText('Usuário'), { target: { value: 'andre' } });
    fireEvent.change(screen.getByLabelText('Senha'), { target: { value: 'senha-certa-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Rede: Rede padrão' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Renomear esta rede…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Renomear rede' });
    fireEvent.change(within(dialog).getByLabelText('Nome da rede'), { target: { value: 'Casa Curitiba' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Salvar' }));
    expect(await screen.findByRole('button', { name: 'Rede: Casa Curitiba' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'Renomear rede' })).not.toBeInTheDocument();
  });

  const role = { role: 'admin' as const, can: meDefault.networks[0]!.can };
  const twoNetworks: Me = {
    ...meDefault,
    networks: [
      { id: 'net_tata', name: 'Rede Tata', ...role },
      { id: 'net_casa', name: 'Rede a190468', ...role },
    ],
  };

  it('abre na última rede escolhida, sem carregar a primeira da lista antes', async () => {
    const fetchFn = server({ logged: true, me: { ...twoNetworks, last_network: 'net_casa' } });
    render(<App fetchFn={fetchFn} />);
    expect(await screen.findByRole('button', { name: 'Rede: Rede a190468' })).toBeInTheDocument();
    expect(fetchFn.mock.calls.some(([url]) => String(url).includes('/net_tata/'))).toBe(false);
  });

  it('abre a primeira rede se a última escolhida não está mais na lista', async () => {
    render(<App fetchFn={server({ logged: true, me: { ...twoNetworks, last_network: 'net_sumiu' } })} />);
    expect(await screen.findByRole('button', { name: 'Rede: Rede Tata' })).toBeInTheDocument();
  });

  it('trocar de rede no seletor grava a escolha', async () => {
    const fetchFn = server({ logged: true, me: twoNetworks });
    render(<App fetchFn={fetchFn} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Rede: Rede Tata' }));
    fireEvent.click(screen.getByRole('menuitemradio', { name: 'Rede a190468' }));
    expect(await screen.findByRole('button', { name: 'Rede: Rede a190468' })).toBeInTheDocument();
    expect(fetchFn).toHaveBeenCalledWith(
      '/api/me/prefs',
      expect.objectContaining({ method: 'PUT', body: JSON.stringify({ key: 'ui.network', value: 'net_casa' }) }),
    );
  });

  const saved = (fetchFn: ReturnType<typeof server>) =>
    fetchFn.mock.calls.filter(([url, init]) => url === '/api/me/prefs' && init?.method === 'PUT').map(([, init]) => (JSON.parse(String(init!.body)) as { value: string }).value);

  it('pergunta se quer mudar para a rede em que o agente está, e muda', async () => {
    const fetchFn = server({ logged: true, me: { ...twoNetworks, last_network: 'net_tata' }, here: 'net_casa' });
    render(<App fetchFn={fetchFn} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Mudar de rede' }));
    expect(await screen.findByRole('button', { name: 'Rede: Rede a190468' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(saved(fetchFn)).toEqual(['net_casa']);
  });

  it('se a resposta é não, guarda a rede que estava vendo e não pergunta ao recarregar', async () => {
    const opts = { logged: true, me: twoNetworks, here: 'net_casa' };
    const fetchFn = server(opts);
    const first = render(<App fetchFn={fetchFn} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Continuar nesta' }));
    expect(screen.getByRole('button', { name: 'Rede: Rede Tata' })).toBeInTheDocument();
    expect(saved(fetchFn)).toEqual(['net_tata']);
    first.unmount();

    render(<App fetchFn={server(opts)} />);
    await screen.findByRole('region', { name: 'Rede' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('não pergunta quando já está na rede do agente', async () => {
    render(<App fetchFn={server({ logged: true, me: twoNetworks, here: 'net_tata' })} />);
    await screen.findByRole('region', { name: 'Rede' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('resposta atrasada de uma rede não aparece na outra', async () => {
    let release = () => {};
    const slow = new Promise<void>((r) => (release = r));
    render(<App fetchFn={server({ logged: true, me: twoNetworks, slow })} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Rede: Rede Tata' }));
    fireEvent.click(screen.getByRole('menuitemradio', { name: 'Rede a190468' }));
    expect(await screen.findByText('Roteador Sala')).toBeInTheDocument();
    release();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText('Só da Tata')).not.toBeInTheDocument();
    expect(screen.getByText('Roteador Sala')).toBeInTheDocument();
  });

  it('rede sem agente é só consulta: avisa e não deixa varrer', async () => {
    render(<App fetchFn={server({ logged: true, noAgent: true })} />);
    expect(await screen.findByText('Rede só para consulta')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Só consulta' })).toBeDisabled();
    expect(screen.getByRole('switch')).toBeDisabled();
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false');
  });
});
