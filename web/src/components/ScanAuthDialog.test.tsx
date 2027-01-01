import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { api as makeApi, type ScanAuth, type Site } from '../api';
import { LangProvider } from '../i18n/i18n';
import { ScanAuthBanner, ScanAuthDialog, waitingNetworks } from './ScanAuthDialog';

const net = (over: Partial<ScanAuth> = {}): ScanAuth => ({
  key: '00:11:22:33:44:55',
  status: 'pending',
  subnet: '192.168.9.0/24',
  gateway_mac: '00:11:22:33:44:55',
  ai_allowed: null,
  here: true,
  ...over,
});

const site = (id: string, name: string, role: Site['role']): Site => ({
  id,
  name,
  role,
  contact: '',
  address: '',
  notes: '',
  archived: false,
  color: 0,
  routers: 1,
  devices: 1,
  agents: 1,
  agents_online: 1,
});

function setup(ask: ScanAuth[], list: ScanAuth[] = ask, canAnswer = true, sites: Site[] = []) {
  const puts: Record<string, unknown>[] = [];
  const closed: string[] = [];
  const placed: (string | undefined)[] = [];
  const fn = async (url: string, init?: RequestInit) => {
    if (url.endsWith('/routers')) return new Response(JSON.stringify({ routers: [{ id: 'rtr_1', subnet: '192.168.0.0/24', devices: 3, created_at: '' }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (init?.method === 'PUT') puts.push(JSON.parse(String(init.body)) as Record<string, unknown>);
    return new Response(JSON.stringify({ networks: list, placed_in: init?.method === 'PUT' ? 'net_tata' : undefined }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  render(
    <LangProvider>
      <ScanAuthDialog
        api={makeApi(fn as unknown as typeof fetch)}
        networkId="net_default"
        ask={ask}
        sites={sites}
        canAnswer={canAnswer}
        onChanged={(_, p) => placed.push(p)}
        onClose={() => closed.push('x')}
      />
    </LangProvider>,
  );
  return { puts, closed, placed };
}

describe('ScanAuthDialog', () => {
  it('só autoriza com tudo respondido e manda a resposta', async () => {
    const { puts, closed } = setup([net()]);
    const ok = screen.getByRole('button', { name: 'Autorizar e varrer' });
    expect(screen.getByText('Nada foi varrido até agora.')).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('A empresa autorizou por escrito'));
    fireEvent.change(screen.getByLabelText('Nome e cargo de quem autorizou'), { target: { value: ' Maria, diretora ' } });
    fireEvent.change(screen.getByLabelText('Onde está o documento (opcional)'), { target: { value: 'contrato 12' } });
    fireEvent.click(screen.getByLabelText('Declaro que tenho autorização para varrer esta rede'));
    expect(ok).toBeDisabled(); // falta a pergunta da IA
    fireEvent.click(screen.getByLabelText('Não, ou não sei. Bloquear a IA nesta rede'));
    fireEvent.click(ok);
    await waitFor(() => expect(closed).toHaveLength(1));
    expect(puts).toEqual([
      {
        keys: ['00:11:22:33:44:55'],
        allow: true,
        declared: true,
        basis: 'written',
        authorized_by: 'Maria, diretora',
        reference: 'contrato 12',
        ai_allowed: false,
      },
    ]);
  });

  const fillRest = () => {
    fireEvent.click(screen.getByLabelText('A rede é minha'));
    fireEvent.change(screen.getByLabelText('Nome e cargo de quem autorizou'), { target: { value: 'André' } });
    fireEvent.click(screen.getByLabelText('Sim, isso também foi autorizado'));
    fireEvent.click(screen.getByLabelText('Declaro que tenho autorização para varrer esta rede'));
  };
  const two = [site('net_default', 'Casa', 'admin'), site('net_tata', 'Tata', 'admin'), site('net_x', 'Alheia', 'technician')];

  it('roteador desconhecido: outro lugar vira uma rede separada', async () => {
    const { puts, placed } = setup([net({ ask_place: true })], undefined, true, two);
    fillRest();
    const ok = screen.getByRole('button', { name: 'Autorizar e varrer' });
    expect(ok).toBeDisabled();
    fireEvent.click(screen.getByLabelText('É outro lugar. Criar uma rede separada'));
    expect(ok).toBeDisabled(); // falta o nome
    fireEvent.change(screen.getByLabelText('Nome da rede'), { target: { value: ' Loja ' } });
    fireEvent.click(ok);
    await waitFor(() => expect(placed).toEqual(['net_tata']));
    expect(puts[0]!.place).toEqual({ new_name: 'Loja' });
  });

  it('roteador trocado numa rede já cadastrada', async () => {
    const { puts } = setup([net({ ask_place: true })], undefined, true, two);
    fillRest();
    fireEvent.click(screen.getByLabelText('É uma rede que eu já tenho'));
    // Só a rede do agente e as que o usuário administra.
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Casa', 'Tata']);
    await waitFor(() => expect(screen.getByLabelText('O roteador foi trocado por este')).toBeEnabled());
    fireEvent.click(screen.getByLabelText('O roteador foi trocado por este'));
    fireEvent.click(screen.getByRole('button', { name: 'Autorizar e varrer' }));
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]!.place).toEqual({ network_id: 'net_default', replaces: 'rtr_1' });
  });

  it('sugere a rede que já tem o roteador, sem marcar sozinho', async () => {
    const { puts } = setup([net({ ask_place: true, known_in: [{ id: 'net_tata', name: 'Rede Tata' }] })], undefined, true, two);
    fillRest();
    const it = screen.getByLabelText('Parece ser: Rede Tata');
    expect(it).not.toBeChecked();
    fireEvent.click(it);
    fireEvent.click(screen.getByRole('button', { name: 'Autorizar e varrer' }));
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]!.place).toEqual({ network_id: 'net_tata' });
  });

  it('sem autorização, nega todas as redes perguntadas', async () => {
    const { puts } = setup([net(), net({ key: 'b', subnet: '10.0.20.0/24', vlan_id: 20 })]);
    fireEvent.click(screen.getByLabelText(/10\.0\.20\.0/));
    fireEvent.click(screen.getByRole('button', { name: 'Não tenho autorização' }));
    await waitFor(() => expect(puts).toEqual([{ keys: ['00:11:22:33:44:55', 'b'], allow: false }]));
  });

  it('avisa quando o roteador não foi identificado e quando a autorização é verbal', () => {
    setup([net({ key: 'subnet:192.168.9.0/24', gateway_mac: undefined })]);
    expect(screen.getByText(/não conseguiu identificar o roteador/)).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('A empresa autorizou só de boca'));
    expect(screen.getByText(/Peça um e-mail confirmando/)).toBeInTheDocument();
  });

  it('mostra os registros e retira a autorização com confirmação', async () => {
    const { puts } = setup(
      [],
      [net({ status: 'authorized', basis: 'own', authorized_by: 'André', ai_allowed: true, decided_at: '2027-01-01T10:00:00Z', decided_by: 'andre' }), net({ key: 'v', status: 'legacy' })],
    );
    expect(await screen.findByText('Autorizada')).toBeInTheDocument();
    expect(screen.getByText(/sem registro de quem autorizou/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: 'Retirar autorização…' })[0]!);
    expect(puts).toHaveLength(0);
    fireEvent.click(screen.getByRole('button', { name: 'Parar de varrer' }));
    await waitFor(() => expect(puts).toEqual([{ keys: ['00:11:22:33:44:55'], allow: false }]));
    // A rede antiga abre a pergunta sem dizer que nada foi varrido.
    fireEvent.click(await screen.findByRole('button', { name: 'Registrar quem autorizou…' }));
    expect(screen.queryByText('Nada foi varrido até agora.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Salvar' })).toBeDisabled();
  });

  it('a faixa só oferece responder a quem pode, e só para a rede atual', () => {
    expect(waitingNetworks([net(), net({ key: 'longe', here: false }), net({ key: 'ok', status: 'legacy' })])).toHaveLength(1);
    render(
      <LangProvider>
        <ScanAuthBanner networks={[net()]} canAnswer={false} onAnswer={() => undefined} />
      </LangProvider>,
    );
    expect(screen.getByRole('status')).toHaveTextContent('192.168.9.0/24');
    expect(screen.queryByRole('button', { name: 'Responder…' })).not.toBeInTheDocument();
  });
});
