import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { api as makeApi, type ScanAuth } from '../api';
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

function setup(ask: ScanAuth[], list: ScanAuth[] = ask, canAnswer = true) {
  const puts: Record<string, unknown>[] = [];
  const closed: string[] = [];
  const fn = async (_url: string, init?: RequestInit) => {
    if (init?.method === 'PUT') puts.push(JSON.parse(String(init.body)) as Record<string, unknown>);
    return new Response(JSON.stringify({ networks: list }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  render(
    <LangProvider>
      <ScanAuthDialog
        api={makeApi(fn as unknown as typeof fetch)}
        networkId="net_default"
        ask={ask}
        canAnswer={canAnswer}
        onChanged={() => undefined}
        onClose={() => closed.push('x')}
      />
    </LangProvider>,
  );
  return { puts, closed };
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
