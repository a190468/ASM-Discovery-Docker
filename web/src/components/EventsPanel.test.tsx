import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Api, EventsResponse } from '../api';
import { LangProvider } from '../i18n/i18n';
import { device } from '../test/fixtures';
import { EventsPanel } from './EventsPanel';

const at = new Date().toISOString();
const group = (device_id: string, name: string, ip: string) => ({
  device_id,
  name,
  ip,
  mac: '',
  absent: false,
  unread: 1,
  lines: [{ at, kind: 'ip_changed', text: 'IP mudou', unread: true }],
});

describe('painel de eventos', () => {
  it('usa o nome da lista: sem nome, a inicial vem do tipo e não do IP', async () => {
    const data: EventsResponse = {
      groups: [group('d1', '192.168.68.110', '192.168.68.110'), group('d2', 'wazuh', '192.168.68.126')],
      unread: 2,
      read_until: at,
      newest: at,
    };
    const api = { events: vi.fn().mockResolvedValue(data) } as unknown as Api;
    const devices = [
      device({ id: 'd1', ip: '192.168.68.110', name: '', type: 'Celular', private_mac: true }),
      device({ id: 'd2', ip: '192.168.68.126', name: '', type: 'Computador' }),
    ];
    render(
      <LangProvider>
        <EventsPanel
          api={api}
          networkId="net_default"
          refreshKey={0}
          devices={devices}
          onClose={() => {}}
          onDevice={() => {}}
          onUnread={() => {}}
        />
      </LangProvider>,
    );
    const panel = await screen.findByRole('dialog', { name: 'Eventos' });
    expect(await within(panel).findByText('Celular · MAC privado')).toBeInTheDocument();
    // Hostname do servidor vence a descrição genérica.
    expect(within(panel).getByText('wazuh')).toBeInTheDocument();
    expect(within(panel).queryByText('1')).not.toBeInTheDocument();
    expect(within(panel).getByText('C')).toBeInTheDocument();
    expect(within(panel).getByText('W')).toBeInTheDocument();
  });
});

describe('ajuda do painel de eventos', () => {
  it('o "?" abre a faixa no topo com os tipos presentes, sem esconder a lista', async () => {
    const data: EventsResponse = { groups: [group('d1', 'wazuh', '192.168.68.126')], unread: 1, read_until: at, newest: at };
    const api = { events: vi.fn().mockResolvedValue(data) } as unknown as Api;
    const onHelpOpen = vi.fn();
    render(
      <LangProvider>
        <EventsPanel
          api={api}
          networkId="net_default"
          refreshKey={0}
          onClose={() => {}}
          onDevice={() => {}}
          onUnread={() => {}}
          onHelpOpen={onHelpOpen}
        />
      </LangProvider>,
    );
    const panel = await screen.findByRole('dialog', { name: 'Eventos' });
    await within(panel).findByText('wazuh');
    expect(
      within(panel)
        .getByText(/IP mudou/)
        .closest('li'),
    ).toHaveAttribute('title', expect.stringContaining('reserve o IP'));
    fireEvent.click(within(panel).getByRole('button', { name: 'Ajuda: o que significa cada evento' }));
    expect(onHelpOpen).toHaveBeenCalledWith(true);
    const help = within(panel).getByTestId('events-help');
    expect(within(help).getByText('IP mudou')).toBeInTheDocument();
    // Só os tipos que estão na lista agora.
    expect(within(help).queryByText('Porta(s) aberta(s)')).not.toBeInTheDocument();
    expect(within(panel).getByText('wazuh')).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole('button', { name: 'Ajuda: o que significa cada evento' }));
    expect(within(panel).queryByTestId('events-help')).not.toBeInTheDocument();
  });
});
