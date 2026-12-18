import { render, screen, within } from '@testing-library/react';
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
