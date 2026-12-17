import type { Device } from '../api';

/** Aparelho de teste com valores padrão. */
export function device(p: Partial<Device>): Device {
  return {
    id: 'dev_' + (p.ip ?? 'x'),
    router_id: 'rtr_1',
    ip: '192.168.0.10',
    mac: 'aa:bb:cc:dd:ee:ff',
    private_mac: false,
    name: '',
    detected_name: '',
    hostname: '',
    type: '',
    detected_type: '',
    model: '',
    vendor: '',
    room: '',
    owner: '',
    favorite: false,
    is_gateway: false,
    is_agent: false,
    state: 'online',
    rtt_ms: null,
    first_seen_at: '',
    last_seen_at: '',
    ports: [],
    ...p,
  };
}
