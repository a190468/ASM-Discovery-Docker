import { describe, expect, it } from 'vitest';
import type { AgentView } from './api';
import { monitorState } from './monitor';

const now = Date.parse('2026-12-18T10:00:00Z');
const agent = (o: Partial<AgentView>): AgentView => ({ id: 'agt', status: 'online', connected: true, buffered: 0, ...o });

describe('cartão de Monitoramento (UpdateSidebarStatus do v0.8.5)', () => {
  it('monitorando com barra até a próxima varredura', () => {
    const s = monitorState(
      [agent({ activity: 'idle', scan_interval_seconds: 600, next_scan_at: '2026-12-18T10:06:00Z' })],
      false,
      now,
      'en',
    );
    expect(s.title).toBe('Monitoring');
    expect(s.detail).toBe('Next scan in 6 min');
    expect(s.progress).toBeCloseTo(0.4);
  });

  it('menos de 1 min: "em instantes"', () => {
    const s = monitorState(
      [agent({ activity: 'idle', scan_interval_seconds: 600, next_scan_at: '2026-12-18T10:00:30Z' })],
      false,
      now,
      'pt',
    );
    expect(s.detail).toBe('Próxima varredura em instantes');
  });

  it('repetição desligada: "Pausado" sem barra, mas a etapa atual ainda vence', () => {
    const idle = agent({ activity: 'idle', scan_interval_seconds: 600, next_scan_at: '2026-12-18T10:06:00Z' });
    const s = monitorState([idle], false, now, 'pt', false);
    expect([s.title, s.detail, s.dot, s.progress]).toEqual(['Pausado', 'Varredura automática desligada', 'grey', null]);
    expect(monitorState([{ ...idle, auto_scan_paused: true }], false, now, 'en').title).toBe('Paused');
    expect(monitorState([agent({ activity: 'scanning' })], false, now, 'pt', false).title).toBe('Varrendo…');
  });

  it('rede sem autorização: avisa que nada é varrido, mesmo com a repetição ligada', () => {
    const s = monitorState([agent({ activity: 'idle', waiting_auth: true })], false, now, 'pt');
    expect([s.title, s.detail, s.dot]).toEqual(['Aguardando autorização', 'Nada está sendo varrido', 'orange']);
  });

  it('etapa atual: varrendo e sondando portas', () => {
    expect(monitorState([agent({ activity: 'scanning' })], false, now, 'en').title).toBe('Scanning…');
    expect(monitorState([agent({ activity: 'idle' })], true, now, 'pt').title).toBe('Varrendo…');
    const p = monitorState([agent({ activity: 'probing' })], false, now, 'en');
    expect([p.title, p.detail, p.progress]).toEqual(['Probing ports…', 'Checking open ports', null]);
  });

  it('agente offline, sem agente e agente antigo', () => {
    expect(monitorState([agent({ connected: false, offline_since: '2026-12-18T09:00:00Z' })], false, now, 'pt').dot).toBe('orange');
    expect(monitorState([], false, now, 'en').title).toBe('No agent on this network');
    expect(monitorState([agent({})], false, now, 'en')).toMatchObject({ title: 'Agent online', progress: null });
  });
});
