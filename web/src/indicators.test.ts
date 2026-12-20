import { describe, expect, it } from 'vitest';
import type { KPIVisit } from './api';
import { barValue, cardText, newAdj, status, todo, verdict, weekLabel } from './indicators';

const id = (s: string) => s;

/** Semana que começa na segunda `week` (AAAA-MM-DD). */
function visit(week: string, o: Partial<KPIVisit> = {}): KPIVisit {
  const end = new Date(week + 'T12:00:00Z');
  end.setUTCDate(end.getUTCDate() + 6);
  const weekEnd = end.toISOString().slice(0, 10);
  return {
    day: weekEnd,
    week_start: week,
    week_end: weekEnd,
    days: 7,
    at: weekEnd + 'T12:00:00.000Z',
    version: '0.1.0',
    version_changed: false,
    current: false,
    points: 0,
    high: 0,
    services: 0,
    resolved: -1,
    new: -1,
    new_check: 0,
    cov_num: -1,
    cov_den: -1,
    ...o,
  };
}

describe('indicadores (regras do IndicatorsWindow)', () => {
  it('sem visitas: tudo cinza e veredito sem comparação', () => {
    expect(status([], 'points')).toBe(0);
    expect(verdict([], id)).toMatchObject({ title: 'Ainda não há dados nesta rede', kind: 0 });
    expect(todo([], id)).toEqual([]);
  });

  it('primeira visita: pontos sem comparação, cobertura e altos já têm cor', () => {
    const v = [visit('2026-12-14', { points: 5, high: 1, services: 2, cov_num: 2, cov_den: 3 })];
    expect(status(v, 'points')).toBe(0);
    expect(status(v, 'high')).toBe(3);
    expect(status(v, 'coverage')).toBe(3);
    expect(verdict(v, id)).toMatchObject({ title: 'Primeira semana desta rede', kind: 0 });
    expect(verdict(v, id).detail).toBe('0 de 5 indicadores na meta. A comparação começa na semana que vem.');
  });

  it('melhorou: pontos caíram, resolvidos acima dos novos', () => {
    const v = [
      visit('2026-12-07', { points: 9, high: 1, services: 2, cov_num: 9, cov_den: 10 }),
      visit('2026-12-14', { points: 4, high: 0, services: 1, resolved: 3, new: 1, cov_num: 17, cov_den: 20 }),
    ];
    expect(status(v, 'points')).toBe(1);
    expect(status(v, 'resolved_new')).toBe(1);
    expect(status(v, 'coverage')).toBe(2); // 85%
    const vd = verdict(v, id);
    expect(vd.title).toBe('A segurança melhorou desde a semana passada');
    expect(vd.kind).toBe(1);
    expect(vd.detail).toBe(
      '3 de 5 indicadores na meta. Pontos de risco: de 9 para 4. Na semana, resolvidos: 3, novos: 1. Fora da meta: serviços de risco.',
    );
    expect(cardText(v, 'points', id, 'pt')).toMatchObject({ big: '4', delta: '↓ 5', deltaGood: 1 });
    expect(cardText(v, 'resolved_new', id, 'pt')).toMatchObject({ big: '3,0', delta: '3 × 1' });
    expect(cardText(v, 'resolved_new', id, 'en').big).toBe('3.0');
    expect(cardText(v, 'coverage', id, 'pt')).toMatchObject({ big: '85%', delta: '17 de 20' });
    expect(todo(v, id).map((r) => r.action)).toEqual(['riscos', 'probe']);
  });

  it('versão nova: subida amarela e achados de checagem nova não contam como novos', () => {
    const v = [
      visit('2026-12-07', { points: 2 }),
      visit('2026-12-14', { points: 5, version: '0.2.0', version_changed: true, resolved: 1, new: 2, new_check: 1 }),
    ];
    expect(newAdj(v[1]!)).toBe(1);
    expect(status(v, 'points')).toBe(2);
    expect(status(v, 'resolved_new')).toBe(2);
    expect(verdict(v, id)).toMatchObject({ title: 'Os pontos subiram com as checagens novas da versão 0.2.0', kind: 2 });
  });

  it('piorou e barras', () => {
    const v = [visit('2026-12-07', { points: 2 }), visit('2026-12-14', { points: 5, resolved: 0, new: 3 })];
    expect(status(v, 'points')).toBe(3);
    expect(verdict(v, id).kind).toBe(3);
    expect(barValue(v[1]!, 'resolved_new')).toBe(0);
    expect(barValue(visit('2026-12-07', { resolved: 4, new: 0 }), 'resolved_new')).toBe(3);
    expect(barValue(visit('2026-12-07'), 'coverage')).toBe(-1);
  });

  it('tudo verde: uma linha "Tudo na meta"', () => {
    const v = [visit('2026-12-07', { points: 0 }), visit('2026-12-14', { points: 0, resolved: 1, new: 0, cov_num: 10, cov_den: 10 })];
    expect(verdict(v, id)).toMatchObject({ title: 'A segurança ficou igual desde a semana passada', kind: 1 });
    expect(todo(v, id)).toEqual([expect.objectContaining({ title: 'Tudo na meta', action: '' })]);
  });

  it('semana sem dados no meio: compara com a última semana que teve foto', () => {
    const v = [visit('2026-11-30', { points: 6 }), visit('2026-12-14', { points: 4, current: true, days: 2 })];
    expect(verdict(v, id).title).toBe('A segurança melhorou desde a semana de 30/11');
    expect(weekLabel(v[1]!)).toBe('14/12–20/12');
    expect(weekLabel(visit('2026-12-28'))).toBe('28/12–03/01');
  });
});
