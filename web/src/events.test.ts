import { describe, expect, it } from 'vitest';
import { EVENT_HELP } from './eventHelp';
import { eventTime, eventTone } from './events';

describe('eventTone', () => {
  it('segue o KindColor do original', () => {
    expect(eventTone({ kind: 'new' })).toBe(1);
    expect(eventTone({ kind: 'ports_opened' })).toBe(1);
    expect(eventTone({ kind: 'approval_unrecognized' })).toBe(1);
    expect(eventTone({ kind: 'returned' })).toBe(2);
    expect(eventTone({ kind: 'presence_flapping', yellow: true })).toBe(3);
    expect(eventTone({ kind: 'ip_changed' })).toBe(0);
  });
});

describe('eventTime', () => {
  const now = new Date(2026, 11, 18, 15, 0);
  it('só a hora quando é hoje', () => {
    expect(eventTime(new Date(2026, 11, 18, 9, 5).toISOString(), now, 'pt')).toBe('09:05');
  });
  it('dia e mês nos outros dias, na ordem do idioma', () => {
    const iso = new Date(2026, 10, 16, 19, 26).toISOString();
    expect(eventTime(iso, now, 'pt')).toBe('16/11 19:26');
    expect(eventTime(iso, now, 'en')).toBe('11/16 19:26');
  });
});

describe('ajuda dos eventos', () => {
  it('a cor de cada texto da ajuda é a mesma da bolinha no painel', () => {
    for (const h of EVENT_HELP) {
      for (const kind of h.kinds) {
        const yellow = kind.endsWith('_flapping');
        expect([kind, eventTone({ kind, yellow })]).toEqual([kind, h.tone]);
      }
    }
  });
});
