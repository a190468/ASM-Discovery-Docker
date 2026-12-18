import { describe, expect, it } from 'vitest';
import { fontOption, fontZoom, sizeOption } from './fonts';

describe('fontes do seletor', () => {
  it('compensa a altura-x de cada fonte e aplica o tamanho', () => {
    expect(fontZoom('', 'm')).toBe(1);
    expect(fontZoom('inter', '')).toBe(1);
    expect(fontZoom('plex', 'm')).toBeCloseTo(14.5 / 14, 3);
    expect(fontZoom('atkinson', 'm')).toBeCloseTo(15 / 14, 3);
    expect(fontZoom('', 'p')).toBe(0.9);
    expect(fontZoom('atkinson', 'g')).toBeCloseTo((15 / 14) * 1.15, 3);
  });

  it('valores antigos caem em equivalentes', () => {
    expect(fontOption('SF Pro Display').id).toBe('');
    expect(sizeOption('11').id).toBe('p');
    expect(sizeOption('13').id).toBe('m');
    expect(sizeOption('14').id).toBe('g');
    expect(sizeOption('x').id).toBe('m');
  });
});
