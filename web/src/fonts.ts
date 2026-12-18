/**
 * Fontes e tamanhos do seletor "Fonte e tamanho do texto". As fontes vêm
 * embutidas no build (fonts.css). Cada uma tem uma base que compensa a
 * diferença de altura-x, para o texto ter o mesmo tamanho aparente: a do
 * sistema e a Inter em 14 px, a Noto em 14 px, a IBM Plex Sans em 14,5 px e a
 * Atkinson Hyperlegible em 15 px. Como a interface foi desenhada em px, a base
 * vira um zoom sobre a do sistema (14,5/14, 15/14), multiplicado pelo tamanho
 * escolhido (pequeno 0,9, médio 1, grande 1,15).
 */

const SYSTEM_STACK = 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';

export interface FontOption {
  /** Valor gravado na preferência ui.font; '' = a do sistema. */
  id: string;
  label: string;
  /** Uma linha sobre quando escolher. */
  hint: string;
  family: string;
  /** Tamanho base em px para o mesmo tamanho aparente. */
  base: number;
}

export const FONT_OPTIONS: FontOption[] = [
  { id: '', label: 'Fonte do sistema', hint: 'A do próprio sistema: SF no Mac, Segoe no Windows.', family: SYSTEM_STACK, base: 14 },
  {
    id: 'inter',
    label: 'Inter',
    hint: 'Feita para telas; números alinhados em IPs e contagens.',
    family: `"Inter Variable", ${SYSTEM_STACK}`,
    base: 14,
  },
  { id: 'plex', label: 'IBM Plex Sans', hint: 'Cara técnica, boa para MAC e IP.', family: `"IBM Plex Sans", ${SYSTEM_STACK}`, base: 14.5 },
  {
    id: 'atkinson',
    label: 'Atkinson Hyperlegible',
    hint: 'Para baixa visão: diferencia 0/O e 1/l/I.',
    family: `"Atkinson Hyperlegible", ${SYSTEM_STACK}`,
    base: 15,
  },
  {
    id: 'noto',
    label: 'Noto Sans',
    hint: 'Neutra, com muitos acentos e símbolos.',
    family: `"Noto Sans Variable", ${SYSTEM_STACK}`,
    base: 14,
  },
];

export interface SizeOption {
  /** Valor gravado na preferência ui.zoom; 'm' é o padrão (gravado vazio). */
  id: 'p' | 'm' | 'g';
  label: string;
  factor: number;
}

export const SIZE_OPTIONS: SizeOption[] = [
  { id: 'p', label: 'Pequeno', factor: 0.9 },
  { id: 'm', label: 'Médio', factor: 1 },
  { id: 'g', label: 'Grande', factor: 1.15 },
];

const SYSTEM_BASE = 14;
const SYSTEM_FONT: FontOption = { id: '', label: '', hint: '', family: SYSTEM_STACK, base: SYSTEM_BASE };
const MEDIUM: SizeOption = { id: 'm', label: 'Médio', factor: 1 };

export function fontOption(id: string | undefined): FontOption {
  return FONT_OPTIONS.find((f) => f.id === id) ?? SYSTEM_FONT;
}

/** Tamanho gravado; aceita os valores antigos (11 a 14 px) da versão anterior. */
export function sizeOption(id: string | undefined): SizeOption {
  const legacy: Record<string, SizeOption['id']> = { '11': 'p', '12': 'p', '13': 'm', '14': 'g' };
  const key = legacy[id ?? ''] ?? id;
  return SIZE_OPTIONS.find((s) => s.id === key) ?? MEDIUM;
}

/** Zoom da página: base da fonte sobre a do sistema, vezes o tamanho. */
export function fontZoom(font: string, size: string): number {
  return Math.round((fontOption(font).base / SYSTEM_BASE) * sizeOption(size).factor * 1000) / 1000;
}

/** Aplica fonte e tamanho na página toda. */
export function applyFont(font: string, size: string) {
  const el = document.documentElement;
  el.style.fontFamily = fontOption(font).id ? fontOption(font).family : '';
  const z = fontZoom(font, size);
  el.style.zoom = z === 1 ? '' : String(z);
}
