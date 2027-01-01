import { criticalityLabel, highQuestions } from './criticality';
import type { Device, NetworkRole } from './api';
import { translate, type Lang } from './i18n/i18n';

/**
 * Regras da lista de aparelhos do v0.8.5 (DeviceCardList e MainWindow), em
 * /mnt/project-files/xojo-v085/ui-layout-lista.md.
 */

export type GroupKey = 'rede' | 'celulares' | 'computadores' | 'casa' | 'outros' | 'fora';

export const groups: { key: GroupKey; label: string }[] = [
  { key: 'rede', label: 'Rede' },
  { key: 'celulares', label: 'Celulares e tablets' },
  { key: 'computadores', label: 'Computadores' },
  { key: 'casa', label: 'TV e casa conectada' },
  { key: 'outros', label: 'Não identificados' },
  { key: 'fora', label: 'Ausentes e só no roteador' },
];

const typeRules: [GroupKey, string[]][] = [
  ['rede', ['roteador', 'rede', 'router', 'gateway', 'switch', 'repetidor', 'access point', 'mesh']],
  ['celulares', ['celular', 'phone', 'tablet', 'ipad']],
  ['computadores', ['computador', 'mac', 'notebook', 'laptop', 'pc', 'raspberry', 'servidor']],
  [
    'casa',
    ['tv', 'streaming', 'chromecast', 'câmera', 'camera', 'som', 'echo', 'assistente', 'iot', 'casa', 'hub', 'impressora', 'console', 'lâmpada', 'tomada'],
  ],
];

export function isOffline(d: Device): boolean {
  return d.state === 'absent';
}

/** Online no sentido do filtro e da bolinha verde (inclui "novo"). */
export function isOnline(d: Device): boolean {
  return d.state === 'online' || d.state === 'new';
}

/** GroupOf do original. Ausente vai para "fora"; gateway para Rede; agente para Computadores. */
export function groupOf(d: Device): GroupKey {
  if (isOffline(d)) return 'fora';
  if (d.is_gateway) return 'rede';
  if (d.is_agent) return 'computadores';
  const t = (d.type || '').toLowerCase();
  for (const [key, words] of typeRules) {
    if (words.some((w) => t.includes(w))) return key;
  }
  return 'outros';
}

const technical = /[0-9a-f]{8}-[0-9a-f-]{12,}/i;

/** NameFor: nome do usuário ou detectado; vazio ou "técnico" vira descrição em itálico. */
export function displayName(d: Device, lang: Lang): { text: string; placeholder: boolean } {
  const name = d.name.trim();
  if (name && !technical.test(name)) return { text: name, placeholder: false };
  const type = !d.type || d.type === 'Desconhecido' ? translate(lang, 'Aparelho') : translate(lang, d.type);
  if (d.private_mac) return { text: `${type} · ${translate(lang, 'MAC privado')}`, placeholder: true };
  const vendorWord = d.vendor.split(/[\s,]+/)[0];
  if (vendorWord) return { text: `${type} ${vendorWord}`, placeholder: true };
  return { text: type + translate(lang, ' sem nome'), placeholder: true };
}

export function vendorText(d: Device, lang: Lang): string {
  if (d.vendor) return d.vendor;
  if (d.private_mac) return translate(lang, 'MAC privado');
  return '—';
}

/** DeviceMatches: toda palavra tem de aparecer (sem diferenciar maiúsculas). */
export function matchesSearch(d: Device, query: string, lang: Lang): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const hay = [
    displayName(d, lang).text,
    d.type,
    translate(lang === 'pt' ? 'en' : lang, d.type),
    d.ip,
    d.mac,
    ...(d.cards ?? []).flatMap((c) => [c.ip, c.mac]),
    d.vendor,
    d.room,
    d.owner,
    d.hostname,
    d.impact,
    d.leak_data,
    translate(lang, 'Criticidade'),
    highQuestions(d).length ? translate(lang, 'Impacto alto') : '',
    translate(lang, criticalityLabel(d.criticality)),
    translate(lang, criticalityLabel(d.leak)),
  ]
    .join(' ')
    .toLowerCase();
  return words.every((w) => hay.includes(w));
}

export type Filter = 'all' | 'online' | 'offline';

export function matchesFilter(d: Device, f: Filter): boolean {
  if (f === 'online') return !isOffline(d) && d.state !== 'unknown';
  if (f === 'offline') return isOffline(d) || d.state === 'unknown';
  return true;
}

export function grouped(devices: Device[]): { key: GroupKey; label: string; devices: Device[] }[] {
  return groups
    .map((g) => ({ ...g, devices: devices.filter((d) => groupOf(d) === g.key) }))
    .filter((g) => g.devices.length > 0);
}

export function rttLabel(ms: number): string {
  return ms < 1 ? '<1 ms' : `${Math.round(ms)} ms`;
}

/** Barrinhas de sinal: < 20 ms = 3 verdes; < 80 ms = 2 laranja; senão 1 vermelha. */
export function rttBars(ms: number): { bars: 1 | 2 | 3; color: string } {
  if (ms < 20) return { bars: 3, color: '#30D158' };
  if (ms < 80) return { bars: 2, color: '#FF9F0A' };
  return { bars: 1, color: '#FF3B30' };
}

/**
 * Nome da rede na interface. A rede que o servidor cria sozinho ("Rede padrão",
 * id net_default) é traduzida; nome dado pelo usuário fica como está.
 */
export function networkLabel(n: Pick<NetworkRole, 'id' | 'name'> | undefined, lang: Lang): string {
  if (!n) return '';
  if (n.id === 'net_default' && n.name === 'Rede padrão') return translate(lang, n.name);
  return n.name;
}
