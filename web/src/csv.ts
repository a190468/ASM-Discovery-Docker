import type { DHCPCompare, Device, HistoryLine } from './api';
import { criticalityLabel } from './criticality';
import { translate, translateLine, type Lang } from './i18n/i18n';

/**
 * Exportar CSV (MainWindow.ExportCSV e HistoryWindow.ExportCSV da v0.8.5).
 *
 * Mesmas 15 colunas e ordem da lista do original (RowCells), mais as quatro da
 * criticidade no fim, todos os aparelhos da rede, ignorando busca e filtro. Divergências aprovadas pelo André:
 *  - UTF-8 com BOM e CRLF, e separador ";" no formato "excel" (padrão), para o
 *    Excel em português abrir em colunas e com acentos; "standard" usa ",";
 *  - célula que começa com = + - @ (ou tab/CR) ganha um apóstrofo na frente:
 *    nomes vêm da rede (mDNS, UPnP) e poderiam virar fórmula na planilha;
 *  - data com ano, no fuso do navegador;
 *  - estado traduzido (Online, Novo, Ausente, Desconhecido).
 */
export type CsvFormat = 'excel' | 'standard';

export const BOM = '\uFEFF';

export function csvCell(value: string): string {
  const v = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  // Como no original (NetUtil.CSVQuote), toda célula vai entre aspas.
  return `"${v.replace(/"/g, '""')}"`;
}

export function csvText(rows: string[][], format: CsvFormat): string {
  const sep = format === 'excel' ? ';' : ',';
  return BOM + rows.map((r) => r.map(csvCell).join(sep)).join('\r\n') + '\r\n';
}

const pad = (n: number) => String(n).padStart(2, '0');

/** "19/12/2026 13:23" (pt) ou "2026-12-19 13:23" (en), no fuso do navegador. */
export function csvDate(iso: string, lang: Lang): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return lang === 'pt'
    ? `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${hm}`
    : `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm}`;
}

const stateText: Record<string, string> = {
  online: 'Online',
  new: 'Novo',
  absent: 'Ausente',
  unknown: 'Desconhecido',
};
const dhcpText: Record<string, string> = {
  ok: 'ok',
  app_only: 'só no app',
  absent: 'no roteador, ausente aqui',
};

export const deviceHeaders = [
  'Estado',
  'Nome',
  'Tipo',
  'IP',
  'MAC',
  'Portas abertas',
  'Fabricante (OUI)',
  'Cômodo',
  'Responsável',
  'Compra',
  'Notas',
  'Última vez',
  'Fontes',
  'DHCP',
  'Evidências e detalhes',
  'Criticidade se parar',
  'O que para',
  'Criticidade se os dados vazarem',
  'Que dados',
];

/** Linhas do CSV do inventário (cabeçalho + um aparelho por linha). */
export function deviceRows(devices: Device[], dhcp: DHCPCompare | null, lang: Lang): string[][] {
  const t = (s: string) => translate(lang, s);
  const dhcpBy = new Map<string, string>();
  for (const r of dhcp?.rows ?? []) if (r.device_id) dhcpBy.set(r.device_id, r.status);
  const rows: string[][] = [deviceHeaders.map(t)];
  for (const d of devices) {
    const tcp = d.ports.filter((p) => p.proto === 'tcp').map((p) => p.port);
    const udp = d.ports.filter((p) => p.proto === 'udp').map((p) => p.port);
    const ports = !d.ports_checked_at ? '—' : (tcp.length ? tcp.join(', ') : t('nenhuma')) + (udp.length ? `; UDP: ${udp.join(', ')}` : '');
    const vendor = d.vendor || (d.private_mac ? t('(MAC privado)') : '');
    const details: string[] = [];
    if (d.custom_name && d.detected_name && d.custom_name !== d.detected_name) details.push(t('nome detectado: ') + d.detected_name);
    if (d.custom_type && d.detected_type && d.custom_type !== d.detected_type) details.push(t('tipo detectado: ') + t(d.detected_type));
    if (d.services?.length) details.push(t('serviços: ') + d.services.join(', '));
    if (tcp.length) details.push(t('portas: ') + tcp.join(', '));
    if (udp.length) details.push(t('UDP respondeu: ') + udp.join(', '));
    if (d.model) details.push(t('modelo: ') + d.model);
    if (d.hostname) details.push('host: ' + d.hostname);
    if (d.netbios) details.push('netbios: ' + d.netbios);
    if (d.cards?.length) details.push(t('outras placas de rede: ') + d.cards.map((c) => `${c.ip} (${c.mac})`).join(', '));
    const status = dhcpBy.get(d.id);
    rows.push([
      t(stateText[d.state] ?? d.state),
      d.name,
      t(d.type || 'Desconhecido'),
      d.ip,
      d.mac + (d.mac && d.private_mac ? t(' (privado)') : ''),
      ports,
      vendor,
      d.room,
      d.owner,
      d.purchase ?? '',
      d.notes ?? '',
      csvDate(d.last_seen_at, lang),
      (d.sources ?? []).join('+'),
      status ? t(dhcpText[status] ?? status) : '',
      details.join(' | '),
      t(criticalityLabel(d.criticality)),
      d.impact ?? '',
      t(criticalityLabel(d.leak)),
      d.leak_data ?? '',
    ]);
  }
  return rows;
}

/** Linhas do CSV do Histórico do aparelho (mais recente primeiro, como na tela). */
export function historyRows(lines: HistoryLine[], lang: Lang): string[][] {
  const rows: string[][] = [['Data e hora', 'Evento', 'Detalhe'].map((s) => translate(lang, s))];
  for (const l of lines) rows.push([csvDate(l.at, lang), translateLine(lang, l.text), l.hint ? translateLine(lang, l.hint) : '']);
  return rows;
}

/** Parte do nome do arquivo sem caracteres que atrapalham em Windows/macOS. */
export function fileSafe(s: string): string {
  return (
    s
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^A-Za-z0-9._]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 60) || 'rede'
  );
}

export function today(): string {
  const d = new Date();
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Baixa o texto como arquivo (Blob + link temporário). */
export function downloadText(name: string, text: string): void {
  downloadBlob(name, new Blob([text], { type: 'text/csv;charset=utf-8' }));
}

export function downloadBlob(name: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
