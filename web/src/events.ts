import type { HistoryLine } from './api';
import type { Lang } from './i18n/i18n';

/**
 * Tom da linha no painel de eventos (KindColor do EventTimelineView):
 * 1 pede atenção, 2 boa notícia, 3 vaivém (provável ruído), 0 informação.
 */
export function eventTone(l: Pick<HistoryLine, 'kind' | 'yellow'>): 0 | 1 | 2 | 3 {
  if (l.yellow) return 3;
  switch (l.kind) {
    case 'new':
    case 'mac_changed':
    case 'ports_opened':
    case 'approval_pending':
    case 'approval_unrecognized':
      return 1;
    case 'returned':
      return 2;
    default:
      return 0;
  }
}

export const toneColor: Record<0 | 1 | 2 | 3, string> = {
  0: '#AEAEB2',
  1: '#FF3B30',
  2: '#34C759',
  3: '#FF9F0A',
};

/** "19:26" para hoje; "16/11 19:26" (ou "11/16" em inglês) para os outros dias. */
export function eventTime(iso: string, now: Date, lang: Lang): string {
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, '0');
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  if (d.toDateString() === now.toDateString()) return hm;
  const dm = lang === 'en' ? `${pad(d.getMonth() + 1)}/${pad(d.getDate())}` : `${pad(d.getDate())}/${pad(d.getMonth() + 1)}`;
  return `${dm} ${hm}`;
}
