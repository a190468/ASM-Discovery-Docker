import type { AgentView } from './api';
import { translate, type Lang } from './i18n/i18n';

/** O que o cartão de Monitoramento mostra (rodapé da barra lateral). */
export interface MonitorState {
  title: string;
  detail: string;
  /** Bolinha verde (monitorando ou trabalhando) ou cinza/laranja. */
  dot: 'green' | 'grey' | 'orange';
  /** Fração do intervalo até a próxima varredura, 0 a 1; null esconde a barra. */
  progress: number | null;
  busy: boolean;
}

/**
 * Regras do MainWindow.UpdateSidebarStatus da v0.8.5, com o agente remoto no
 * lugar do app: varrendo, sondando portas, ou monitorando com a barra até a
 * próxima varredura automática. Agente offline e buffer sincronizando são da
 * versão web. Com a repetição desligada (autoScan false), fica "Pausado".
 */
export function monitorState(agents: AgentView[], uiScanning: boolean, now: number, lang: Lang, autoScan = true): MonitorState {
  const t = (s: string) => translate(lang, s);
  const online = agents.find((a) => a.connected);
  if (!online) {
    if (agents.length === 0) return { title: t('Sem agente nesta rede'), detail: '', dot: 'grey', progress: null, busy: false };
    const since = agents[0]?.offline_since || agents[0]?.last_seen_at;
    const hhmm = since ? new Date(since).toLocaleTimeString(lang === 'pt' ? 'pt-BR' : 'en', { hour: '2-digit', minute: '2-digit' }) : '—';
    return { title: t('Agente offline desde ') + hhmm, detail: '', dot: 'orange', progress: null, busy: false };
  }
  if (uiScanning || online.activity === 'scanning') {
    return { title: t('Varrendo…'), detail: t('Procurando aparelhos na rede'), dot: 'green', progress: null, busy: true };
  }
  if (online.activity === 'probing') {
    return { title: t('Sondando portas…'), detail: t('Verificando portas abertas'), dot: 'green', progress: null, busy: true };
  }
  const buffered = agents.reduce((n, a) => n + (a.buffered || 0), 0);
  if (buffered > 0) {
    return {
      title: t('Agente online'),
      detail: `${t('sincronizando ')}${buffered}${t(' varreduras')}`,
      dot: 'green',
      progress: null,
      busy: true,
    };
  }
  if (online.waiting_auth) {
    return { title: t('Aguardando autorização'), detail: t('Nada está sendo varrido'), dot: 'orange', progress: null, busy: false };
  }
  // Interruptor "Repetição desligada" (MainWindow da v0.8.5: "Pausado").
  if (!autoScan || online.auto_scan_paused) {
    return { title: t('Pausado'), detail: t('Varredura automática desligada'), dot: 'grey', progress: null, busy: false };
  }
  if (!online.next_scan_at || !online.scan_interval_seconds) {
    // Agente antigo, sem scheduler: só diz que está online.
    return { title: t('Agente online'), detail: '', dot: 'green', progress: null, busy: false };
  }
  const period = online.scan_interval_seconds * 1000;
  const remaining = new Date(online.next_scan_at).getTime() - now;
  const frac = Math.min(1, Math.max(0, (period - remaining) / period));
  const detail =
    remaining < 60_000 ? t('Próxima varredura em instantes') : `${t('Próxima varredura em ')}${Math.ceil(remaining / 60_000)} min`;
  return { title: t('Monitorando'), detail, dot: 'green', progress: frac, busy: false };
}
