import type { SessionLog } from './api';
import { translate, type Lang } from './i18n/i18n';

/** Andamento da sondagem de portas (PROBE_PROGRESS), só em memória. */
export interface ProbeProgress {
  done: number;
  total: number;
  /** Portas abertas achadas até agora. */
  open?: number;
}

function secs(ms: number, lang: Lang): string {
  return (ms / 1000).toLocaleString(lang === 'pt' ? 'pt-BR' : 'en', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
}

/**
 * Linhas do Log da sessão, com os mesmos textos do v0.8.5
 * (MainWindow.OnScanFinished, Inventory.RecordScan e RecordPortRun). A linha
 * da tabela ARP troca o "sysctl / arp -an" do macOS pela tabela do kernel e
 * pelo ARP ativo do agente Linux. WS-Discovery, que o original não tinha, só
 * aparece quando respondeu.
 */
export function sessionLogLines(log: SessionLog | null, progress: ProbeProgress | null, lang: Lang): string[] {
  const t = (s: string) => translate(lang, s);
  const out: string[] = [];
  const s = log?.scan;
  if (!s) {
    out.push(t('Pronto.'));
  } else {
    const seq = s.session_seq ? `${t('Varredura ')}${s.session_seq}${t(' desta sessão (')}` : `${t('Última varredura (')}`;
    out.push(
      `${seq}${secs(s.duration_ms, lang)} s): ${s.responded}${t(' aparelhos responderam. ')}` +
        `${t('Por fonte: ARP ')}${s.source_arp}, mDNS ${s.source_mdns}, SSDP ${s.source_ssdp}, NetBIOS ${s.source_netbios}` +
        `${s.source_wsd > 0 ? `, WS-Discovery ${s.source_wsd}` : ''}. ` +
        `${t('Com nome: ')}${s.named}${t('. Com fabricante: ')}${s.with_vendor}${t('. MAC privado: ')}${s.private_mac}` +
        `${t('. Tipo desconhecido: ')}${s.unknown}.`,
    );
    out.push(
      `${t('Banco: ')}${s.new}${t(' novo(s), ')}${s.returned}${t(' voltaram, ')}${s.absent}${t(' ficaram ausentes, ')}` +
        `${s.changed}${t(' com mudança. Total no inventário: ')}${s.total}.`,
    );
    const st = s.stats;
    if (st) {
      const last = st.last_socket_error ? `${t(' (último: ')}${st.last_socket_error})` : '';
      out.push(
        `${t('Pacotes: mDNS ')}${st.packets_mdns}, SSDP ${st.packets_ssdp}, NetBIOS ${st.packets_netbios}` +
          `${st.packets_wsd > 0 ? `, WS-Discovery ${st.packets_wsd}` : ''}` +
          `${t('. Erros de socket: ')}${st.socket_errors}${last}.` +
          `${t(' Tabela ARP do kernel: ')}${st.arp_table}${t(', ARP ativo: ')}${st.arp_sweep}.`,
      );
    }
    for (const w of s.warnings ?? []) out.push(t('Aviso do agente: ') + w);
  }
  const p = log?.probe;
  if (p && s) {
    let kind = t(p.kind === 'daily' ? 'diária' : 'novos');
    if (p.mode === 'standard') kind += ', ' + t('modo Padrão');
    else if (p.mode === 'deep') kind += ', ' + t('modo Profundo');
    let line =
      `${t('Portas (')}${kind}): ${p.checked}${t(' aparelhos sondados em ')}${secs(p.duration_ms, lang)} s, ` +
      `${p.open}${t(' portas abertas (')}${p.udp_open}${t(' UDP que responderam); ')}` +
      `${p.opened}${t(' abriram, ')}${p.closed}${t(' fecharam desde a última vez')}`;
    if (p.silent > 0) line += `; ${p.silent}${t(' portas da lista nova registradas sem aviso')}`;
    if (p.skipped > 0) line += `; ${p.skipped}${t(' não responderam (ignorados)')}`;
    out.push(line + '.');
  }
  if (progress) {
    out.push(`${t('Sondando portas: ')}${progress.done}${t(' de ')}${progress.total}${t(' tentativas...')}`);
  }
  return out;
}
