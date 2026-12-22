import { useEffect, useState } from 'react';
import type { Api, Device, DeviceEdit, HistoryLine } from '../api';
import { translateLine, useLang } from '../i18n/i18n';
import { csvText, downloadText, fileSafe, historyRows, type CsvFormat } from '../csv';
import { displayName } from '../model';
import { btn } from './Dialogs';
import { ExportDialog } from './ExportDialog';
import { DeviceEditDialog, DeviceSummary } from './DeviceEdit';

const dotColor: Record<string, string> = {
  new: '#1E7BFF',
  returned: '#30D158',
  absent: '#8E8E93',
  port_opened: '#FF9F0A',
  ports_opened: '#FF9F0A',
  port_closed: '#8E8E93',
  ports_closed: '#8E8E93',
  approval_pending: '#FF9500',
  approval_unrecognized: '#FF3B30',
  approval_authorized: '#30D158',
  approval_removed: '#8E8E93',
  analyzed: '#AF52DE',
  active_scan: '#AF52DE',
};

/** Histórico de um aparelho (linha do tempo com flapping agrupado na exibição). */
export function HistoryView({
  api,
  devices,
  deviceId,
  onDevice,
  refreshKey,
  canEdit = false,
  onEdited,
  networkId,
  csvFormat = 'excel',
  onCsvFormat,
  onAnalyze,
  onActiveScan,
}: {
  api: Api;
  devices: Device[];
  deviceId: string | null;
  onDevice: (id: string) => void;
  refreshKey: number;
  /** Papel com scan.run na rede: mostra "Editar informações". */
  canEdit?: boolean;
  /** Depois de salvar: recarrega a lista para a ficha mostrar o novo valor. */
  onEdited?: () => Promise<void> | void;
  /** Rede do aparelho, para registrar o Exportar CSV na auditoria. */
  networkId?: string;
  csvFormat?: CsvFormat;
  onCsvFormat?: (f: CsvFormat) => void;
  /** Analisar com Claude (só aparece com o papel ai.analyze). */
  onAnalyze?: () => void;
  /** Scan ativo com Claude (só aparece com o papel active_scan.run). */
  onActiveScan?: () => void;
}) {
  const { t, lang } = useLang();
  const [period, setPeriod] = useState<'24h' | '7d'>('24h');
  const [lines, setLines] = useState<HistoryLine[] | null>(null);
  const [error, setError] = useState(false);
  const [editing, setEditing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const device = devices.find((d) => d.id === deviceId);

  async function saveEdit(body: DeviceEdit) {
    if (!deviceId) return;
    await api.editDevice(deviceId, body);
    setEditing(false);
    await onEdited?.();
  }

  useEffect(() => {
    if (!deviceId) return;
    let alive = true;
    setError(false);
    api
      .history(deviceId, period)
      .then((l) => alive && setLines(l))
      .catch(() => alive && setError(true));
    return () => {
      alive = false;
    };
  }, [api, deviceId, period, refreshKey]);

  // HistoryWindow.ExportCSV: as linhas do período escolhido, na ordem da tela.
  async function exportHistory(f: CsvFormat) {
    if (!device || !lines) return;
    if (networkId) await api.recordExport(networkId, { kind: 'history', format: f, count: lines.length, device: device.id });
    downloadText(`historico-${fileSafe(displayName(device, lang).text)}-${period}.csv`, csvText(historyRows(lines, lang), f));
    onCsvFormat?.(f);
    setExporting(false);
  }

  const fmt = new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', { dateStyle: 'short', timeStyle: 'short' });

  return (
    <section className="rounded-xl border border-[#E5E5EA] bg-white p-5" aria-label={t('Histórico')}>
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-[13px] text-[#86868B]">{t('Aparelho')}</span>
        <select
          aria-label={t('Aparelho')}
          value={deviceId ?? ''}
          onChange={(e) => onDevice(e.target.value)}
          className="min-w-56 rounded-lg border border-[#D2D2D7] bg-white px-2 py-1 text-[13px]"
        >
          <option value="" disabled>
            —
          </option>
          {devices.map((d) => (
            <option key={d.id} value={d.id}>
              {displayName(d, lang).text} · {d.ip || '—'}
            </option>
          ))}
        </select>
      </div>
      {device && <DeviceSummary d={device} devices={devices} canEdit={canEdit} onEdit={() => setEditing(true)} />}
      {device && onAnalyze && (
        <div className="mt-3 flex items-center gap-3 rounded-lg border border-[#E5E5EA] bg-white px-3 py-2">
          <div className="min-w-0 flex-1 text-[12.5px] text-[#3A3A3C]">
            <span className="font-semibold text-[#1D1D1F]">{t('Análise de vulnerabilidade com Claude')}</span>
            <span className="text-[#6E6E73]">
              {' · '}
              {t('Opcional, com custo na sua conta Anthropic')}
            </span>
            <div className="text-[12px] text-[#6E6E73]">
              {t('O app busca no NVD as falhas conhecidas do fabricante e do modelo, mostra exatamente o que vai mandar e só envia ao Claude depois do seu clique.')}
            </div>
          </div>
          <button type="button" className={btn} onClick={onAnalyze}>
            {t('Analisar com Claude...')}
          </button>
          {onActiveScan && (
            <button type="button" className={btn} onClick={onActiveScan}>
              {t('Scan ativo...')}
            </button>
          )}
        </div>
      )}
      {device && editing && <DeviceEditDialog d={device} onSave={saveEdit} onClose={() => setEditing(false)} />}
      <div className="mb-3 mt-5 flex flex-wrap items-center gap-3">
        <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Histórico')}</h2>
        <div className="flex overflow-hidden rounded-lg border border-[#D2D2D7] text-[12px]" role="group">
          {(['24h', '7d'] as const).map((p) => (
            <button
              key={p}
              type="button"
              aria-pressed={period === p}
              onClick={() => setPeriod(p)}
              className={`px-3 py-1 ${period === p ? 'bg-[#1E7BFF] font-semibold text-white' : 'bg-white hover:bg-[#F2F2F7]'}`}
            >
              {t(p === '24h' ? 'Últimas 24 horas' : 'Últimos 7 dias')}
            </button>
          ))}
        </div>
        {device && (
          <button type="button" className={`${btn} ml-auto`} disabled={!lines || lines.length === 0} onClick={() => setExporting(true)}>
            {t('Exportar CSV...')}
          </button>
        )}
      </div>
      {device && exporting && lines && (
        <ExportDialog
          title={t('Exportar histórico em CSV')}
          intro={
            t('Gera uma planilha com os eventos deste aparelho no período escolhido (') +
            lines.length +
            t(' eventos), do mais recente para o mais antigo.')
          }
          contents={t('Colunas: data e hora, evento e detalhe. Serve para mostrar ao cliente quando o aparelho entrou, saiu ou mudou de IP ou de portas.')}
          count={lines.length}
          format={csvFormat}
          onExport={exportHistory}
          onClose={() => setExporting(false)}
        />
      )}
      {!deviceId && <p className="text-[13px] text-[#6E6E73]">{t('Selecione um aparelho na lista para ver o histórico.')}</p>}
      {deviceId && error && (
        <p role="alert" className="text-[13px] text-[#D70015]">
          {t('erro ao ler o histórico: ')}
        </p>
      )}
      {deviceId && !error && lines && lines.length === 0 && <p className="text-[13px] text-[#6E6E73]">{t('Nenhum evento no período.')}</p>}
      {deviceId && !error && lines && lines.length > 0 && (
        <ol className="flex flex-col" data-testid="history">
          {lines.map((l, i) => (
            <li key={i} className={`flex gap-3 py-2 ${i > 0 ? 'border-t border-[#ECECF0]' : ''}`}>
              <span
                className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
                style={{ background: l.yellow ? '#FFCC00' : (dotColor[l.kind] ?? '#5AC8FA') }}
              />
              <div className="min-w-0">
                <div className="text-[13px] text-[#1D1D1F]">{translateLine(lang, l.text)}</div>
                {l.hint && <div className="text-[12px] text-[#86868B]">{translateLine(lang, l.hint)}</div>}
              </div>
              <time className="ml-auto shrink-0 text-[11.5px] text-[#86868B]" dateTime={l.at}>
                {fmt.format(new Date(l.at))}
              </time>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
