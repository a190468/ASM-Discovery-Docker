import { useEffect, useState } from 'react';
import type { AIKeyTest, AIUsage, Api, NetworkRole } from '../api';
import icConsumo from '../assets/sidebar/consumo.png';
import { useLang } from '../i18n/i18n';
import { networkLabel } from '../model';
import { keyTestText, usd } from './AISettingsDialog';
import { btn, Modal } from './Dialogs';

/** dd/mm hh:mm (hora local), como a lista de últimos usos do original. */
function when(iso: string, pt: boolean): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  const day = pt ? `${p(d.getDate())}/${p(d.getMonth() + 1)}` : `${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  return `${day} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/**
 * Consumo da API (ApiUsageWindow da v0.8.5): gasto do mês, análises, scans
 * ativos, situação da chave e os últimos usos. O owner vê todas as redes; os
 * demais, só as redes em que têm papel. Dá para filtrar por rede.
 */
export function UsageDialog({ api, networks, networkId, onClose }: { api: Api; networks: NetworkRole[]; networkId: string; onClose: () => void }) {
  const { t, lang } = useLang();
  const pt = lang === 'pt';
  const [net, setNet] = useState('');
  const [usage, setUsage] = useState<AIUsage | null>(null);
  const [loadErr, setLoadErr] = useState(false);
  const [test, setTest] = useState<AIKeyTest | null>(null);

  useEffect(() => {
    setLoadErr(false);
    api
      .aiUsage(net || undefined)
      .then(setUsage)
      .catch(() => setLoadErr(true));
  }, [api, net]);

  // Ao abrir, testa se a chave ainda é aceita (sem custo).
  useEffect(() => {
    api
      .testAIKey()
      .then(setTest)
      .catch(() => setTest({ state: 'error' }));
  }, [api]);

  const kind = (k: string) => (k === 'scan' ? t('Scan ativo') : t('Análise'));
  const netName = (id?: string) => {
    const n = networks.find((x) => x.id === id);
    return n ? networkLabel(n, lang) : '';
  };
  const tiles: [string, string, string][] = usage
    ? [
        [t('ESTE MÊS'), usd(usage.all.cost_usd, lang), t('medido pelo app')],
        [
          t('ANÁLISES'),
          String(usage.analysis.count),
          usage.analysis.count > 0 ? `${usd(usage.analysis.cost_usd / usage.analysis.count, lang)}${t(' em média')}` : t('nenhuma este mês'),
        ],
        [
          t('SCANS ATIVOS'),
          String(usage.scan.count),
          usage.scan.count > 0 ? `${usd(usage.scan.cost_usd / usage.scan.count, lang)}${t(' em média')}` : t('nenhum este mês'),
        ],
      ]
    : [];
  const keyRes = test ? keyTestText(test, t) : null;

  return (
    <Modal label={t('Consumo da API')} onClose={onClose} width={560}>
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF]">
          <img src={icConsumo} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Consumo da API')}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('Claude · análise de vulnerabilidade e scan ativo')}</p>
        </div>
        {networks.length > 1 && (
          <select
            aria-label={t('Rede')}
            value={net}
            onChange={(e) => setNet(e.target.value)}
            className="h-7 max-w-[180px] rounded-md border border-[#D2D2D7] bg-white px-2 text-[12.5px]"
          >
            <option value="">{t('Todas as redes')}</option>
            {networks.map((n) => (
              <option key={n.id} value={n.id}>
                {networkLabel(n, lang)}
                {n.id === networkId ? ` ${t('(atual)')}` : ''}
              </option>
            ))}
          </select>
        )}
      </div>

      {loadErr && <p className="mt-3 text-[12px] text-[#D70015]">{t('Não consegui falar com o servidor.')}</p>}

      {usage && (
        <div className="mt-4 grid grid-cols-3 gap-2" data-testid="usage-tiles">
          {tiles.map(([lab, big, small]) => (
            <div key={lab} className="rounded-[14px] border border-[#E5E5EA] bg-white px-3.5 py-3">
              <div className="text-[10.5px] font-bold tracking-wide text-[#6E6E73]">{lab}</div>
              <div className="mt-1 text-[22px] font-bold text-[#1D1D1F]">{big}</div>
              <div className="text-[11px] text-[#6E6E73]">{small}</div>
            </div>
          ))}
        </div>
      )}

      <div className="mt-4 rounded-lg border border-[#E5E5EA] bg-white text-[13px]" data-testid="usage-key">
        <div className="flex items-center justify-between border-b border-[#EDEDF0] px-3 py-2">
          <span className="text-[#1D1D1F]">{t('Chave da API')}</span>
          <span className={keyRes ? (keyRes.ok ? 'text-[#1F8A3B]' : 'text-[#D70015]') : 'text-[#86868B]'}>
            {keyRes ? keyRes.text : t('Testando…')}
          </span>
        </div>
        <div className="flex items-center justify-between border-b border-[#EDEDF0] px-3 py-2">
          <span className="text-[#1D1D1F]">{t('Validade')}</span>
          <span className="text-[#6E6E73]">{t('Não informada pela API')}</span>
        </div>
        <div className="flex items-center justify-between px-3 py-2">
          <span className="text-[#1D1D1F]">{t('Saldo de créditos')}</span>
          <a href="https://console.anthropic.com/settings/billing" target="_blank" rel="noreferrer" className="text-[#1E7BFF] hover:underline">
            {t('Ver no Console Anthropic ↗')}
          </a>
        </div>
      </div>

      {usage && (
        <div className="mt-4">
          <div className="mb-1 text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('ÚLTIMOS USOS')}</div>
          <div className="rounded-lg border border-[#E5E5EA] bg-white text-[13px]" data-testid="usage-recent">
            {usage.recent.length === 0 && <div className="px-3 py-2 text-[#6E6E73]">{t('Nenhum uso registrado ainda.')}</div>}
            {usage.recent.map((r, i) => (
              <div key={i} className="flex items-center justify-between gap-3 border-t border-[#EDEDF0] px-3 py-2 first:border-t-0">
                <span className="min-w-0 truncate text-[#1D1D1F]">
                  {when(r.at, pt)} · {kind(r.kind)}
                  {r.device_name ? ` · ${r.device_name}` : ''}
                  {!net && networks.length > 1 && netName(r.network_id) ? ` · ${netName(r.network_id)}` : ''}
                </span>
                <span className="shrink-0 font-semibold text-[#1D1D1F]">{usd(r.cost_usd, lang)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <p className="mt-3 text-[11.5px] leading-4 text-[#86868B]">
        {t(
          'Valores estimados pelos tokens de cada resposta e pelo preço do modelo que respondeu. Recusas e respostas cortadas também são cobradas e entram aqui. A Anthropic não informa o saldo pela API.',
        )}
      </p>
      <div className="mt-4 flex justify-end">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}
