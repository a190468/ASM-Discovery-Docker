import { useState } from 'react';
import type { ProbeMode } from '../api';
import { useLang } from '../i18n/i18n';
import data from '../probePorts.json';
import { btn, Modal } from './Dialogs';

/**
 * Porta do catálogo do agente. web/src/probePorts.json é gerado de
 * agent/internal/prober/catalog.yaml, e um teste do agente (TestWebPortList)
 * falha se os dois divergirem.
 */
export interface CatalogPort {
  port: number;
  proto: 'tcp' | 'udp';
  service: string;
  why: string;
  mode: ProbeMode;
  group: string;
}

export const PORTS = data.ports as CatalogPort[];
export const DEEP_RANGES = data.deep_ranges as { from: number; to: number }[];

/** Nomes dos grupos (o campo group do catalog.yaml). */
export const GROUPS: Record<string, string> = {
  remoto: 'Acesso remoto',
  web: 'Sites e painéis web',
  camera: 'Câmeras, DVR e alarmes',
  impressao: 'Impressoras',
  arquivos: 'Arquivos, NAS e mídia',
  casa: 'Casa inteligente, TV e jogos',
  roteador: 'Roteador, operadora e VPN',
  email: 'E-mail',
  banco: 'Bancos de dados e servidores',
  rede: 'Descoberta e serviços de rede',
  industria: 'Automação industrial e predial',
};

const RANK: Record<ProbeMode, number> = { quick: 0, standard: 1, deep: 2 };
const MODE_NAME: Record<ProbeMode, string> = { quick: 'Rápido', standard: 'Padrão', deep: 'Profundo' };
const BADGE: Record<ProbeMode, string> = {
  quick: 'bg-[#E3F5E8] text-[#1E7B34]',
  standard: 'bg-[#E8F1FF] text-[#1E5FBF]',
  deep: 'bg-[#F3E8FF] text-[#7A3FB8]',
};

/** Nome curto da porta: em PT o trecho do "why" antes de ":", ";" ou ". "; em EN o nome do serviço. */
export function shortName(p: CatalogPort, lang: string): string {
  if (lang !== 'pt') return p.service;
  const s = p.why.split(/[:;]|\. /)[0]!.trim();
  return s.length > 34 ? s.slice(0, 32) + '…' : s;
}

/** Portas que o modo sonda (sem as faixas do Profundo, que não têm descrição). */
export function portsOf(mode: ProbeMode): CatalogPort[] {
  return PORTS.filter((p) => RANK[p.mode] <= RANK[mode]);
}

/**
 * "Portas de cada modo" (opção C escolhida pelo André): abas por modo, busca
 * por número, nome ou grupo, e o modo em que cada porta entra.
 */
export function ProbePortsWindow({ initial, onClose }: { initial: ProbeMode; onClose: () => void }) {
  const { t, lang } = useLang();
  const [mode, setMode] = useState<ProbeMode>(initial);
  const [q, setQ] = useState('');
  const needle = q.trim().toLowerCase();
  const rows = portsOf(mode)
    .filter(
      (p) =>
        !needle ||
        String(p.port) === needle ||
        String(p.port).startsWith(needle) ||
        p.why.toLowerCase().includes(needle) ||
        p.service.toLowerCase().includes(needle) ||
        t(GROUPS[p.group] ?? '').toLowerCase().includes(needle),
    )
    .sort((a, b) => (a.proto === b.proto ? a.port - b.port : a.proto === 'tcp' ? -1 : 1));
  // Porta procurada pelo número que só o Profundo cobre (faixa 1-1024).
  const num = /^\d+$/.test(needle) ? Number(needle) : 0;
  const inRange =
    mode === 'deep' &&
    num > 0 &&
    !rows.some((p) => p.port === num && p.proto === 'tcp') &&
    DEEP_RANGES.some((r) => num >= r.from && num <= r.to);
  const tcp = rows.filter((p) => p.proto === 'tcp').length;
  const udp = rows.length - tcp;

  return (
    <Modal label={t('Portas de cada modo')} onClose={onClose} width={640}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Portas de cada modo')}</h2>
      <p className="text-[12px] text-[#6E6E73]">
        {t('Cada modo inclui as portas do anterior. Passe o mouse numa linha para ver para que a porta costuma servir.')}
      </p>
      <div className="mt-3 flex items-center gap-2">
        <div role="tablist" aria-label={t('Modo')} className="flex rounded-lg bg-[#E5E5EA] p-0.5 text-[12px]">
          {(['quick', 'standard', 'deep'] as ProbeMode[]).map((m) => (
            <button
              key={m}
              type="button"
              role="tab"
              aria-selected={mode === m}
              onClick={() => setMode(m)}
              className={`rounded-md px-3 py-1 ${mode === m ? 'bg-white font-semibold shadow-sm' : 'text-[#3A3A3C]'}`}
            >
              {t(MODE_NAME[m])}
            </button>
          ))}
        </div>
        <input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          aria-label={t('Buscar porta, serviço ou tipo de aparelho')}
          placeholder={t('Buscar porta, serviço ou tipo de aparelho')}
          className="h-7 min-w-0 flex-1 rounded-md border border-[#D2D2D7] bg-white px-2 text-[12.5px]"
        />
      </div>
      {mode === 'deep' && (
        <p className="mt-2 rounded-md bg-[#F3E8FF] px-2.5 py-1.5 text-[12px] text-[#5B2A91]">
          {t('O Profundo também sonda todas as portas TCP de 1 a 1024, além das listadas abaixo.')}
        </p>
      )}
      {inRange && (
        <p className="mt-2 rounded-md bg-[#F3E8FF] px-2.5 py-1.5 text-[12px] text-[#5B2A91]">
          {`${t('A porta')} ${num}/tcp ${t('não tem descrição, mas entra no Profundo (faixa de 1 a 1024).')}`}
        </p>
      )}
      <div className="mt-2 max-h-[340px] overflow-y-auto rounded-xl border border-[#E5E5EA] bg-white">
        <table className="w-full text-left text-[12px]">
          <thead className="sticky top-0 bg-[#FAFAFC] text-[11px] text-[#6E6E73]">
            <tr>
              <th className="px-3 py-1.5 font-semibold">{t('Porta')}</th>
              <th className="py-1.5 font-semibold">{t('Para que serve')}</th>
              <th className="py-1.5 font-semibold">{t('Grupo')}</th>
              <th className="px-3 py-1.5 font-semibold">{t('Entra no')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => (
              <tr key={p.proto + p.port} className="border-t border-[#F2F2F7]" title={p.why}>
                <td className="px-3 py-1 font-semibold tabular-nums">
                  {p.port}
                  <span className="font-normal text-[#6E6E73]">/{p.proto}</span>
                </td>
                <td className="py-1 text-[#1D1D1F]">{shortName(p, lang)}</td>
                <td className="py-1 text-[#6E6E73]">{t(GROUPS[p.group] ?? '')}</td>
                <td className="px-3 py-1">
                  <span className={`rounded px-1.5 py-[1px] text-[11px] font-semibold ${BADGE[p.mode]}`}>{t(MODE_NAME[p.mode])}</span>
                </td>
              </tr>
            ))}
            {rows.length === 0 && !inRange && (
              <tr>
                <td colSpan={4} className="px-3 py-3 text-[#6E6E73]">
                  {t('Nenhuma porta deste modo bate com a busca.')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11.5px] text-[#6E6E73]" data-testid="ports-count">
        {tcp} TCP · {udp} UDP{needle ? ` ${t('com a busca')}` : ''}
        {mode === 'deep' && !needle ? ` ${t('+ a faixa de 1 a 1024')}` : ''}
      </p>
      <div className="mt-3 flex justify-end">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}
