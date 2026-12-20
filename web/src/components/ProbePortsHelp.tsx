import { useState } from 'react';
import type { ProbeMode } from '../api';
import { useLang } from '../i18n/i18n';
import data from '../probePorts.json';
import { btn, Modal } from './Dialogs';

/** Portas do catálogo do agente (gerado de agent/internal/prober/catalog.yaml). */
export interface CatalogPort {
  port: number;
  proto: 'tcp' | 'udp';
  service: string;
  why: string;
  mode: ProbeMode;
  group: string;
}

export const PORTS = data.ports as CatalogPort[];
export const GROUPS = data.groups as Record<string, string>;
const RANK: Record<ProbeMode, number> = { quick: 0, standard: 1, deep: 2 };
export const MODE_NAME: Record<ProbeMode, string> = { quick: 'Rápido', standard: 'Padrão', deep: 'Profundo' };

/** Nome curto da porta: o trecho do "why" antes de ":", ";" ou ". ". */
export function shortName(p: CatalogPort): string {
  const s = p.why.split(/[:;]|\. /)[0]!.trim();
  return s.length > 34 ? s.slice(0, 32) + '…' : s;
}

/** Portas que o modo soma ao anterior, por grupo, na ordem dos grupos. */
export function addedByGroup(mode: ProbeMode): [string, CatalogPort[]][] {
  const out: [string, CatalogPort[]][] = [];
  for (const g of Object.keys(GROUPS)) {
    const ps = PORTS.filter((p) => p.mode === mode && p.group === g).sort((a, b) => a.port - b.port);
    if (ps.length) out.push([g, ps]);
  }
  return out;
}

const chip = (p: CatalogPort) => (
  <span
    key={p.proto + p.port}
    title={p.why}
    className={`inline-flex items-center gap-1 rounded-md px-1.5 py-[1px] text-[11.5px] ${
      p.proto === 'udp' ? 'bg-[#EEF0FF] text-[#3A3FA8]' : 'bg-[#F2F2F7] text-[#1D1D1F]'
    }`}
  >
    <b className="tabular-nums">
      {p.port}
      {p.proto === 'udp' && '/udp'}
    </b>
    <span className="text-[#6E6E73]">{shortName(p)}</span>
  </span>
);

/** Lista agrupada do que o modo soma (usada pelas opções A e B). */
function ModeList({ mode }: { mode: ProbeMode }) {
  const { t } = useLang();
  const intro =
    mode === 'quick'
      ? t('As portas mais comuns em casa (lista da v0.8.5):')
      : mode === 'standard'
        ? t('Tudo do Rápido, mais:')
        : t('Tudo do Padrão, mais:');
  return (
    <div className="text-[12px]">
      <p className="text-[#3A3A3C]">{intro}</p>
      {mode === 'deep' && (
        <p className="mt-1.5 rounded-md bg-[#F2F2F7] px-2 py-1.5 text-[#1D1D1F]">
          <b>{t('Todas as portas TCP de 1 a 1024')}</b>{' '}
          <span className="text-[#6E6E73]">
            {t('(as "portas conhecidas" da internet, cerca de 990 que ainda não estavam no Padrão)')}
          </span>
        </p>
      )}
      {addedByGroup(mode).map(([g, ps]) => (
        <div key={g} className="mt-2">
          <div className="text-[11px] font-semibold text-[#6E6E73]">{t(GROUPS[g]!)}</div>
          <div className="mt-1 flex flex-wrap gap-1">{ps.map(chip)}</div>
        </div>
      ))}
    </div>
  );
}

export const helpBtn =
  'inline-flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full border border-[#C7C7CC] bg-white text-[11px] font-bold leading-none text-[#6E6E73] hover:border-[#1E7BFF] hover:text-[#1E7BFF]';

/** Opção A: balão sobre o cartão do modo. */
export function ModePopover({ mode, onClose }: { mode: ProbeMode; onClose: () => void }) {
  const { t } = useLang();
  const n = PORTS.filter((p) => RANK[p.mode] <= RANK[mode]);
  return (
    <div
      role="dialog"
      aria-label={`${t('Portas do modo')} ${t(MODE_NAME[mode])}`}
      className="absolute left-0 right-0 top-full z-10 mt-2 max-h-[300px] overflow-y-auto rounded-xl border border-[#D2D2D7] bg-white p-3 shadow-xl"
    >
      <div className="flex items-start justify-between gap-2">
        <b className="text-[13px] text-[#1D1D1F]">
          {t(MODE_NAME[mode])}: {mode === 'deep' ? t('cerca de 1.240') : n.filter((p) => p.proto === 'tcp').length} TCP ·{' '}
          {n.filter((p) => p.proto === 'udp').length} UDP
        </b>
        <button type="button" aria-label={t('Fechar')} className="text-[#6E6E73]" onClick={onClose}>
          ✕
        </button>
      </div>
      <div className="mt-1.5">
        <ModeList mode={mode} />
      </div>
    </div>
  );
}

/** Opção B: painel que abre embaixo dos modos e segue o modo escolhido. */
export function ModePanel({ mode }: { mode: ProbeMode }) {
  return (
    <div className="mt-2 max-h-[260px] overflow-y-auto rounded-xl border border-[#E5E5EA] bg-white px-3 py-2.5" data-testid="probe-ports-panel">
      <ModeList mode={mode} />
    </div>
  );
}

/** Opção C: janela própria com tabela, busca e filtro por modo. */
export function PortsWindow({ initial, onClose }: { initial: ProbeMode; onClose: () => void }) {
  const { t } = useLang();
  const [mode, setMode] = useState<ProbeMode>(initial);
  const [q, setQ] = useState('');
  const needle = q.trim().toLowerCase();
  const rows = PORTS.filter((p) => RANK[p.mode] <= RANK[mode])
    .filter((p) => !needle || String(p.port).includes(needle) || p.why.toLowerCase().includes(needle) || t(GROUPS[p.group]!).toLowerCase().includes(needle))
    .sort((a, b) => (a.proto === b.proto ? a.port - b.port : a.proto === 'tcp' ? -1 : 1));
  const badge = (m: ProbeMode) =>
    ({ quick: 'bg-[#E3F5E8] text-[#1E7B34]', standard: 'bg-[#E8F1FF] text-[#1E5FBF]', deep: 'bg-[#F3E8FF] text-[#7A3FB8]' })[m];
  return (
    <Modal label={t('Portas de cada modo')} onClose={onClose} width={640}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Portas de cada modo')}</h2>
      <p className="text-[12px] text-[#6E6E73]">
        {t('Cada modo inclui as portas do anterior. Passe o mouse numa linha para ver para que a porta costuma servir.')}
      </p>
      <div className="mt-3 flex items-center gap-2">
        <div className="flex rounded-lg bg-[#E5E5EA] p-0.5 text-[12px]">
          {(['quick', 'standard', 'deep'] as ProbeMode[]).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={mode === m}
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
          placeholder={t('Buscar porta, serviço ou tipo de aparelho')}
          className="h-7 flex-1 rounded-md border border-[#D2D2D7] bg-white px-2 text-[12.5px]"
        />
      </div>
      {mode === 'deep' && (
        <p className="mt-2 rounded-md bg-[#F3E8FF] px-2.5 py-1.5 text-[12px] text-[#5B2A91]">
          {t('O Profundo também sonda todas as portas TCP de 1 a 1024, além das listadas abaixo.')}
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
                <td className="py-1 text-[#1D1D1F]">{shortName(p)}</td>
                <td className="py-1 text-[#6E6E73]">{t(GROUPS[p.group]!)}</td>
                <td className="px-3 py-1">
                  <span className={`rounded px-1.5 py-[1px] text-[11px] font-semibold ${badge(p.mode)}`}>{t(MODE_NAME[p.mode])}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11.5px] text-[#6E6E73]">
        {rows.length} {t('portas na lista')}
      </p>
      <div className="mt-3 flex justify-end">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}
