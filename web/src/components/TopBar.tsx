import type { NetworkRole } from '../api';
import { useLang } from '../i18n/i18n';
import { networkLabel, type Filter } from '../model';
import { LangToggle } from './LangToggle';

interface Props {
  networks: NetworkRole[];
  networkId: string;
  onNetwork: (id: string) => void;
  canScan: boolean;
  scanning: boolean;
  onScan: () => void;
  query: string;
  onQuery: (q: string) => void;
  filter: Filter;
  onFilter: (f: Filter) => void;
  counts: Record<Filter, number>;
  username: string;
  onLogout: () => void;
}

/** Barra superior (TopBarView do v0.8.5), só com os controles do Marco 1. */
export function TopBar(p: Props) {
  const { t, lang } = useLang();
  const filters: { key: Filter; label: string; tip: string }[] = [
    { key: 'all', label: t('Todos'), tip: t('Mostrar todos os aparelhos') },
    // "Online" e "Offline" não passam pelo Tr no original.
    { key: 'online', label: 'Online', tip: t('Mostrar só os aparelhos online') },
    { key: 'offline', label: 'Offline', tip: t('Mostrar só os ausentes e os que estão só no roteador') },
  ];
  return (
    <header className="flex flex-wrap items-center gap-3 border-b border-[#DCDCE1] bg-[#FBFBFD] px-5 py-3">
      {p.networks.length > 1 ? (
        <select
          aria-label={t('Rede')}
          value={p.networkId}
          onChange={(e) => p.onNetwork(e.target.value)}
          className="rounded-full border border-[#D2D2D7] bg-white px-3 py-1 text-[13px] font-medium"
        >
          {p.networks.map((n) => (
            <option key={n.id} value={n.id}>
              {networkLabel(n, lang)}
            </option>
          ))}
        </select>
      ) : (
        <span className="rounded-full border border-[#E5E5EA] bg-white px-3 py-1 text-[13px] font-medium text-[#1D1D1F]">
          {networkLabel(p.networks[0], lang)}
        </span>
      )}

      <button
        type="button"
        onClick={p.onScan}
        disabled={!p.canScan || p.scanning}
        title={p.canScan ? t('Procurar aparelhos na rede agora') : t('Seu papel nesta rede não permite varrer.')}
        className="rounded-lg bg-[#1468E8] px-3.5 py-1.5 text-[13px] font-semibold text-white hover:bg-[#0F5BCC] active:bg-[#0F5BCC] disabled:cursor-default disabled:opacity-60"
      >
        {p.scanning ? t('Varrendo…') : p.canScan ? t('Varrer agora') : t('Modo leitura')}
      </button>

      <div className="flex overflow-hidden rounded-lg border border-[#D2D2D7] text-[12px]" role="group" aria-label={t('Filtro')}>
        {filters.map((f) => (
          <button
            key={f.key}
            type="button"
            title={f.tip}
            aria-pressed={p.filter === f.key}
            onClick={() => p.onFilter(f.key)}
            className={`px-3 py-1 ${p.filter === f.key ? 'bg-[#1E7BFF] font-semibold text-white' : 'bg-white text-[#1D1D1F] hover:bg-[#F2F2F7]'}`}
          >
            {f.label} <span className={p.filter === f.key ? 'text-white/80' : 'text-[#86868B]'}>{p.counts[f.key]}</span>
          </button>
        ))}
      </div>

      <input
        type="search"
        value={p.query}
        onChange={(e) => p.onQuery(e.target.value)}
        placeholder={t('Buscar nome, tipo, IP…')}
        title={t('Busca no nome, tipo, IP, MAC, fabricante, cômodo e responsável')}
        aria-label={t('Buscar nome, tipo, IP…')}
        className="min-w-48 flex-1 rounded-lg border border-[#D2D2D7] bg-white px-3 py-1.5 text-[13px] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
      />

      <LangToggle />
      <div className="flex items-center gap-2 text-[12px] text-[#6E6E73]">
        <span className="max-w-32 truncate">{p.username}</span>
        <button
          type="button"
          onClick={p.onLogout}
          title={t('Encerrar a sessão')}
          className="rounded-md border border-[#D2D2D7] bg-white px-2 py-1 font-medium text-[#1D1D1F] hover:bg-[#F2F2F7]"
        >
          {t('Sair')}
        </button>
      </div>
    </header>
  );
}
