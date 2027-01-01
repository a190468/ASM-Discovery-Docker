import { useState } from 'react';
import type { Device, PriorityItem } from '../api';
import { highQuestions } from '../criticality';
import { useLang } from '../i18n/i18n';
import { priorityLabel, priorityReason } from '../priorities';
import { Tag, Tags } from './Tag';
import { displayName, grouped, groupOf, isOffline, isOnline, rttBars, rttLabel, vendorText, type GroupKey } from '../model';

const collapsedKey = 'asm.grupos_recolhidos';

function loadCollapsed(): Set<GroupKey> {
  try {
    const v = localStorage.getItem(collapsedKey);
    return new Set((v ?? 'fora').split(',').filter(Boolean) as GroupKey[]);
  } catch {
    return new Set(['fora']);
  }
}

interface Props {
  devices: Device[];
  selected: string | null;
  onSelect: (id: string) => void;
  onOpen: (id: string) => void;
  /** Marca ou desmarca o favorito. Sem ela (só consulta), a estrela não clica. */
  onFavorite?: (id: string, favorite: boolean) => void;
  emptyText: string;
  /** Pior item da fila de prioridades de cada aparelho. */
  priorities?: Record<string, PriorityItem>;
}

/** Lista agrupada (DeviceCardList do v0.8.5). Ausentes começa recolhido. */
export function DeviceList({ devices, selected, onSelect, onOpen, onFavorite, emptyText, priorities = {} }: Props) {
  const { t } = useLang();
  const [collapsed, setCollapsed] = useState<Set<GroupKey>>(loadCollapsed);

  function toggle(k: GroupKey) {
    const next = new Set(collapsed);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    setCollapsed(next);
    try {
      localStorage.setItem(collapsedKey, [...next].join(','));
    } catch {
      /* ignora */
    }
  }

  const gs = grouped(devices);
  if (gs.length === 0) {
    return <p className="rounded-xl border border-dashed border-[#D2D2D7] p-8 text-center text-[13px] text-[#6E6E73]">{emptyText}</p>;
  }
  return (
    // Números tabulares: IPs, contagens e horários alinhados em qualquer fonte.
    <div className="flex flex-col gap-4 tabular-nums">
      {gs.map((g) => {
        const open = !collapsed.has(g.key);
        return (
          <section key={g.key} aria-label={t(g.label)} data-group={g.key}>
            <button
              type="button"
              onClick={() => toggle(g.key)}
              aria-expanded={open}
              className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-[#1D1D1F]"
            >
              <span className="w-3 text-[10px] text-[#86868B]">{open ? '▼' : '▶'}</span>
              {t(g.label)}
              <span className="rounded-full bg-[#EEF0F4] px-1.5 text-[11px] font-semibold text-[#6E6E73]">{g.devices.length}</span>
            </button>
            {open && (
              <ul role="listbox" aria-label={t(g.label)} className="overflow-hidden rounded-xl border border-[#E5E5EA] bg-white">
                {g.devices.map((d, i) => (
                  <Row
                    key={d.id}
                    d={d}
                    priority={priorities[d.id]}
                    first={i === 0}
                    selected={selected === d.id}
                    onSelect={() => onSelect(d.id)}
                    onOpen={() => onOpen(d.id)}
                    onFavorite={onFavorite && (() => onFavorite(d.id, !d.favorite))}
                  />
                ))}
              </ul>
            )}
          </section>
        );
      })}
    </div>
  );
}

export const icons: Record<GroupKey, string> = {
  rede: 'M4 15h16v4H4zM7 17h.01M12 5a9 9 0 0 1 6.4 2.6M12 9a5 5 0 0 1 3.5 1.5M12 13v2',
  celulares: 'M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM11 18h2',
  computadores: 'M4 5h16v10H4zM2 19h20',
  casa: 'M3 6h18v11H3zM9 21h6',
  outros: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17h.01',
  fora: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17h.01',
};

function Badge({ children, tone }: { children: string; tone: 'blue' | 'grey' | 'orange' }) {
  const cls = {
    blue: 'bg-[#E8F1FF] text-[#1E7BFF]',
    grey: 'bg-[#EEF0F4] text-[#6E6E73]',
    orange: 'bg-[#FFF2DF] text-[#C46A00]',
  }[tone];
  return <span className={`rounded-full px-1.5 py-px text-[9px] font-bold tracking-wide ${cls}`}>{children}</span>;
}

const maxChips = 6;

function Row({
  d,
  priority,
  first,
  selected,
  onSelect,
  onOpen,
  onFavorite,
}: {
  d: Device;
  priority?: PriorityItem;
  first: boolean;
  selected: boolean;
  onSelect: () => void;
  onOpen: () => void;
  onFavorite?: () => void;
}) {
  const { t, lang } = useLang();
  const name = displayName(d, lang);
  const extraIPs = (d.cards ?? []).filter((c) => c.present && c.ip !== d.ip).map((c) => c.ip);
  const high = highQuestions(d);
  // Só o que pede ação: as duas classes de baixo ficam na tela Prioridades.
  const urgent = priority && (priority.class === 'act' || priority.class === 'attend') ? priority : null;
  const offline = isOffline(d);
  const unknown = d.state === 'unknown';
  const dim = offline || unknown;
  const grp = groupOf(d);
  const ports = [...d.ports.filter((p) => p.proto === 'tcp'), ...d.ports.filter((p) => p.proto === 'udp')];
  const shown = ports.slice(0, maxChips);
  const muted = selected ? 'text-white/80' : 'text-[#6E6E73]';

  return (
    <li
      className={`grid cursor-default grid-cols-[18px_18px_24px_minmax(0,3fr)_minmax(0,1fr)_minmax(0,1.2fr)_minmax(0,0.8fr)_minmax(0,2fr)_88px] items-center gap-2 px-3 py-2.5 text-[13px] ${
        first ? '' : 'border-t border-[#ECECF0]'
      } ${selected ? 'bg-[rgba(30,123,255,0.86)] text-white' : 'hover:bg-[#F7F7FA]'}`}
      onClick={onSelect}
      onDoubleClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === 'Enter') onOpen();
        if (e.key === ' ') {
          e.preventDefault();
          onSelect();
        }
      }}
      tabIndex={0}
      aria-selected={selected}
      role="option"
      data-testid="device-row"
      data-ip={d.ip}
    >
      <span
        title={unknown ? t('Agente offline: estado desconhecido') : undefined}
        className={`h-2.5 w-2.5 rounded-full ${isOnline(d) ? 'bg-[#30D158] shadow-[0_0_0_3px_rgba(48,209,88,0.2)]' : 'bg-[#8E8E93]'}`}
      />
      <Star on={d.favorite} name={name.text} selected={selected} onToggle={onFavorite} />
      <svg
        viewBox="0 0 24 24"
        width="20"
        height="20"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        className={muted}
        aria-hidden
      >
        <path d={icons[grp]} />
      </svg>
      <span className="flex min-w-0 items-center gap-1.5">
        <span
          className={`truncate ${name.placeholder ? `italic ${selected ? 'text-white/85' : 'text-[#86868B]'}` : 'font-semibold'} ${dim && !selected ? 'text-[#86868B]' : ''}`}
          data-testid="device-name"
        >
          {name.text}
        </span>
        {d.is_gateway && <Badge tone="blue">GATEWAY</Badge>}
        {!!d.same_mac?.length && (
          <span className="flex cursor-help" title={t('Outro aparelho responde com o mesmo endereço MAC. Abra o histórico para ver qual e o que fazer.')}>
            <Badge tone="grey">{t('MESMO MAC')}</Badge>
          </span>
        )}
        {d.is_agent && <Badge tone="grey">{t('AGENTE')}</Badge>}
        {offline && <Badge tone="grey">{t('AUSENTE')}</Badge>}
        {unknown && <Badge tone="grey">{t('DESCONHECIDO')}</Badge>}
        {(urgent || high.length > 0) && (
          <Tags>
            {urgent && (
              <Tag
                tone={urgent.class === 'act' ? 'danger' : 'alert'}
                selected={selected}
                title={`${urgent.cve}: ${priorityReason(urgent, t)} ${t('Veja a fila em Prioridades.')}`}
              >
                {t(priorityLabel[urgent.class])}
              </Tag>
            )}
            {high.length > 0 && (
              <Tag
                tone="alert"
                selected={selected}
                title={
                  t('Este aparelho é muito importante para a empresa. ') +
                  high.map((q) => `${t(q.short)}: ${d[q.note] || t('Alta')}. `).join('') +
                  t('Não quer dizer que ele está com problema.')
                }
              >
                {t('Impacto alto')}
              </Tag>
            )}
          </Tags>
        )}
      </span>
      <span className={`truncate font-mono text-[11.5px] ${selected ? '' : 'text-[#1D1D1F]'}`}>
        {d.ip || '—'}
        {!!extraIPs.length && (
          <span className="cursor-help font-semibold" title={t('Este aparelho tem mais de uma placa de rede. Outros IPs: ') + extraIPs.join(', ')}>
            {' '}
            +{extraIPs.length}
          </span>
        )}
      </span>
      <span className={`truncate text-[12px] ${muted}`}>{vendorText(d, lang)}</span>
      <span className={`truncate text-[12px] ${muted}`}>{d.room || '—'}</span>
      <span className="flex min-w-0 flex-wrap gap-1" data-testid="port-chips">
        {d.ports_checked_at &&
          shown.map((p) => (
            <span
              key={p.proto + p.port}
              className={`rounded-full px-1.5 text-[10.5px] leading-[18px] font-bold ${
                p.proto === 'tcp' ? 'bg-[#E3F7E8] text-[#1F8A3B]' : 'bg-[#E3EEFC] text-[#1F5FBF]'
              }`}
            >
              {p.proto === 'udp' ? `${p.port}/udp` : p.port}
            </span>
          ))}
        {d.ports_checked_at && ports.length > maxChips && (
          <span className={`text-[10.5px] leading-[18px] font-bold ${muted}`}>+{ports.length - maxChips}</span>
        )}
      </span>
      <Rtt d={d} selected={selected} />
    </li>
  );
}

/** Estrela de favorito. Clicar nela não seleciona nem abre o aparelho. */
function Star({ on, name, selected, onToggle }: { on: boolean; name: string; selected: boolean; onToggle?: () => void }) {
  const { t } = useLang();
  const color = on ? 'text-[#FF9F0A]' : selected ? 'text-white/70' : 'text-[#AEAEB2]';
  if (!onToggle) {
    return (
      <span className={color} role="img" aria-label={on ? t('Favorito') : undefined} aria-hidden={!on}>
        {on ? '★' : '☆'}
      </span>
    );
  }
  return (
    <button
      type="button"
      aria-pressed={on}
      aria-label={`${t('Favorito')}: ${name}`}
      title={
        t(on ? 'Favorito. Clique para desmarcar. ' : 'Marcar como favorito. ') +
        t('É só uma marca para achar o aparelho mais rápido, e vale para todos que veem esta rede. Não é a criticidade.')
      }
      onClick={(e) => {
        e.stopPropagation();
        onToggle();
      }}
      onDoubleClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
      // Margem negativa: área de clique maior que o desenho, sem mexer nas colunas.
      className={`-m-1.5 cursor-pointer rounded p-1.5 leading-none ${color} hover:text-[#FF9F0A]`}
    >
      {on ? '★' : '☆'}
    </button>
  );
}

function Rtt({ d, selected }: { d: Device; selected: boolean }) {
  const { t } = useLang();
  if (d.rtt_ms == null) {
    return (
      <span className={`text-right text-[11.5px] ${selected ? 'text-white/70' : 'text-[#C7C7CC]'}`}>
        {isOffline(d) || d.state === 'unknown' ? '—' : t('sem resposta')}
      </span>
    );
  }
  const { bars, color } = rttBars(d.rtt_ms);
  return (
    <span className="flex items-center justify-end gap-1.5 text-[12px] font-semibold">
      {rttLabel(d.rtt_ms)}
      <span className="flex items-end gap-[2px]" aria-hidden>
        {[1, 2, 3].map((i) => (
          <span key={i} className="w-[3px] rounded-sm" style={{ height: 3 + i * 3, background: i <= bars ? color : '#E0E0E5' }} />
        ))}
      </span>
    </span>
  );
}
