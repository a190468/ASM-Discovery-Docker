import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { ApiError, type Api, type Approvals, type Device, type DeviceApproval, type MergeSuggestion, type MergeWhy } from '../api';
import { useFocusTrap } from '../focusTrap';
import { useLang } from '../i18n/i18n';
import { displayName } from '../model';

/**
 * Aparelhos autorizados (ApprovedWindow do v0.8.5): lista aprovada com o
 * cliente, novos desde a aprovação, não reconhecidos, possíveis duplicatas de
 * MAC privado e autorizados ausentes há 7 dias ou mais.
 */

const whyText: Record<MergeWhy, string> = {
  mdns: 'nome mDNS',
  hostname: 'hostname',
  name: 'nome detectado',
  vendor: 'fabricante',
  model: 'modelo',
  type: 'tipo',
  ports: 'portas',
  ip: 'IP',
  cards: 'as duas placas de rede respondem uma pelo endereço da outra',
};

/** Sugestão de juntar placas da mesma máquina (cabo e Wi-Fi), e não MAC privado. */
const isCards = (m: MergeSuggestion) => m.why.includes('cards');

const confText: Record<MergeSuggestion['confidence'], string> = { high: 'alta', medium: 'média', low: 'baixa' };

const WEEK_MS = 7 * 24 * 3600 * 1000;

type Dialog =
  | { kind: 'approveAll' }
  | { kind: 'authorize'; device: Device }
  | { kind: 'unrecognized'; device: Device }
  | { kind: 'remove'; device: Device }
  | { kind: 'merge'; merge: MergeSuggestion };

interface Props {
  api: Api;
  networkId: string;
  networkName: string;
  devices: Device[];
  canApprove: boolean;
  refreshKey: number;
  /** Chamado depois de cada mudança (o selo da barra lateral e a lista recarregam). */
  onChanged: () => void;
}

export function AuthorizedView({ api, networkId, networkName, devices, canApprove, refreshKey, onChanged }: Props) {
  const { t, lang } = useLang();
  const [data, setData] = useState<Approvals | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [showAll, setShowAll] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await api.approvals(networkId));
      setError(null);
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const fmt = new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', { dateStyle: 'short', timeStyle: 'short' });
  const when = (iso?: string) => (iso ? fmt.format(new Date(iso)) : '—');

  if (!data) {
    return error ? (
      <p role="alert" className="text-[13px] text-[#D70015]">
        {error}
      </p>
    ) : null;
  }

  const byId = new Map(devices.map((d) => [d.id, d]));
  const status = new Map<string, DeviceApproval>(data.devices.map((a) => [a.device_id, a]));
  const mergeOfNew = new Map(data.merges.map((m) => [m.new_id, m]));
  const name = (id: string) => {
    const d = byId.get(id);
    return d ? displayName(d, lang).text : id;
  };
  const weekAgo = Date.now() - WEEK_MS;
  const rowsWith = (pred: (d: Device, a: DeviceApproval) => boolean) =>
    devices.filter((d) => {
      const a = status.get(d.id);
      return a ? pred(d, a) : false;
    });
  const pending = rowsWith((d, a) => a.status === 'pending' && d.state !== 'absent');
  const unrecognized = rowsWith((_, a) => a.status === 'unrecognized');
  const gone = rowsWith((d, a) => a.status === 'authorized' && d.state === 'absent' && Date.parse(d.last_seen_at) < weekAgo);
  const authorized = rowsWith((_, a) => a.status === 'authorized');
  const allMerges = data.merges.filter((m) => byId.has(m.old_id) && byId.has(m.new_id));
  const merges = allMerges.filter((m) => !isCards(m));
  const cardMerges = allMerges.filter(isCards);
  const activeCount = devices.filter((d) => !d.is_agent).length;
  const { authorized: nOk, pending: nPend, unrecognized: nUnrec, absent: nGone } = data.counts;

  async function act(fn: () => Promise<unknown>): Promise<string | null> {
    try {
      await fn();
      setDialog(null);
      await load();
      onChanged();
      return null;
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) return t('Seu papel nesta rede não permite aprovar aparelhos.');
      return t('Não consegui falar com o servidor.');
    }
  }

  const subLine = (d: Device) => {
    const a = status.get(d.id);
    const parts: string[] = [];
    if (d.ip) parts.push(d.ip);
    if (d.state === 'absent') parts.push(t('último visto ') + when(d.last_seen_at));
    else parts.push(t('visto ') + when(a?.flagged_at || d.first_seen_at));
    if (d.ports.length > 0) parts.push(t('portas ') + d.ports.map((p) => (p.proto === 'udp' ? `${p.port}/udp` : String(p.port))).join(', '));
    if (d.owner) parts.push(t('resp. ') + d.owner);
    return parts.join(' · ');
  };

  const row = (d: Device, dot: string, buttons: ReactNode) => {
    const m = mergeOfNew.get(d.id);
    return (
      <li key={d.id} className="flex items-start gap-3 border-t border-[#ECECF0] px-4 py-3 first:border-t-0">
        <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: dot }} />
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13px] font-semibold text-[#1D1D1F]">
            {displayName(d, lang).text}
            {d.private_mac && t(' (MAC privado)')}
          </div>
          <div className="truncate text-[12px] text-[#6E6E73]">{subLine(d)}</div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {m ? (
              <span className="rounded-full bg-[#FFF2DF] px-2 text-[10.5px] font-semibold text-[#C46A00]">
                {t('Pode ser "')}
                {name(m.old_id)}
                {t('" · mesclar?')}
              </span>
            ) : (
              d.type && <span className="rounded-full bg-[#EEF0F4] px-2 text-[10.5px] font-semibold text-[#6E6E73]">{t(d.type)}</span>
            )}
          </div>
        </div>
        {canApprove && <div className="flex shrink-0 flex-wrap justify-end gap-1.5">{buttons}</div>}
      </li>
    );
  };

  const section = (title: string, items: ReactNode[]) =>
    items.length > 0 && (
      <section aria-label={title} className="flex flex-col gap-1.5">
        <h3 className="px-0.5 text-[10.5px] font-semibold tracking-wide text-[#6E6E73]">{title}</h3>
        <ul className="overflow-hidden rounded-2xl border border-[#E5E5EA] bg-white">{items}</ul>
      </section>
    );

  const authorizeBtn = (d: Device) => (
    <Pill key="a" primary onClick={() => setDialog({ kind: 'authorize', device: d })}>
      {t('Autorizar')}
    </Pill>
  );

  return (
    <div className="flex flex-col gap-5" data-testid="authorized">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Aparelhos autorizados')}</h2>
          <p className="text-[12px] text-[#6E6E73]">
            {networkName} ·{' '}
            {data.baseline
              ? `${t('aprovado em ')}${when(data.baseline.approved_at)}${data.baseline.approved_by ? t(' por ') + data.baseline.approved_by : ''}`
              : t('lista ainda não aprovada')}
          </p>
        </div>
        {canApprove && (
          <Pill primary disabled={activeCount === 0} onClick={() => setDialog({ kind: 'approveAll' })}>
            {data.baseline ? t('Nova aprovação…') : t('Aprovar todos os atuais…')}
          </Pill>
        )}
      </header>

      <div className="grid grid-cols-3 gap-2">
        <Counter label={t('AUTORIZADOS')} value={nOk} />
        <Counter
          label={t('NOVOS')}
          value={nPend + nUnrec}
          small={nUnrec > 0 ? `${nUnrec}${t(nUnrec === 1 ? ' não reconhecido' : ' não reconhecidos')}` : ''}
          color={nUnrec > 0 ? '#D70015' : nPend > 0 ? '#C46A00' : '#1D1D1F'}
        />
        <Counter label={t('AUSENTES')} value={nGone} small={t('há 7+ dias')} color="#6E6E73" />
      </div>

      {!data.baseline && (
        <div className="rounded-2xl bg-[#E8F1FF] p-4">
          <p className="text-[13px] font-semibold text-[#1D1D1F]">{t('A lista desta rede ainda não foi aprovada')}</p>
          <p className="mt-1 text-[12px] text-[#1D1D1F]">
            {t('Junte as duplicatas de MAC privado abaixo e clique em Aprovar todos os atuais com o cliente. Daí em diante, aparelho fora da lista gera aviso.')}
          </p>
        </div>
      )}

      {section(
        t('NOVOS DESDE A APROVAÇÃO'),
        pending.map((d) =>
          row(d, '#FF9500', [
            authorizeBtn(d),
            mergeOfNew.has(d.id) && (
              <Pill key="m" onClick={() => setDialog({ kind: 'merge', merge: mergeOfNew.get(d.id)! })}>
                {t('Mesclar…')}
              </Pill>
            ),
            <Pill key="n" danger onClick={() => setDialog({ kind: 'unrecognized', device: d })}>
              {t('Não reconheço')}
            </Pill>,
          ]),
        ),
      )}
      {section(
        t('NÃO RECONHECIDOS'),
        unrecognized.map((d) =>
          row(d, '#FF3B30', [
            authorizeBtn(d),
            <Pill key="r" onClick={() => setDialog({ kind: 'remove', device: d })}>
              {t('Retirar')}
            </Pill>,
          ]),
        ),
      )}
      {section(
        t('PARECE A MESMA MÁQUINA (DUAS PLACAS DE REDE)'),
        cardMerges.map((m) => {
          const o = byId.get(m.old_id)!;
          const n = byId.get(m.new_id)!;
          return (
            <li key={m.old_id + m.new_id} className="border-t border-[#ECECF0] px-4 py-3 first:border-t-0" data-testid="card-merge">
              <div className="flex items-center gap-3">
                <MergeBox title={displayName(o, lang).text} line1={o.ip} line2={o.mac} />
                <span className="text-[14px] text-[#6E6E73]">⇄</span>
                <MergeBox title={displayName(n, lang).text} line1={n.ip} line2={n.mac} />
              </div>
              <p className="mt-2 text-[12px] text-[#3A3A3C]">
                {t('Na varredura, as duas placas responderam pelo mesmo endereço IP. Isso costuma ser um computador ligado por cabo e Wi-Fi ao mesmo tempo. Também pode ser um repetidor de Wi-Fi com outro aparelho atrás dele.')}
              </p>
              <p className="mt-1 text-[12px] text-[#3A3A3C]">
                <b>{t('O que fazer: ')}</b>
                {t('confira na máquina se ela tem esses dois IPs (ip a no Linux, ipconfig no Windows). Se tiver, junte. Se não, marque como diferentes.')}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className="flex-1 text-[11.5px] text-[#6E6E73]">
                  {t('Confiança ')}
                  {t(confText[m.confidence])}
                </span>
                {canApprove && (
                  <>
                    <Pill primary onClick={() => setDialog({ kind: 'merge', merge: m })}>
                      {t('Juntar')}
                    </Pill>
                    <Pill onClick={() => void act(() => api.rejectMerge(networkId, m.old_id, m.new_id))}>{t('São diferentes')}</Pill>
                  </>
                )}
              </div>
            </li>
          );
        }),
      )}
      {section(
        t('POSSÍVEL MESMO APARELHO (MAC PRIVADO)'),
        merges.map((m) => {
          const o = byId.get(m.old_id)!;
          const n = byId.get(m.new_id)!;
          return (
            <li key={m.old_id + m.new_id} className="border-t border-[#ECECF0] px-4 py-3 first:border-t-0" data-testid="merge">
              <div className="flex items-center gap-3">
                <MergeBox title={displayName(o, lang).text} line1={`${o.mac}${t(' · fica')}`} line2={t('visto até ') + when(o.last_seen_at)} />
                <span className="text-[14px] text-[#6E6E73]">⇄</span>
                <MergeBox title={displayName(n, lang).text} line1={`${n.mac}${t(' · novo')}`} line2={t('desde ') + when(n.first_seen_at)} />
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className="flex-1 text-[11.5px] text-[#6E6E73]">
                  {t('Bate: ')}
                  {m.why.map((w) => t(whyText[w])).join(', ')}
                  {t(' · confiança ')}
                  {t(confText[m.confidence])}
                </span>
                {canApprove && (
                  <>
                    <Pill primary onClick={() => setDialog({ kind: 'merge', merge: m })}>
                      {t('Mesclar')}
                    </Pill>
                    <Pill onClick={() => void act(() => api.rejectMerge(networkId, m.old_id, m.new_id))}>{t('São diferentes')}</Pill>
                  </>
                )}
              </div>
            </li>
          );
        }),
      )}
      {section(
        t('AUSENTES HÁ 7 DIAS OU MAIS'),
        gone.map((d) =>
          row(d, '#8E8E93', [
            <Pill key="r" onClick={() => setDialog({ kind: 'remove', device: d })}>
              {t('Retirar da lista')}
            </Pill>,
          ]),
        ),
      )}

      <section className="flex flex-col gap-1.5">
        <button
          type="button"
          aria-expanded={showAll}
          onClick={() => setShowAll((v) => !v)}
          className="self-start px-0.5 text-[10.5px] font-semibold tracking-wide text-[#6E6E73]"
        >
          {t('TODOS OS AUTORIZADOS (')}
          {authorized.length}){'  '}
          {showAll ? '▾' : '▸'}
        </button>
        {showAll &&
          (authorized.length === 0 ? (
            <p className="text-[12px] text-[#6E6E73]">{t('Nenhum aparelho autorizado nesta rede.')}</p>
          ) : (
            <ul className="overflow-hidden rounded-2xl border border-[#E5E5EA] bg-white" aria-label={t('Autorizados')}>
              {authorized.map((d) => (
                <li key={d.id} className="flex gap-3 border-t border-[#ECECF0] px-4 py-2 text-[12.5px] first:border-t-0">
                  <span className="w-[45%] truncate font-medium text-[#1D1D1F]">{displayName(d, lang).text}</span>
                  <span className="truncate text-[#6E6E73]">
                    {d.ip}
                    {d.owner && ` · ${d.owner}`}
                    {d.state === 'absent' && t(' · ausente')}
                  </span>
                </li>
              ))}
            </ul>
          ))}
      </section>

      <p className="text-[11.5px] text-[#86868B]">
        {t(
          'Aparelho novo avisa no sino e entra em Riscos da rede como "aparelho fora da lista aprovada" (médio). Só dá para juntar registros que nunca estiveram online ao mesmo tempo, ou placas da mesma máquina.',
        )}
      </p>

      {dialog && (
        <ApprovalDialog
          dialog={dialog}
          activeCount={activeCount}
          baselineAt={data.baseline ? when(data.baseline.approved_at) : ''}
          name={name}
          device={(id) => byId.get(id)}
          onCancel={() => setDialog(null)}
          onSubmit={(f) => {
            switch (dialog.kind) {
              case 'approveAll':
                return act(() => api.approveAll(networkId, { approved_by: f.a, technician: f.b, note: f.c }));
              case 'authorize':
                return act(() =>
                  api.setApproval(dialog.device.id, { status: 'authorized', name: f.a, owner: f.b, decided_by: f.b, note: f.c }),
                );
              case 'unrecognized':
                return act(() => api.setApproval(dialog.device.id, { status: 'unrecognized', decided_by: f.a, note: f.c }));
              case 'remove':
                return act(() => api.setApproval(dialog.device.id, { status: 'removed' }));
              case 'merge':
                return act(() => api.merge(networkId, { from: dialog.merge.new_id, to: dialog.merge.old_id, why: dialog.merge.why }));
            }
          }}
        />
      )}
    </div>
  );
}

export function Counter({ label, value, small, color = '#1D1D1F' }: { label: string; value: number; small?: string; color?: string }) {
  return (
    <article aria-label={label} className="rounded-[20px] border border-[#E5E5EA] bg-white px-3 py-2.5">
      <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73]">{label}</div>
      <div className="text-[24px] font-semibold" style={{ color }}>
        {value}
      </div>
      {small && <div className="text-[11px] text-[#86868B]">{small}</div>}
    </article>
  );
}

function MergeBox({ title, line1, line2 }: { title: string; line1: string; line2: string }) {
  return (
    <div className="min-w-0 flex-1 rounded-xl border border-[#E5E5EA] px-2.5 py-1.5">
      <div className="truncate text-[12.5px] font-semibold text-[#1D1D1F]">{title}</div>
      <div className="truncate text-[11px] text-[#6E6E73]">{line1}</div>
      <div className="truncate text-[11px] text-[#6E6E73]">{line2}</div>
    </div>
  );
}

export function Pill({
  children,
  onClick,
  primary,
  danger,
  disabled,
}: {
  children: ReactNode;
  onClick: () => void;
  primary?: boolean;
  danger?: boolean;
  disabled?: boolean;
}) {
  const cls = primary
    ? 'bg-[#007AFF] text-white disabled:opacity-40'
    : `border border-[#D0D0D6] bg-white ${danger ? 'text-[#D70015]' : 'text-[#1D1D1F]'} hover:bg-[#F2F2F7]`;
  return (
    <button type="button" disabled={disabled} onClick={onClick} className={`rounded-[10px] px-[11px] py-1 text-[12px] ${cls}`}>
      {children}
    </button>
  );
}

interface Fields {
  a: string;
  b: string;
  c: string;
}

/** Diálogos do original (ApproveDialog e MessageDialog), com os mesmos textos. */
function ApprovalDialog({
  dialog,
  activeCount,
  baselineAt,
  name,
  device,
  onCancel,
  onSubmit,
}: {
  dialog: Dialog;
  activeCount: number;
  baselineAt: string;
  name: (id: string) => string;
  device: (id: string) => Device | undefined;
  onCancel: () => void;
  onSubmit: (f: Fields) => Promise<string | null>;
}) {
  const { t, lang } = useLang();
  const box = useFocusTrap<HTMLFormElement>();
  const init: Fields =
    dialog.kind === 'authorize' ? { a: dialog.device.name, b: dialog.device.owner, c: '' } : { a: '', b: '', c: '' };
  const [f, setF] = useState<Fields>(init);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  let title = '';
  let text = '';
  let labels: [string, string | null, string | null] | null = null;
  let ok = '';
  let required = false;
  switch (dialog.kind) {
    case 'approveAll':
      title = t('Aprovar os aparelhos atuais?');
      text =
        (baselineAt ? `${t('Substitui a aprovação de ')}${baselineAt}. ` : '') +
        `${t('Todos os aparelhos ativos desta rede (')}${activeCount}${t(') entram na lista, menos os marcados como não reconhecidos. ')}` +
        t('Antes, junte as duplicatas de MAC privado: senão cada celular vira um aparelho a mais. Faça isso com o cliente.');
      labels = [t('Aprovado por (cliente)'), t('Técnico'), t('Observação (opcional)')];
      ok = t('Aprovar');
      break;
    case 'authorize':
      title = `${t('Autorizar ')}${displayName(dialog.device, lang).text}?`;
      text = t('Dê um nome que o cliente reconheça e diga de quem é. O aparelho entra na lista aprovada e o aviso some da Central de riscos.');
      labels = [t('Nome'), t('Responsável'), t('Observação (opcional)')];
      ok = t('Autorizar');
      required = true;
      break;
    case 'unrecognized':
      title = `${t('Ninguém reconhece ')}${displayName(dialog.device, lang).text}?`;
      text = `${t('Vira um achado alto na Central de riscos até ser resolvido. O que fazer: bloquear o MAC ')}${dialog.device.mac}${t(' no roteador e trocar a senha do Wi-Fi.')}`;
      labels = [t('Quem conferiu'), null, t('Observação (opcional)')];
      ok = t('Marcar como não reconhecido');
      break;
    case 'remove':
      title = `${t('Retirar ')}${displayName(dialog.device, lang).text}${t(' da lista?')}`;
      text = t('O aparelho sai da lista aprovada. Se voltar à rede, aparece de novo como novo. O histórico continua guardado.');
      ok = t('Retirar');
      break;
    case 'merge': {
      const m = dialog.merge;
      title = `${t('Juntar "')}${name(m.new_id)}${t('" com "')}${name(m.old_id)}"?`;
      const n = device(m.new_id);
      if (isCards(m)) {
        const o = device(m.old_id);
        text =
          `${t('Os dois viram um aparelho só, com os IPs ')}${o?.ip ?? ''}${t(' e ')}${n?.ip ?? ''}. ` +
          `${t('Ficam o nome, o responsável e a aprovação de ')}${name(m.old_id)}${t('. As portas e os riscos dos dois são somados, e o histórico dos dois aparece junto. Não dá para separar depois.')}`;
        ok = t('Juntar');
        break;
      }
      text =
        `${t('Bate: ')}${m.why.map((w) => t(whyText[w])).join(', ')}` +
        `${t('. O registro antigo fica com nome, responsável, aprovação e histórico, e passa a ter o IP e o MAC atuais (')}` +
        `${n?.ip ?? ''} · ${n?.mac ?? ''}` +
        t('). O registro novo não é apagado: o histórico dele aparece junto.');
      ok = t('Mesclar');
      break;
    }
  }
  const missing = required && (!f.a.trim() || !f.b.trim());

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (missing) return;
    setBusy(true);
    setError(await onSubmit(f));
    setBusy(false);
  }

  const field = (key: keyof Fields, label: string | null) =>
    label && (
      <label key={key} className="flex flex-col gap-1 text-[12px] text-[#6E6E73]">
        {label}
        <input
          value={f[key]}
          maxLength={200}
          onChange={(e) => setF({ ...f, [key]: e.target.value })}
          className="rounded-lg border border-[#D2D2D7] px-2 py-1 text-[13px] text-[#1D1D1F]"
        />
      </label>
    );

  return (
    <div className="fixed inset-0 z-20 flex items-center justify-center bg-black/30 p-4">
      <form ref={box} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} onSubmit={(e) => void submit(e)} className="w-full max-w-md rounded-2xl bg-white p-5 shadow-xl outline-none">
        <h3 className="text-[14px] font-semibold text-[#1D1D1F]">{title}</h3>
        <p className="mt-2 text-[12.5px] text-[#3A3A3C]">{text}</p>
        {labels && (
          <div className="mt-3 flex flex-col gap-2">
            {field('a', labels[0])}
            {field('b', labels[1])}
            {field('c', labels[2])}
          </div>
        )}
        {error && (
          <p role="alert" className="mt-3 text-[12px] text-[#D70015]">
            {error}
          </p>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" onClick={onCancel} className="rounded-[10px] border border-[#D0D0D6] px-3 py-1 text-[12.5px]">
            {t('Cancelar')}
          </button>
          <button type="submit" disabled={busy || missing} className="rounded-[10px] bg-[#007AFF] px-3 py-1 text-[12.5px] text-white disabled:opacity-40">
            {ok}
          </button>
        </div>
      </form>
    </div>
  );
}
