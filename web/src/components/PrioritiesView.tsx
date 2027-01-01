import { useEffect, useState, type ReactNode } from 'react';
import { ApiError, type Api, type Priorities, type PriorityClass, type PriorityItem } from '../api';
import { useLang } from '../i18n/i18n';
import { priorityAction, priorityColor, priorityLabel, priorityOrder, priorityReason, priorityWhy } from '../priorities';
import { Counter, Pill } from './AuthorizedView';
import { btn, btnPrimary, Modal } from './Dialogs';

interface Props {
  api: Api;
  networkId: string;
  data: Priorities | null;
  failed: boolean;
  /** scan.run: pode buscar os dados das falhas na internet. */
  canRefresh: boolean;
  onReload: () => void;
  onDevice: (id: string) => void;
  onOpenRisks: () => void;
}

/** Prioridades: a fila do que corrigir primeiro, por regra fixa e sem IA. */
export function PrioritiesView({ api, networkId, data, failed, canRefresh, onReload, onDevice, onOpenRisks }: Props) {
  const { t, lang } = useLang();
  const [open, setOpen] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Enquanto o servidor busca os dados, relê a fila.
  useEffect(() => {
    if (!data?.running) return;
    const id = setTimeout(onReload, 1500);
    return () => clearTimeout(id);
  }, [data, onReload]);

  if (!data) {
    return failed ? (
      <p role="alert" className="text-[13px] text-[#D70015]">
        {t('Não consegui falar com o servidor.')}
      </p>
    ) : null;
  }

  async function refresh() {
    setAsking(false);
    setNotice(null);
    try {
      await api.refreshPriorities(networkId);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'running') setNotice(t('Já há uma atualização em andamento. Espere um pouco.'));
      else if (!(err instanceof ApiError && err.code === 'up_to_date')) setNotice(t('Não consegui falar com o servidor.'));
    }
    onReload();
  }

  const { items, due } = data;
  const needsData = due.cves.length > 0 || due.epss || due.kev_hosts.length > 0;
  const unanswered = new Set(items.filter((i) => i.importance_assumed && i.device_id).map((i) => i.device_id)).size;
  const count = (c: PriorityClass) => items.filter((i) => i.class === c).length;
  const when = data.facts_at
    ? new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(data.facts_at))
    : '';

  return (
    <div className="flex flex-col gap-5" data-testid="priorities">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-[640px]">
          <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('O que corrigir primeiro')}</h2>
          <p className="text-[12px] text-[#6E6E73]">
            {t('Comece pelo topo. A ordem vem de uma regra fixa, sem IA: se a falha já é usada em ataques, o estrago que ela permite e o quanto o aparelho importa para a empresa.')}
          </p>
        </div>
        {canRefresh && items.length > 0 && (
          <Pill primary disabled={data.running || !needsData} onClick={() => setAsking(true)}>
            {data.running ? t('Buscando dados…') : needsData ? t('Atualizar dados das falhas') : t('Dados em dia')}
          </Pill>
        )}
      </header>

      {notice && <Warn>{notice}</Warn>}
      {data.errors.length > 0 && !data.running && (
        <Warn>{t('Não consegui consultar: ') + data.errors.join(', ') + t('. A ordem usa o que já estava guardado.')}</Warn>
      )}
      {items.length > 0 && !data.facts_at && !data.running && (
        <Warn>{t('Faltam dados públicos de algumas falhas. Até buscar, a regra conta o pior caso e a ordem pode mudar.')}</Warn>
      )}
      {unanswered > 0 && (
        <Warn>
          {(unanswered === 1
            ? t('1 aparelho desta fila está')
            : `${unanswered}${t(' aparelhos desta fila estão')}`) + t(' sem a resposta de importância para a empresa. Conto como média, e a resposta pode mudar a ordem.')}
        </Warn>
      )}

      {items.length > 0 && (
        <div className="grid grid-cols-4 gap-2">
          {priorityOrder.map((c) => (
            <Counter key={c} label={t(priorityLabel[c]).toUpperCase()} value={count(c)} color={count(c) > 0 ? priorityColor[c] : '#1D1D1F'} />
          ))}
        </div>
      )}

      {items.length === 0 ? (
        <div className="rounded-2xl border border-[#E5E5EA] bg-white p-5 text-center">
          <p className="text-[13px] font-semibold text-[#1D1D1F]">{t('A fila está vazia')}</p>
          <p className="mt-1 text-[12px] text-[#6E6E73]">
            {t('Isso não quer dizer que a rede está segura. Entram aqui as falhas achadas em Analisar aparelho e na busca do firmware, em Roteador.')}
          </p>
        </div>
      ) : (
        <ol className="overflow-hidden rounded-2xl border border-[#E5E5EA] bg-white">
          {items.map((it) => {
            const key = `${it.device_id ?? ''}|${it.cve}`;
            return <Row key={key} it={it} open={open === key} onToggle={() => setOpen(open === key ? null : key)} onDevice={onDevice} />;
          })}
        </ol>
      )}

      <div className="flex flex-col gap-1 text-[11.5px] text-[#6E6E73]">
        <p data-testid="priorities-coverage">
          {t('Aparelhos analisados: ')}
          {data.analyzed}
          {t(' de ')}
          {data.devices}
          {t('. Falha de aparelho não analisado não aparece aqui.')}
        </p>
        {data.other_findings > 0 && (
          <p>
            {data.other_findings === 1
              ? t('1 outro problema não tem código de falha (CVE), por isso fica fora da fila. ')
              : `${data.other_findings}${t(' outros problemas não têm código de falha (CVE), por isso ficam fora da fila. ')}`}
            <button type="button" className="text-[#007AFF] hover:underline" onClick={onOpenRisks}>
              {t('Ver em Riscos da rede')}
            </button>
          </p>
        )}
        <p>
          {when && `${t('Dados das falhas consultados em ')}${when}. `}
          {t('Fontes: registros CVE com a avaliação da CISA, lista KEV da CISA e EPSS da FIRST (first.org/epss). Regra versão ')}
          {data.rule_version}
          {t(', baseada na árvore SSVC da CISA, com duas adaptações: a importância informada aqui e, para falha já usada em ataques, no mínimo "Corrigir em breve".')}
        </p>
      </div>

      {asking && (
        <Modal label={t('Atualizar dados das falhas')} onClose={() => setAsking(false)} width={500}>
          <div className="flex flex-col gap-3 text-[13px] text-[#1D1D1F]" data-testid="priorities-confirm">
            <h2 className="text-[15px] font-bold">{t('Atualizar dados das falhas')}</h2>
            <p>{t('O servidor vai falar com a internet. Confira o que sai:')}</p>
            {due.cves.length > 0 && (
              <Out title={t('Vai para ') + due.record_host}>
                <p className="max-h-24 overflow-y-auto font-mono text-[12px]">{due.cves.join(', ')}</p>
                <p className="text-[11.5px] text-[#6E6E73]">{t('Só o código público de cada falha, para ler a avaliação da CISA.')}</p>
              </Out>
            )}
            {(due.epss || due.kev_hosts.length > 0) && (
              <Out title={t('Só download')}>
                <p className="text-[12.5px]">
                  {[...(due.epss ? [due.epss_host] : []), ...due.kev_hosts].join(', ')}
                  {t(': listas públicas inteiras. Nada é enviado.')}
                </p>
              </Out>
            )}
            <Out title={t('Não sai')}>
              <p className="text-[12.5px]">{t('Em qual aparelho está a falha, IP, nomes, importância e qualquer dado do cliente.')}</p>
            </Out>
            <div className="flex justify-end gap-2">
              <button type="button" className={btn} onClick={() => setAsking(false)}>
                {t('Cancelar')}
              </button>
              <button type="button" className={btnPrimary} onClick={() => void refresh()}>
                {t('Buscar')}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

function Warn({ children }: { children: string }) {
  return (
    <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#8A4B00]">
      {children}
    </p>
  );
}

function Out({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="rounded-xl bg-white px-3 py-2">
      <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{title}</div>
      {children}
    </div>
  );
}

function Row({ it, open, onToggle, onDevice }: { it: PriorityItem; open: boolean; onToggle: () => void; onDevice: (id: string) => void }) {
  const { t, lang } = useLang();
  const name = it.device_name || (it.device_id ? t('Aparelho sem nome') : t('Roteador'));
  return (
    <li className="border-t border-[#ECECF0] first:border-t-0" data-testid="priority-item">
      <button type="button" aria-expanded={open} onClick={onToggle} className="flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-[#F7F7FA]">
        <span className="w-6 shrink-0 text-right text-[15px] leading-5 font-semibold text-[#6E6E73] tabular-nums">{it.position}</span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13px] font-semibold text-[#1D1D1F]">
            {name}
            {it.device_ip && <span className="font-normal text-[#6E6E73]"> · {it.device_ip}</span>}
            {it.device_state === 'absent' && <span className="font-normal text-[#6E6E73]"> · {t('ausente')}</span>}
          </span>
          <span className="block text-[12.5px] text-[#3A3A3C]">{priorityReason(it, t)}</span>
        </span>
        <span className="flex shrink-0 flex-col items-end gap-0.5">
          <span className="text-[12.5px] font-semibold" style={{ color: priorityColor[it.class] }}>
            {t(priorityLabel[it.class])}
          </span>
          <span className="font-mono text-[11px] text-[#6E6E73]">{it.cve}</span>
        </span>
      </button>
      {open && (
        <div className="flex flex-col gap-3 px-4 pt-2 pb-4 pl-[52px] text-[12.5px] text-[#1D1D1F]" data-testid="priority-detail">
          <div>
            <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{t('O que fazer')}</div>
            <p>
              {!it.confirmed && t('Primeiro confira o modelo e a versão: a falha é provável, mas não está confirmada. ')}
              {t(priorityAction[it.class])}
            </p>
          </div>
          <div>
            <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{t('Por que está nesta posição')}</div>
            <dl className="mt-1 divide-y divide-[#ECECF0]">
              {priorityWhy(it, t, lang).map((w) => (
                <div key={w.question} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] gap-3 py-1.5">
                  <dt className="text-[#6E6E73]">{w.question}</dt>
                  <dd>
                    <span className="font-semibold">{w.answer}</span>
                    <span className="block text-[11.5px] text-[#6E6E73]">{w.source}</span>
                  </dd>
                </div>
              ))}
            </dl>
          </div>
          {it.cisa_class && (
            <p>
              {t('Pela tabela da CISA seria "') + t(priorityLabel[it.cisa_class]) + t('". Subimos porque a falha já é usada em ataques.')}
            </p>
          )}
          {it.class_if_high && (
            <p className="text-[#8A4B00]">
              {t('Se este aparelho for muito importante para a empresa, o item sobe para "') + t(priorityLabel[it.class_if_high]) + '".'}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-3">
            {it.device_id && (
              <Pill onClick={() => onDevice(it.device_id!)}>
                {it.importance_assumed ? t('Abrir aparelho e informar a importância') : t('Abrir aparelho')}
              </Pill>
            )}
            <a
              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(it.cve)}`}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[12px] text-[#007AFF] hover:underline"
            >
              {t('Ver a falha no NVD')}
            </a>
          </div>
        </div>
      )}
    </li>
  );
}
