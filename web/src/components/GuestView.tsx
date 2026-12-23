import { useCallback, useEffect, useState } from 'react';
import { ApiError, type Api, type Device, type GuestDetect, type Isolation, type IsolationRow } from '../api';
import { useLang } from '../i18n/i18n';
import { GUEST_HELP } from '../guestHelp';
import { displayName } from '../model';
import { explain } from '../risks';
import { Pill } from './AuthorizedView';

/**
 * Rede de visitantes (IsolationWindow do v0.8.5), modo "2ª interface": o
 * agente tem uma interface ligada no Wi-Fi de visitantes e, saindo por ela,
 * tenta alcançar os aparelhos da rede principal. Os três passos do original
 * (Redes, Conectar, Testar) viram três cartões na mesma tela: o nome do Wi-Fi
 * de visitantes, onde a interface do agente está agora e o resultado.
 */

const sameName = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

interface Props {
  api: Api;
  networkId: string;
  networkName: string;
  devices: Device[];
  canRun: boolean;
  refreshKey: number;
  /** Teste ou detecção em andamento (até o evento isolation_finished). */
  busy: boolean;
  onBusy: (on: boolean) => void;
  helpOpen?: boolean;
  onHelpOpen?: (open: boolean) => void;
}

const GREEN = '#34C759';
const ORANGE = '#FF9500';
const RED = '#FF3B30';
const GREY = '#C7C7CC';

export function GuestView({ api, networkId, networkName, devices, canRun, refreshKey, busy, onBusy, helpOpen = false, onHelpOpen }: Props) {
  const { t, lang } = useLang();
  const [data, setData] = useState<Isolation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [guestName, setGuestName] = useState('');
  const [naOpen, setNaOpen] = useState(false);
  const [naReason, setNaReason] = useState('');
  const [details, setDetails] = useState(false);
  const [help, setHelpState] = useState(helpOpen);

  useEffect(() => setHelpState(helpOpen), [helpOpen]);
  function setHelp(on: boolean) {
    setHelpState(on);
    onHelpOpen?.(on);
  }

  const load = useCallback(async () => {
    try {
      const d = await api.isolation(networkId);
      setData(d);
      setGuestName((g) => g || d.guest_name || '');
      if (!d.running) onBusy(false);
      setError(null);
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, onBusy, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  async function run(detectOnly: boolean) {
    setNotice(null);
    onBusy(true);
    try {
      await api.runIsolation(networkId, guestName, detectOnly);
      if (!detectOnly) setDetails(false);
    } catch (err) {
      onBusy(false);
      if (err instanceof ApiError && err.code === 'no_agent') setNotice(t('Nenhum agente conectado nesta rede.'));
      else if (err instanceof ApiError && err.code === 'no_targets')
        setNotice(t('Nenhum aparelho com IP conhecido nesta rede. Faça uma varredura na rede principal antes do teste.'));
      else if (err instanceof ApiError && err.code === 'guest_name_needed')
        setNotice(t('Digite no passo 1 o nome da rede de visitantes, como aparece no menu Wi-Fi.'));
      else if (err instanceof ApiError && err.code === 'wrong_wifi') setNotice(t('A placa não está no Wi-Fi de visitantes'));
      else if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite testar.'));
      else setNotice(t('Não consegui falar com o servidor.'));
    }
  }

  async function saveNA(reason: string) {
    try {
      await api.setGuestNA(networkId, reason);
      setNaOpen(false);
      setNaReason('');
      await load();
    } catch {
      setNotice(t('Não consegui falar com o servidor.'));
    }
  }

  if (error) return <p className="text-[13px] text-[#C46A00]">{error}</p>;
  if (!data) return <p className="text-[13px] text-[#6E6E73]">{t('Carregando…')}</p>;

  const det = data.detect;
  const state = det?.state ?? 'none';
  // Faixa e roteador iguais aos da principal: só o nome do Wi-Fi diz se a placa
  // está na rede de visitantes ou na principal por engano.
  const nameOk = guestName.trim() !== '' && (!det?.ssid || sameName(det.ssid, guestName));
  const ready = state === 'other' || state === 'same' || (state === 'main' && nameOk);
  const names = new Map(devices.map((d) => [d.id, displayName(d, lang).text]));
  const testLabel = busy ? t('Testando…') : state === 'same' || state === 'main' ? t('Testar mesmo assim') : data.last ? t('Testar de novo') : t('Testar');

  return (
    <div className="flex flex-col gap-4" data-testid="guest">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Rede de visitantes')}</h2>
          <p className="text-[12px] text-[#6E6E73]">
            {t('Teste de isolamento · rede principal ')}
            {networkName}
            {data.main_subnet ? ' (' + data.main_subnet + ')' : ''}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setHelp(!help)}
            aria-pressed={help}
            aria-label={t('Ajuda: como funciona o teste da rede de visitantes')}
            title={t('Ajuda: como funciona o teste da rede de visitantes')}
            data-testid="guest-help-button"
            className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-bold ${
              help ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#6E6E73] hover:bg-[#E5E5EA]'
            }`}
          >
            ?
          </button>
          {canRun && (
            <Pill primary disabled={busy || !ready} onClick={() => void run(false)}>
              {testLabel}
            </Pill>
          )}
        </div>
      </header>

      {help && <GuestHelpBand />}

      {notice && (
        <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[13px] text-[#C46A00]">
          {notice}
        </p>
      )}

      <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3" data-testid="guest-networks">
        <h3 className="text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('1. Redes')}</h3>
        <p className="mt-1 text-[12.5px] text-[#1D1D1F]">
          <span className="font-semibold">{t('PRINCIPAL')}</span> · {networkName}
          {data.main_subnet ? ' · ' + data.main_subnet : ''} · {data.targets}
          {t(' aparelhos com IP conhecido')}
        </p>
        <label className="mt-2 block text-[12px] text-[#6E6E73]">
          {t('Nome da rede de visitantes (como aparece no menu Wi-Fi)')}
          <input
            value={guestName}
            onChange={(e) => setGuestName(e.target.value)}
            maxLength={120}
            className="mt-1 block w-full max-w-md rounded-lg border border-[#D0D0D6] px-2 py-1 text-[13px] text-[#1D1D1F]"
          />
        </label>
        {data.na ? (
          <p className="mt-2 text-[12px] text-[#6E6E73]" data-testid="guest-na">
            <span className="font-semibold text-[#1D1D1F]">{t('Não se aplica')}</span>: {data.na.reason}{' '}
            {canRun && (
              <button type="button" className="text-[#007AFF] underline" onClick={() => void saveNA('')}>
                {t('Desfazer')}
              </button>
            )}
          </p>
        ) : (
          canRun &&
          (naOpen ? (
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <input
                value={naReason}
                onChange={(e) => setNaReason(e.target.value)}
                maxLength={120}
                placeholder={t('Motivo (ex.: cliente não recebe visitas no Wi-Fi)')}
                aria-label={t('Motivo')}
                className="w-full max-w-md rounded-lg border border-[#D0D0D6] px-2 py-1 text-[13px]"
              />
              <Pill disabled={!naReason.trim()} onClick={() => void saveNA(naReason)}>
                {t('Confirmar')}
              </Pill>
            </div>
          ) : (
            <button type="button" className="mt-2 text-[12px] text-[#007AFF] underline" onClick={() => setNaOpen(true)}>
              {t('Não tem rede de visitantes?')}
            </button>
          ))
        )}
      </section>

      <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3" data-testid="guest-connect">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <h3 className="text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('2. Interface de visitantes do agente')}</h3>
          {canRun && (
            <Pill disabled={busy} onClick={() => void run(true)}>
              {t('Verificar interface')}
            </Pill>
          )}
        </div>
        <DetectBox det={det} mainSubnet={data.main_subnet ?? ''} guestName={guestName} />
      </section>

      <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3" data-testid="guest-result">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <h3 className="text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('3. ÚLTIMO TESTE')}</h3>
          {data.last && data.last.rows.length > 0 && (
            <Pill onClick={() => setDetails(!details)}>{details ? t('Ver resumo') : t('Ver detalhes')}</Pill>
          )}
        </div>
        {busy && data.running ? (
          <p className="mt-1 text-[12.5px] text-[#007AFF]">{t('Testando a partir da interface de visitantes… Leva menos de 1 minuto.')}</p>
        ) : !data.last ? (
          <p className="mt-1 text-[12.5px] text-[#6E6E73]">{t('nunca testada')}</p>
        ) : details ? (
          <Matrix rows={data.last.rows} names={names} />
        ) : (
          <ResultSummary last={data.last} />
        )}
      </section>
    </div>
  );
}

function DetectBox({ det, mainSubnet, guestName }: { det?: GuestDetect; mainSubnet: string; guestName: string }) {
  const { t } = useLang();
  let color = GREY;
  let title = t('Ainda não verificado. Clique em Verificar interface.');
  let text = '';
  if (det) {
    const ifc = det.interface || '—';
    switch (det.error) {
      case 'no_guest_interface':
        color = ORANGE;
        title = t('O agente não tem interface de visitantes configurada');
        text = t(
          'No host do agente, ligue uma 2ª interface na rede de visitantes (um adaptador Wi-Fi USB conectado no Wi-Fi de visitantes, ou um cabo numa porta/VLAN de visitantes) e coloque o nome dela em guest_interfaces no policy.yaml do agente. Depois reinicie o agente.',
        );
        break;
      case 'no_address':
        color = ORANGE;
        title = t('A interface ') + ifc + t(' está ligada, mas sem IP');
        text = t('Confira se ela conectou no Wi-Fi de visitantes e se o roteador entregou um endereço (DHCP).');
        break;
      case 'no_gateway':
        color = ORANGE;
        title = t('A interface ') + ifc + t(' tem IP, mas o roteador de visitantes não respondeu');
        text = t('Sem o roteador da rede de visitantes o teste não sai. Desligue e ligue a conexão da interface e verifique de novo.');
        break;
      case 'socket':
        color = RED;
        title = t('O agente não conseguiu abrir o socket de rede');
        text = det.detail ?? '';
        break;
      default:
        if (det.state === 'main') {
          const where = ifc + ' · ' + (det.guest_ip ?? '') + (det.ssid ? ' · Wi-Fi "' + det.ssid + '"' : '') + '. ';
          if (det.ssid && guestName.trim() && !sameName(det.ssid, guestName)) {
            color = RED;
            title = t('A placa não está no Wi-Fi de visitantes');
            text = where + t('Conecte a placa no Wi-Fi que você digitou no passo 1, ou corrija o nome, e verifique de novo.');
          } else {
            color = ORANGE;
            title = t('Mesma faixa e mesmo roteador da rede principal');
            text =
              where +
              (det.ssid
                ? t(
                    'Alguns roteadores (como o Deco) usam a mesma faixa para visitantes. Para testar, digite no passo 1 o nome do Wi-Fi de visitantes: ele precisa ser igual ao da placa.',
                  )
                : t(
                    'Não consegui ler em qual Wi-Fi a placa está. Confira no computador do agente que ela está no Wi-Fi de visitantes e digite o nome dele no passo 1. Se ela estiver na rede principal, o teste acusa um vazamento que não existe.',
                  ));
          }
        } else if (det.state === 'same') {
          color = ORANGE;
          title = t('Outra rede, mas com a mesma faixa da principal');
          text =
            t('As duas usam ') +
            mainSubnet +
            t(
              '. O teste confere o MAC de quem responde para não acusar vazamento falso, mas o ideal é a rede de visitantes ter faixa própria.',
            );
        } else {
          color = GREEN;
          title = t('Conectado em outra rede: pronto para testar');
          text = t('Agora: ') + ifc + ' · ' + (det.guest_ip ?? '') + ' (' + (det.guest_subnet ?? '') + ')' + (det.ssid ? ' · Wi-Fi "' + det.ssid + '"' : '');
        }
    }
  }
  return (
    <div className="mt-2 flex items-start gap-2.5" data-testid="guest-state" data-state={det?.error || det?.state || 'unknown'}>
      <span className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: color }} aria-hidden />
      <div>
        <p className="text-[13px] font-semibold text-[#1D1D1F]">{title}</p>
        {text && <p className="text-[12px] text-[#6E6E73]">{text}</p>}
      </div>
    </div>
  );
}

function ResultSummary({ last }: { last: NonNullable<Isolation['last']> }) {
  const { t } = useLang();
  const from = (last.guest_name ? '"' + last.guest_name + '"' : t('a rede de visitantes')) + ' (' + last.guest_subnet + ')';
  const when = new Date(last.finished_at).toLocaleString();
  if (last.result === 'inconclusive') {
    return (
      <div className="mt-1" data-testid="guest-verdict" data-result="inconclusive">
        <p className="text-[14px] font-bold text-[#6E6E73]">{t('Inconclusivo')}</p>
        <p className="text-[12px] text-[#6E6E73]">
          {t('Nenhum aparelho da rede principal estava no ar para testar. Faça uma varredura na principal e teste de novo.')}
        </p>
      </div>
    );
  }
  if (last.result === 'isolated') {
    return (
      <div className="mt-1" data-testid="guest-verdict" data-result="isolated">
        <p className="text-[14px] font-bold" style={{ color: GREEN }}>
          {t('✓ Isolada: nenhum dos ')}
          {last.tested}
          {t(' aparelhos respondeu')}
        </p>
        <p className="text-[12px] text-[#6E6E73]">
          {t('De ')}
          {from}
          {t(' não deu para alcançar a rede principal. Aparelho fora do ar na hora do teste não entra na conta.')} · {when}
        </p>
        <p className="mt-1 text-[11.5px] text-[#6E6E73]">
          {t(
            last.same_subnet
              ? 'Isolada aqui quer dizer: nenhum aparelho respondeu ao ARP, ao ping nem nas portas conhecidas. Não testa anúncios mDNS/SSDP. Vale 30 dias no Guia do técnico.'
              : 'Isolada aqui quer dizer: nenhum ping e nenhuma porta conhecida respondeu. Não testa anúncios mDNS/SSDP. Vale 30 dias no Guia do técnico.',
          )}
        </p>
      </div>
    );
  }
  const [what, risk, action] = explain('guest_leak', '', t);
  return (
    <div className="mt-1" data-testid="guest-verdict" data-result="leaks">
      <p className="text-[14px] font-bold" style={{ color: RED }}>
        {t('✕ Vaza: ')}
        {last.reachable}
        {t(' de ')}
        {last.tested}
        {t(' aparelhos alcançáveis')}
      </p>
      <p className="text-[12px] text-[#6E6E73]">
        {t('Testando a partir de ')}
        {from} · {when}
      </p>
      <dl className="mt-2 space-y-1.5 text-[12px]">
        <dt className="font-bold text-[#3A3A3C]">{t('O que é')}</dt>
        <dd className="text-[#6E6E73]">{what}</dd>
        <dt className="font-bold text-[#3A3A3C]">{t('Risco real')}</dt>
        <dd className="text-[#6E6E73]">{risk}</dd>
        <dt className="font-bold text-[#3A3A3C]">{t('O que fazer')}</dt>
        <dd className="text-[#6E6E73]">{action}</dd>
      </dl>
    </div>
  );
}

function Matrix({ rows, names }: { rows: IsolationRow[]; names: Map<string, string> }) {
  const { t } = useLang();
  const label: Record<IsolationRow['verdict'], [string, string]> = {
    yes: [t('respondeu'), RED],
    no: [t('bloqueado'), GREEN],
    other: [t('outro aparelho'), ORANGE],
    offline: [t('fora do ar'), GREY],
  };
  return (
    <table className="mt-2 w-full text-left text-[12px]" data-testid="guest-matrix">
      <thead className="text-[10.5px] font-bold tracking-wide text-[#6E6E73]">
        <tr>
          <th className="py-1">{t('APARELHO')}</th>
          <th className="py-1">{t('PORTAS')}</th>
          <th className="py-1">{t('RESULTADO')}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => {
          const [text, color] = label[r.verdict];
          const name = r.router ? t('Roteador principal') : (r.device_id && names.get(r.device_id)) || r.ip;
          const ports = r.tested?.length
            ? r.tested.map((p) => (r.open?.includes(p) ? p + ' ✕' : String(p))).join(', ')
            : t('sem porta conhecida');
          return (
            <tr key={r.ip} className="border-t border-[#F0F0F3]">
              <td className="py-1 pr-2">
                <span className="text-[#1D1D1F]">{name}</span> <span className="text-[#6E6E73]">{r.ip}</span>
              </td>
              <td className="py-1 pr-2 text-[#6E6E73]">
                {r.arp ? 'ARP ✕ · ' : ''}
                {r.ping ? 'ping ✕ · ' : 'ping · '}
                {ports}
              </td>
              <td className="py-1 font-semibold" style={{ color }}>
                {text}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function GuestHelpBand() {
  const { t, lang } = useLang();
  return (
    <div className="rounded-[10px] bg-[#F2F7FF] px-3 py-2.5 text-[11.5px] leading-[1.45] text-[#1D1D1F]" data-testid="guest-help">
      <dl className="space-y-1.5">
        {GUEST_HELP.map((h) => (
          <div key={h.key}>
            <dt className="font-bold">{h.title[lang]}</dt>
            <dd className="text-[#3A3A3C]">{h.text[lang]}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-2 border-t border-[#DCE6F5] pt-2 text-[#3A3A3C]">
        {t(
          'O teste só tenta conectar (1 ping e as portas já vistas abertas em cada aparelho). Não envia dados, não pede senha e não muda o roteador.',
        )}
      </p>
    </div>
  );
}
