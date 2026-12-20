import { useCallback, useEffect, useState } from 'react';
import { ApiError, type Api, type RiskFinding, type RouterInfo, type Risks } from '../api';
import { useLang } from '../i18n/i18n';
import { firmwareTile, routerModel } from '../firmware';
import { explain } from '../risks';
import { ROUTER_HELP } from '../routerHelp';
import { Pill } from './AuthorizedView';
import { FirmwarePanel } from './FirmwarePanel';

/**
 * Roteador (RouterWindow do v0.8.5): seis caixas com a última verificação do
 * roteador (UPnP, regras de porta, DNS, modelo), a gerência remota vista pelo
 * Shodan e o painel em HTTP (os dois vindos de Riscos da rede), e a conferência
 * manual de WPS e WPA. O botão "?" abre uma faixa com o que cada caixa quer
 * dizer e o que fazer, em palavras simples.
 */

type Color = 'g' | 'o' | 'r' | 'n';

const colorHex: Record<Color, string> = { g: '#34C759', o: '#FF9500', r: '#FF3B30', n: '#C7C7CC' };

/** Portas de gerência que, vistas pelo Shodan no IP público, contam como gerência remota. */
const MGMT_PORTS = [7547, 80, 443, 8080, 8443, 8081, 8888, 23, 2323, 22, 4567, 8291, 58000];

interface Tile {
  key: string;
  label: string;
  value: string;
  sub: string;
  color: Color;
  /** Linhas do detalhe (regras, servidores DNS...). */
  lines: string[];
}

interface Props {
  api: Api;
  networkId: string;
  canCheck: boolean;
  refreshKey: number;
  checking: boolean;
  onChecking: (on: boolean) => void;
  /** Faixa de ajuda aberta (preferência ui.router_help). */
  helpOpen?: boolean;
  onHelpOpen?: (open: boolean) => void;
}

function isPrivateOrCGNAT(ip: string): boolean {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return false;
  const [a = 0, b = 0] = p;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

export function RouterView({ api, networkId, canCheck, refreshKey, checking, onChecking, helpOpen = false, onHelpOpen }: Props) {
  const { t, lang } = useLang();
  const [routers, setRouters] = useState<RouterInfo[] | null>(null);
  const [risks, setRisks] = useState<Risks | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [idx, setIdx] = useState(0);
  const [sel, setSel] = useState<number | null>(null);
  const [help, setHelpState] = useState(helpOpen);
  const setHelp = (open: boolean) => {
    setHelpState(open);
    onHelpOpen?.(open);
  };
  useEffect(() => setHelpState(helpOpen), [helpOpen]);

  const load = useCallback(async () => {
    try {
      const [r, k] = await Promise.all([api.routers(networkId), api.risks(networkId).catch(() => null)]);
      setRouters(r);
      setRisks(k);
      setError(null);
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  // Busca de falhas do firmware em segundo plano: atualiza até terminar.
  const running = routers?.some((r) => r.vulns_running) ?? false;
  useEffect(() => {
    if (!running) return;
    const id = setInterval(() => void load(), 2000);
    return () => clearInterval(id);
  }, [running, load]);

  const fmt = new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', { dateStyle: 'short', timeStyle: 'short' });
  const when = (iso?: string) => (iso ? fmt.format(new Date(iso)) : '—');

  if (!routers) {
    return error ? (
      <p role="alert" className="text-[13px] text-[#D70015]">
        {error}
      </p>
    ) : null;
  }

  const ri = routers[Math.min(idx, routers.length - 1)];
  const gwIP = ri?.gateway_ip ?? '';

  async function check() {
    if (!ri) return;
    setNotice(null);
    onChecking(true);
    try {
      await api.checkRouter(networkId, ri.router_id, risks?.internet_consent === '1');
    } catch (err) {
      onChecking(false);
      if (err instanceof ApiError && err.code === 'no_router')
        setNotice(t('Ainda não sei qual aparelho é o roteador desta rede. Faça uma varredura e tente de novo.'));
      else if (err instanceof ApiError && err.code === 'no_agent') setNotice(t('Nenhum agente conectado nesta rede.'));
      else if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite varrer.'));
      else setNotice(t('Não consegui falar com o servidor.'));
    }
  }

  async function act(fn: () => Promise<unknown>, done?: string) {
    try {
      await fn();
      await load();
      setNotice(done ?? null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite varrer.'));
      else setNotice(t('Não consegui falar com o servidor.'));
    }
  }

  const tiles = ri ? buildTiles(ri, risks, t) : [];
  const unknownDNS = ri?.dns.filter((d) => d.status === 'unknown').map((d) => d.ip) ?? [];
  const title = t('Roteador') + (ri?.gateway_name && ri.gateway_name !== gwIP ? ' · ' + ri.gateway_name : '');
  const subLine = checking
    ? t('Verificando o roteador… (DNS, UPnP e lista de portas)')
    : !ri || !gwIP
      ? t('Roteador desta rede ainda não identificado. Faça uma varredura.')
      : ri.checked_at
        ? gwIP + t(' · verificado ') + when(ri.checked_at)
        : gwIP + t(' · ainda não verificado. Clique em Verificar agora.');
  const selTile = sel != null ? tiles[sel] : undefined;

  return (
    <div className="flex flex-col gap-4" data-testid="router">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{title}</h2>
          <p className={`text-[12px] ${checking ? 'text-[#007AFF]' : 'text-[#6E6E73]'}`} data-testid="router-sub">
            {subLine}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setHelp(!help)}
            aria-pressed={help}
            aria-label={t('Ajuda: o que significa cada caixa')}
            title={t('Ajuda: o que significa cada caixa')}
            data-testid="router-help-button"
            className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-bold ${
              help ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#6E6E73] hover:bg-[#E5E5EA]'
            }`}
          >
            ?
          </button>
          {gwIP && (
            <a
              href={`http://${gwIP}/`}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-[10px] border border-[#D0D0D6] bg-white px-[11px] py-1 text-[12px] text-[#1D1D1F] hover:bg-[#F2F2F7]"
            >
              {t('Abrir painel do roteador')}
            </a>
          )}
          {canCheck && (
            <Pill primary disabled={checking || !gwIP} onClick={() => void check()}>
              {checking ? t('Verificando… ') : t('Verificar agora')}
            </Pill>
          )}
        </div>
      </header>

      {routers.length > 1 && (
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label={t('Roteadores desta rede')}>
          {routers.map((r, i) => (
            <button
              key={r.router_id}
              type="button"
              role="tab"
              aria-selected={i === idx}
              onClick={() => {
                setIdx(i);
                setSel(null);
              }}
              className={`rounded-full px-3 py-1 text-[12px] ${i === idx ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#1D1D1F]'}`}
            >
              {r.nickname || r.gateway_name || r.gateway_ip || r.router_id}
            </button>
          ))}
        </div>
      )}

      {help && <RouterHelpBand />}

      {notice && (
        <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[13px] text-[#C46A00]">
          {notice}
        </p>
      )}

      {ri && (
        <>
          <div className="grid grid-cols-2 gap-2">
            {tiles.map((tile, i) => (
              <button
                key={tile.key}
                type="button"
                aria-pressed={sel === i}
                aria-label={`${tile.label}: ${tile.value}`}
                data-testid={`tile-${tile.key}`}
                onClick={() => setSel(sel === i ? null : i)}
                className={`relative overflow-hidden rounded-2xl border bg-white py-2.5 pr-3 pl-[18px] text-left ${
                  sel === i ? 'border-[#007AFF] ring-1 ring-[#007AFF]' : 'border-[#E5E5EA] hover:bg-[#FAFAFC]'
                }`}
              >
                <span className="absolute top-0 bottom-0 left-0 w-[6px]" style={{ background: colorHex[tile.color] }} />
                <span className="block text-[10.5px] font-bold tracking-wide text-[#6E6E73]">{tile.label}</span>
                <span className="block truncate text-[14px] font-semibold text-[#1D1D1F]">{tile.value}</span>
                <span className="block truncate text-[11.5px] text-[#6E6E73]">{tile.sub}</span>
              </button>
            ))}
          </div>

          {selTile?.key === 'router_firmware' && (
            <FirmwarePanel api={api} networkId={networkId} ri={ri} canCheck={canCheck} onChanged={load} />
          )}
          {selTile && selTile.key !== 'router_firmware' && (
            <TileDetail
              tile={selTile}
              canMark={canCheck && selTile.key === 'dns_unknown' && unknownDNS.length > 0}
              onMark={() =>
                void act(
                  () => api.addExpectedDNS(networkId, ri.router_id, unknownDNS),
                  t('Marcado como esperado. O achado do DNS foi resolvido.'),
                )
              }
            />
          )}

          <section className="flex flex-col gap-1.5" aria-label={t('CONFIRMAR À MÃO NO PAINEL')}>
            <h3 className="px-0.5 text-[10.5px] font-semibold tracking-wide text-[#6E6E73]">{t('CONFIRMAR À MÃO NO PAINEL')}</h3>
            <ul className="overflow-hidden rounded-2xl border border-[#E5E5EA] bg-white">
              {(
                [
                  ['wps', t('WPS desligado'), t('Sem fio > WPS')],
                  ['wpa', t('Wi-Fi em WPA2 ou WPA3'), t('Sem fio > Segurança')],
                ] as const
              ).map(([key, label, where]) => {
                const at = ri.manual[key] ?? '';
                return (
                  <li key={key} className="border-t border-[#ECECF0] first:border-t-0">
                    <label className="flex cursor-pointer items-center gap-3 px-4 py-2.5">
                      <input
                        type="checkbox"
                        checked={at !== ''}
                        disabled={!canCheck}
                        onChange={(e) => void act(() => api.setRouterManual(networkId, ri.router_id, key, e.target.checked))}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block text-[13px] font-semibold text-[#1D1D1F]">{label}</span>
                        <span className="block text-[11.5px] text-[#6E6E73]">
                          {where}
                          {at ? ' · ' + t('conferido em ') + when(at) : t(' · clique para marcar')}
                        </span>
                      </span>
                    </label>
                  </li>
                );
              })}
            </ul>
          </section>
        </>
      )}

      <p className="text-[11.5px] text-[#86868B]">
        {t(
          'Sem senha e sem mudar nada no roteador: lê o DNS que o agente usa e consulta o UPnP (só leitura). Gerência remota vem do Shodan, pela tela Riscos da rede. Achados vão para Riscos da rede.',
        )}
      </p>
    </div>
  );
}

function TileDetail({ tile, canMark, onMark }: { tile: Tile; canMark: boolean; onMark: () => void }) {
  const { t } = useLang();
  const [what, risk, action] = explain(tile.key, '', t);
  const blocks: [string, string][] = [];
  if (tile.lines.length > 0) blocks.push([tile.label, tile.lines.join('\n')]);
  // Como no original: verde/cinza mostram o que é; laranja/vermelho, o risco e o que fazer.
  if (tile.color === 'g' || tile.color === 'n') blocks.push([t('O que é'), what]);
  else {
    blocks.push([t('Risco real'), risk]);
    blocks.push([t('O que fazer'), action]);
  }
  return (
    <div
      className="flex flex-col gap-2 rounded-2xl border border-[#E5E5EA] bg-white px-4 py-3 text-[12.5px] text-[#1D1D1F]"
      data-testid="tile-detail"
    >
      {blocks
        .filter(([, text]) => text.trim() !== '')
        .map(([label, text]) => (
          <div key={label}>
            <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{label}</div>
            <p className="mt-0.5 leading-snug whitespace-pre-line">{text}</p>
          </div>
        ))}
      {canMark && (
        <div>
          <Pill onClick={onMark}>{t('Marcar como esperado')}</Pill>
        </div>
      )}
    </div>
  );
}

/** Faixa do "?": cores e, por caixa, o que é e o que fazer (mesmo desenho da ajuda do painel de eventos). */
function RouterHelpBand() {
  const { t, lang } = useLang();
  return (
    <div className="rounded-[10px] bg-[#F2F7FF] px-3 py-2.5 text-[11.5px] leading-[1.45] text-[#1D1D1F]" data-testid="router-help">
      <p className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[#3A3A3C]">
        {(
          [
            ['g', t('tudo certo')],
            ['o', t('vale olhar, não é urgente')],
            ['r', t('precisa agir')],
            ['n', t('sem dado ainda ou só informação')],
          ] as const
        ).map(([c, text]) => (
          <span key={c} className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full" style={{ background: colorHex[c] }} />
            {text}
          </span>
        ))}
      </p>
      <p className="mt-1 text-[#3A3A3C]">
        {t('Clique numa caixa para ver os detalhes. Nada aqui muda o roteador: só lemos o que ele informa.')}
      </p>
      <dl className="mt-2 space-y-1.5 border-t border-[#DCE6F5] pt-2">
        {ROUTER_HELP.map((h) => (
          <div key={h.key}>
            <dt className="font-bold">{h.title[lang]}</dt>
            <dd className="text-[#3A3A3C]">
              {h.what[lang]} <span className="font-semibold text-[#1D1D1F]">{t('O que fazer: ')}</span>
              {[h.ok[lang], h.bad[lang]].filter(Boolean).join(' ')}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/** As seis caixas (RouterWindow.BuildTiles), na mesma ordem e com as mesmas cores. */
export function buildTiles(ri: RouterInfo, risks: Risks | null, t: (s: string) => string): Tile[] {
  const out: Tile[] = [];
  const r = ri.result;
  const checked = !!r;
  const upnp = r?.upnp ?? '';

  // 1. Portas abertas pelo UPnP
  const maps = (r?.maps ?? []).filter((m) => m.enabled);
  const mapLines = maps.map((m) => {
    const who = ri.client_names?.[m.internal_client] ?? '';
    return (
      `${m.external_port}/${m.protocol} → ${m.internal_client}:${m.internal_port}` +
      (who ? `  ${who}` : '') +
      (m.description ? ` · "${m.description}"` : '')
    );
  });
  const L1 = t('PORTAS ABERTAS PELO UPNP');
  if (!checked)
    out.push({ key: 'upnp_map', label: L1, value: t('Não verificado'), sub: t('Clique em Verificar agora'), color: 'n', lines: [] });
  else if (maps.length > 0)
    out.push({
      key: 'upnp_map',
      label: L1,
      value: `${maps.length}${t(' para a internet')}`,
      sub: maps.map((m) => String(m.external_port)).join(', '),
      color: 'r',
      lines: mapLines,
    });
  else if (upnp === 'no' || r.maps_done)
    out.push({
      key: 'upnp_map',
      label: L1,
      value: t('Nenhuma'),
      sub: upnp === 'no' ? t('UPnP não respondeu') : t('Lista do UPnP vazia'),
      color: 'g',
      lines: [],
    });
  else
    out.push({
      key: 'upnp_map',
      label: L1,
      value: t('Lista indisponível'),
      sub: t('O roteador não mostra a lista'),
      color: 'n',
      lines: r.notes ?? [],
    });

  // 2. UPnP
  const srv = r?.server ?? '';
  if (!checked) out.push({ key: 'upnp_igd', label: 'UPNP', value: '?', sub: t('Ainda não verificado'), color: 'n', lines: [] });
  else if (upnp === 'yes')
    out.push({
      key: 'upnp_igd',
      label: 'UPNP',
      value: t('Ligado'),
      sub: t('Aparelhos abrem portas sozinhos'),
      color: 'o',
      lines: srv ? ['SERVER: ' + srv] : [],
    });
  else if (upnp === 'skipped')
    out.push({
      key: 'upnp_igd',
      label: 'UPNP',
      value: '?',
      sub: t('Não testado (porta 1900 fora da política do agente)'),
      color: 'n',
      lines: [],
    });
  else out.push({ key: 'upnp_igd', label: 'UPNP', value: t('Desligado'), sub: t('Não respondeu ao M-SEARCH'), color: 'g', lines: [] });

  // 3. Gerência remota (Shodan, por Riscos da rede)
  const inet: RiskFinding[] = (risks?.findings ?? []).filter((f) => f.rule_key === 'inet_port');
  const mgmt = inet
    .map((f) => Number(f.target))
    .filter((p) => MGMT_PORTS.includes(p))
    .map((p) => String(p) + (p === 7547 ? ' (TR-069)' : ''));
  const wan = r?.wan_ip ?? '';
  const wanNote =
    wan && isPrivateOrCGNAT(wan)
      ? t('IP da WAN ') + wan + t(' é privado (CGNAT ou NAT duplo): o Shodan vê o IP do provedor, não o do roteador.')
      : '';
  const L3 = t('GERÊNCIA REMOTA');
  const inetStatus = risks?.internet?.status ?? '';
  if (risks?.internet_consent !== '1')
    out.push({
      key: 'router_remote',
      label: L3,
      value: t('Não consultada'),
      sub: t('Ligue a consulta à internet em Riscos da rede'),
      color: 'n',
      lines: wanNote ? [wanNote] : [],
    });
  else if (inetStatus === 'disabled')
    out.push({
      key: 'router_remote',
      label: L3,
      value: t('Desligada no agente'),
      sub: t('O agente não tem permissão para ver o IP público'),
      color: 'n',
      lines: [
        t(
          'A rede autorizou a consulta, mas a política local do agente ainda bloqueia. No host do agente, edite deploy/agent/policy.yaml, troque internet_lookup_enabled para true, rode make up e clique em Verificar agora em Riscos da rede.',
        ),
        ...(wanNote ? [wanNote] : []),
      ],
    });
  else if (inetStatus === '')
    out.push({
      key: 'router_remote',
      label: L3,
      value: t('Ainda não consultada'),
      sub: t('Clique em Verificar agora em Riscos da rede'),
      color: 'n',
      lines: wanNote ? [wanNote] : [],
    });
  else if (inetStatus !== 'ok' && inetStatus !== 'clean')
    out.push({
      key: 'router_remote',
      label: L3,
      value: '?',
      sub: t('Shodan sem resposta · verifique Riscos da rede'),
      color: 'n',
      lines: [
        ...(risks?.internet?.detail ? [t('Erro: ') + risks.internet.detail] : []),
        t('Confira se o host tem internet e tente de novo em Riscos da rede.'),
        ...(wanNote ? [wanNote] : []),
      ],
    });
  else if (mgmt.length > 0)
    out.push({
      key: 'router_remote',
      label: L3,
      value: t('Aberta para a internet'),
      sub: mgmt.join(', '),
      color: 'r',
      lines: [t('Portas de gerência vistas pelo Shodan no IP público: ') + mgmt.join(', '), ...(wanNote ? [wanNote] : [])],
    });
  else
    out.push({
      key: 'router_remote',
      label: L3,
      value: t('Fechada'),
      sub: t('7547 e painel sem resposta de fora'),
      color: 'g',
      lines: wanNote ? [wanNote] : [],
    });

  // 4. DNS
  const label = (d: RouterInfo['dns'][number]) => {
    switch (d.reason) {
      case 'router':
        return t('o próprio roteador');
      case 'lan':
        return t('outro aparelho da rede local (ex.: Pi-hole)');
      case 'expected':
        return t('marcado como esperado pelo técnico');
      case 'known':
        return d.name ?? '';
      case 'isp':
        return t('provável DNS do provedor (') + (d.ptr ?? '') + ')';
    }
    return d.ptr ? t('desconhecido (') + d.ptr + ')' : t('desconhecido, sem nome reverso');
  };
  const dnsLines = ri.dns.map((d) => `${d.ip} · ${label(d)}`);
  const unknown = ri.dns.filter((d) => d.status === 'unknown').map((d) => d.ip);
  const shown = ri.dns.map((d) => d.ip);
  if (!checked || shown.length === 0) {
    const sub = !checked
      ? t('Ainda não verificado')
      : r.dns?.loopback_only
        ? t('O host usa DNS local (127.0.0.53): suba com make up para o agente ver o DNS real')
        : t('Sem DNS no agente');
    out.push({ key: 'dns_unknown', label: 'DNS', value: '?', sub, color: 'n', lines: dnsLines });
  } else if (unknown.length > 0)
    out.push({ key: 'dns_unknown', label: 'DNS', value: t('Desconhecido'), sub: unknown.join(', '), color: 'r', lines: dnsLines });
  else if (ri.dns.some((d) => d.status === 'isp'))
    out.push({ key: 'dns_unknown', label: 'DNS', value: t('Do provedor'), sub: shown.join(', '), color: 'g', lines: dnsLines });
  else out.push({ key: 'dns_unknown', label: 'DNS', value: t('Conhecido'), sub: shown.join(', '), color: 'g', lines: dnsLines });

  // 5. Firmware: modelo, versão digitada e o cruzamento com CVE/KEV.
  const fw = firmwareTile(ri, checked, t);
  const model = routerModel(ri).text;
  out.push({
    key: 'router_firmware',
    label: 'FIRMWARE',
    value: fw.value,
    sub: fw.sub,
    color: fw.color,
    lines: [...(model ? [t('Modelo anunciado: ') + model] : []), ...(srv ? ['SERVER: ' + srv] : [])],
  });

  // 6. Painel (achado http_admin de Riscos da rede no roteador)
  const panel = (risks?.findings ?? []).find((f) => f.rule_key === 'http_admin' && f.device_id && f.device_id === ri.gateway_device_id);
  const L6 = t('PAINEL');
  if (panel)
    out.push({
      key: 'http_admin',
      label: L6,
      value: t('HTTP sem cadeado'),
      sub: t('porta ') + (panel.target ?? ''),
      color: 'o',
      lines: [],
    });
  else if (!risks?.last_run) out.push({ key: 'http_admin', label: L6, value: '?', sub: t('Rode Riscos da rede'), color: 'n', lines: [] });
  else out.push({ key: 'http_admin', label: L6, value: t('Sem achado'), sub: t('Nenhum painel em HTTP com senha'), color: 'g', lines: [] });

  return out;
}
