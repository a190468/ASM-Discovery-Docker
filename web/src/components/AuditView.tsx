import { useCallback, useEffect, useState } from 'react';
import { auditParams, type Api, type AuditEntry, type AuditQuery, type AuditResponse } from '../api';
import { useLang } from '../i18n/i18n';
import { networkLabel } from '../model';
import { btn } from './Dialogs';

/**
 * Auditoria: quem fez o quê, quando, em qual local e de onde. O registro é
 * só de acréscimo no banco (ninguém altera nem apaga). O dono do servidor vê
 * todos os locais; o administrador de um local vê só os que administra.
 */

/** Nome em linguagem simples de cada código de ação; código novo aparece como está. */
export const auditActionName: Record<string, string> = {
  'auth.login': 'Entrou no ASM',
  'auth.login_failed': 'Tentativa de entrar com senha errada',
  'auth.logout': 'Saiu do ASM',
  'user.created': 'Adicionou um usuário',
  'user.disabled': 'Desativou um usuário',
  'user.enabled': 'Reativou um usuário',
  'user.password_changed': 'Trocou a própria senha',
  'user.password_reset': 'Redefiniu a senha de um usuário',
  'role.granted': 'Deu acesso a uma rede',
  'role.revoked': 'Tirou o acesso a uma rede',
  'network.created': 'Criou uma rede',
  'network.exported': 'Exportou a rede inteira num arquivo',
  'network.imported': 'Importou uma rede de outro servidor',
  'network.rename': 'Renomeou a rede',
  'network.update': 'Alterou os dados da rede',
  'network.archived': 'Arquivou uma rede',
  'network.unarchived': 'Reativou uma rede',
  'network.deleted': 'Excluiu uma rede de vez',
  'network.auto_scan': 'Ligou ou pausou a varredura automática',
  'agent.token_issued': 'Gerou um código para instalar agente',
  'agent.token_cancelled': 'Cancelou um código de instalação de agente',
  'agent.revoked': 'Removeu um agente',
  'router.confirmed': 'Confirmou um roteador novo',
  'router.replaced': 'Marcou que um roteador substituiu outro',
  'router.moved': 'Moveu um roteador para outra rede',
  'router.deleted': 'Removeu uma faixa de uma rede',
  'router.nickname': 'Deu apelido ao roteador',
  'router.dns_expected': 'Informou o DNS esperado do roteador',
  'router.firmware_set': 'Informou o firmware do roteador',
  'router.manual_check': 'Marcou uma verificação manual do roteador',
  'router.check_requested': 'Pediu a verificação do roteador',
  'router.vulns_lookup': 'Buscou falhas conhecidas do firmware',
  'scan.requested': 'Pediu uma varredura',
  'scan.authorized': 'Autorizou a varredura de uma rede',
  'scan.denied': 'Negou ou retirou a autorização da varredura',
  'probe.requested': 'Pediu a sondagem de portas',
  'risk.check_requested': 'Pediu a verificação de riscos',
  'priority.refresh': 'Atualizou os dados das falhas da fila',
  'risk.internet_consent': 'Autorizou consulta na internet',
  'device.edit': 'Editou um aparelho',
  'device.merge': 'Juntou dois aparelhos',
  'device.merge_reject': 'Disse que dois aparelhos são diferentes',
  'device.approval': 'Aprovou ou recusou um aparelho',
  'approval.baseline': 'Aprovou a lista de aparelhos',
  'isolation.test_requested': 'Pediu o teste da rede de visitantes',
  'isolation.not_applicable': 'Marcou que não há rede de visitantes',
  'guide.conclude': 'Concluiu o Guia do técnico',
  'guide.passwords': 'Respondeu sobre as senhas no Guia',
  'dhcp.compare': 'Comparou com a lista do DHCP',
  'csv.export': 'Exportou a lista em CSV',
  'audit.export': 'Exportou a auditoria em CSV',
  'oui.update': 'Atualizou a base de fabricantes',
  'oui.auto': 'Atualização automática de fabricantes',
  'params.update': 'Alterou os parâmetros',
  'ai.settings': 'Alterou os ajustes da IA',
  'ai.key_set': 'Cadastrou a chave da IA',
  'ai.key_delete': 'Apagou a chave da IA',
  'ai.analyze': 'Pediu análise de aparelho com IA',
  'active_scan.start': 'Iniciou um scan ativo',
  'active_scan.stop': 'Parou um scan ativo',
  'active_scan.done': 'Scan ativo terminou',
  'retention.purge': 'Apagou registros com mais de 2 anos',
};

const input =
  'h-[30px] rounded-md border border-[#D2D2D7] bg-white px-2 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25';

/** Data do campo (AAAA-MM-DD, no fuso do navegador) → início ou fim do dia em RFC 3339. */
export function dayBound(day: string, end: boolean): string {
  if (!day) return '';
  const [y, m, d] = day.split('-').map(Number);
  const dt = end ? new Date(y!, m! - 1, d!, 23, 59, 59) : new Date(y!, m! - 1, d!, 0, 0, 0);
  return dt.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** Detalhe curto da linha: alvo e campos do detalhe, sem segredos (o servidor já não grava). */
function detailText(e: AuditEntry): string {
  const parts: string[] = [];
  // O alvo que repete quem fez ou o local da linha não diz nada novo.
  const redundant = (e.target_type === 'user' && e.target_id === e.user_id) || (e.target_type === 'network' && e.target_id === e.network_id);
  if ((e.target_type || e.target_id) && !redundant) parts.push([e.target_type, e.target_id].filter(Boolean).join(' '));
  for (const [k, v] of Object.entries(e.detail ?? {})) {
    if (v === null || v === undefined || v === '') continue;
    parts.push(`${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`);
  }
  return parts.join(' · ');
}

export function AuditView({ api }: { api: Api }) {
  const { t, lang } = useLang();
  const [network, setNetwork] = useState('');
  const [action, setAction] = useState('');
  const [user, setUser] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [next, setNext] = useState(0);
  const [facets, setFacets] = useState<AuditResponse['facets']>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const query: AuditQuery = { network, action, user, from: dayBound(from, false), to: dayBound(to, true) };
  const key = JSON.stringify(query);

  const load = useCallback(
    async (q: AuditQuery, append: boolean) => {
      setLoading(true);
      try {
        const r = await api.audit(q, !append);
        if (r.facets) setFacets(r.facets);
        setEntries((old) => (append ? [...old, ...r.entries] : r.entries));
        setNext(r.next_before_id);
        setError(null);
      } catch {
        setError(t('Não consegui falar com o servidor.'));
      } finally {
        setLoading(false);
      }
    },
    [api, t],
  );
  useEffect(() => {
    void load(JSON.parse(key) as AuditQuery, false);
  }, [key, load]);

  const actName = (code: string) => (auditActionName[code] ? t(auditActionName[code]) : code);
  const when = (iso: string) =>
    new Date(iso).toLocaleString(lang === 'pt' ? 'pt-BR' : 'en', {
      day: '2-digit',
      month: '2-digit',
      year: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  const actions = [...(facets?.actions ?? [])].sort((a, b) => actName(a).localeCompare(actName(b)));
  const filtered = !!(network || action || user || from || to);
  const cols = 'grid grid-cols-[128px_minmax(110px,1fr)_minmax(110px,1fr)_minmax(200px,2fr)_minmax(160px,2fr)_110px] items-start gap-3';

  return (
    <div className="flex flex-col gap-4">
      <p className="text-[13px] text-[#6E6E73]">
        {t(
          'Registro de tudo o que foi feito no ASM: quem fez, quando, em qual rede e de qual endereço. Ninguém consegue alterar nem apagar este registro. O dono do servidor vê todas as redes; quem é administrador de uma rede vê só as redes que administra.',
        )}
      </p>
      <div className="flex flex-wrap items-end gap-3 text-[12px] text-[#6E6E73]">
        <label className="flex flex-col gap-1">
          {t('Rede')}
          <select className={input} value={network} onChange={(e) => setNetwork(e.target.value)}>
            <option value="">{t('Todos')}</option>
            {(facets?.networks ?? []).map((n) => (
              <option key={n.id} value={n.id}>
                {networkLabel(n, lang)}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          {t('O que aconteceu')}
          <select className={`${input} max-w-[280px]`} value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="">{t('Tudo')}</option>
            {actions.map((a) => (
              <option key={a} value={a}>
                {actName(a)}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          {t('Quem')}
          <select className={input} value={user} onChange={(e) => setUser(e.target.value)}>
            <option value="">{t('Todos')}</option>
            {(facets?.users ?? []).map((u) => (
              <option key={u.id} value={u.id}>
                {u.username}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          {t('De')}
          <input type="date" className={input} value={from} onChange={(e) => setFrom(e.target.value)} />
        </label>
        <label className="flex flex-col gap-1">
          {t('Até')}
          <input type="date" className={input} value={to} onChange={(e) => setTo(e.target.value)} />
        </label>
        {filtered && (
          <button
            type="button"
            className="h-[30px] text-[12.5px] text-[#1E7BFF] hover:underline"
            onClick={() => {
              setNetwork('');
              setAction('');
              setUser('');
              setFrom('');
              setTo('');
            }}
          >
            {t('Limpar filtros')}
          </button>
        )}
        <span className="flex-1" />
        <a className={`${btn} inline-flex items-center`} href={'/api/audit.csv' + auditParams(query)} download>
          {t('Exportar CSV')}
        </a>
      </div>
      {error && (
        <p role="alert" className="rounded-lg bg-[#FFE5E3] px-3 py-2 text-[13px] text-[#D70015]">
          {error}
        </p>
      )}
      <div className="overflow-x-auto rounded-[10px] border border-[#E5E5EA] bg-white">
        <div className={`${cols} px-4 py-2 text-[10.5px] font-bold tracking-wide text-[#8A8A8E] uppercase`} role="row">
          <span>{t('Quando')}</span>
          <span>{t('Quem')}</span>
          <span>{t('Rede')}</span>
          <span>{t('O que aconteceu')}</span>
          <span>{t('Detalhe')}</span>
          <span>{t('Endereço de origem')}</span>
        </div>
        <ul aria-label={t('Auditoria')}>
          {entries.map((e) => {
            const detail = detailText(e);
            const failed = e.action === 'auth.login_failed';
            return (
              <li key={e.id} className={`${cols} border-t border-[#F0F0F3] px-4 py-2 text-[13px]`} data-testid={`audit-${e.id}`}>
                <span className="text-[12.5px] text-[#6E6E73] tabular-nums">{when(e.created_at)}</span>
                <span className="truncate">
                  {e.username ? (
                    <b className="font-semibold">{e.username}</b>
                  ) : e.agent_name || e.agent_id ? (
                    <>
                      {t('Agente ')}
                      {e.agent_name || e.agent_id}
                    </>
                  ) : (
                    <span className="text-[#86868B]">{t('Sistema')}</span>
                  )}
                </span>
                <span className="truncate">
                  {e.network_id ? networkLabel({ id: e.network_id, name: e.network_name ?? e.network_id }, lang) : <span className="text-[#86868B]">{t('Servidor')}</span>}
                </span>
                <span className={failed ? 'text-[#C46A00]' : ''} title={e.action}>
                  {actName(e.action)}
                </span>
                <span className="truncate text-[12px] text-[#6E6E73]" title={detail}>
                  {detail}
                </span>
                <span className="truncate font-mono text-[12px] text-[#6E6E73]">{e.source_ip}</span>
              </li>
            );
          })}
        </ul>
        {!loading && entries.length === 0 && (
          <p className="border-t border-[#F0F0F3] px-4 py-6 text-center text-[13px] text-[#86868B]">
            {filtered ? t('Nada encontrado com esses filtros.') : t('Nada registrado ainda.')}
          </p>
        )}
      </div>
      {next > 0 && (
        <div className="flex justify-center">
          <button type="button" className={btn} disabled={loading} onClick={() => void load({ ...query, before_id: next }, true)}>
            {loading ? t('Carregando…') : t('Carregar mais')}
          </button>
        </div>
      )}
      <div className="rounded-[10px] border border-[#D6E4FF] bg-[#F8FAFF] px-4 py-3 text-[12.5px] leading-relaxed text-[#1D1D1F]">
        <b>{t('Para que serve?')}</b>
        {t(
          ' Para responder "quem mudou isso?" quando algo muda sem explicação: um aparelho aprovado, um usuário novo, um roteador movido. Tentativas de entrar com senha errada aparecem em laranja; muitas seguidas do mesmo endereço podem ser alguém tentando adivinhar a senha. O CSV leva os mesmos filtros da tela e fica registrado aqui também.',
        )}
      </div>
    </div>
  );
}
