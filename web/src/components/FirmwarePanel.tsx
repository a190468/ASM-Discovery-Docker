import { useEffect, useState } from 'react';
import { ApiError, type Api, type FirmwarePreview, type RouterInfo } from '../api';
import { cveStatusText, firmwareSummary, routerModel, vulnsStale } from '../firmware';
import { useLang } from '../i18n/i18n';
import { Pill } from './AuthorizedView';
import { btn, btnPrimary, Modal } from './Dialogs';

const sevPT: Record<string, string> = {
  CRITICAL: 'crítica',
  HIGH: 'alta',
  MEDIUM: 'média',
  LOW: 'baixa',
};
const sevEN: Record<string, string> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
};

/**
 * Detalhe da caixa FIRMWARE: modelo e versão (digitados pelo técnico), busca
 * de falhas conhecidas (CVE no NVD, KEV da CISA) com confirmação do que sai
 * do servidor, e a lista das falhas com a situação da versão.
 */
export function FirmwarePanel({
  api,
  networkId,
  ri,
  canCheck,
  onChanged,
}: {
  api: Api;
  networkId: string;
  ri: RouterInfo;
  canCheck: boolean;
  onChanged: () => Promise<void> | void;
}) {
  const { t, lang } = useLang();
  const model = routerModel(ri);
  const [version, setVersion] = useState(ri.firmware?.version ?? '');
  const [mVendor, setMVendor] = useState(ri.firmware?.vendor ?? '');
  const [mModel, setMModel] = useState(ri.firmware?.model ?? '');
  const [editModel, setEditModel] = useState(!model.text || !!ri.firmware?.model);
  const [msg, setMsg] = useState<string | null>(null);
  const [preview, setPreview] = useState<FirmwarePreview | null>(null);
  const [showAll, setShowAll] = useState(false);
  useEffect(() => {
    setVersion(ri.firmware?.version ?? '');
    setMVendor(ri.firmware?.vendor ?? '');
    setMModel(ri.firmware?.model ?? '');
  }, [ri.router_id, ri.firmware?.version, ri.firmware?.vendor, ri.firmware?.model]);

  const dirty =
    version.trim() !== (ri.firmware?.version ?? '') ||
    mModel.trim() !== (ri.firmware?.model ?? '') ||
    mVendor.trim() !== (ri.firmware?.vendor ?? '');

  function fail(err: unknown) {
    if (err instanceof ApiError && err.status === 403) setMsg(t('Seu papel nesta rede não permite varrer.'));
    else if (err instanceof ApiError && err.code === 'bad_field') setMsg(t('Texto grande demais ou com caracteres inválidos.'));
    else if (err instanceof ApiError && err.code === 'no_model')
      setMsg(t('Sem modelo para procurar. Digite o modelo do roteador (está na etiqueta).'));
    else if (err instanceof ApiError && err.code === 'running') setMsg(t('Já há uma busca em andamento.'));
    else setMsg(t('Não consegui falar com o servidor.'));
  }

  async function save(): Promise<boolean> {
    try {
      await api.setRouterFirmware(networkId, ri.router_id, {
        version: version.trim(),
        model: editModel ? mModel.trim() : '',
        vendor: editModel ? mVendor.trim() : '',
      });
      setMsg(null);
      await onChanged();
      return true;
    } catch (err) {
      fail(err);
      return false;
    }
  }

  async function askLookup() {
    if (dirty && !(await save())) return;
    try {
      setPreview(await api.routerVulnsPreview(networkId, ri.router_id));
      setMsg(null);
    } catch (err) {
      fail(err);
    }
  }

  async function confirmLookup() {
    setPreview(null);
    try {
      await api.startRouterVulns(networkId, ri.router_id);
      await onChanged();
    } catch (err) {
      fail(err);
    }
  }

  const v = ri.vulns;
  const stale = vulnsStale(ri);
  const fmt = new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', {
    dateStyle: 'short',
    timeStyle: 'short',
  });
  const cves = v ? (showAll ? v.cves : v.cves.slice(0, 12)) : [];
  const input = 'h-7 w-full rounded-md border border-[#D2D2D7] bg-white px-2 text-[13px] disabled:bg-[#F2F2F7]';

  return (
    <div
      className="flex flex-col gap-3 rounded-2xl border border-[#E5E5EA] bg-white px-4 py-3 text-[12.5px] text-[#1D1D1F]"
      data-testid="firmware-panel"
    >
      <div>
        <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{t('Modelo')}</div>
        {!editModel ? (
          <p className="mt-0.5">
            {model.text}
            <span className="text-[#6E6E73]"> · {t('anunciado pelo UPnP')}</span>
            {canCheck && (
              <button type="button" className="ml-2 text-[12px] text-[#007AFF] hover:underline" onClick={() => setEditModel(true)}>
                {t('Corrigir')}
              </button>
            )}
          </p>
        ) : (
          <div className="mt-1 grid grid-cols-2 gap-2">
            <label className="text-[11.5px] text-[#6E6E73]">
              {t('Fabricante')}
              <input
                className={input}
                value={mVendor}
                disabled={!canCheck}
                maxLength={60}
                placeholder="TP-Link"
                onChange={(e) => setMVendor(e.target.value)}
              />
            </label>
            <label className="text-[11.5px] text-[#6E6E73]">
              {t('Modelo (da etiqueta)')}
              <input
                className={input}
                value={mModel}
                disabled={!canCheck}
                maxLength={60}
                placeholder="Archer C6"
                data-testid="firmware-model"
                onChange={(e) => setMModel(e.target.value)}
              />
            </label>
          </div>
        )}
      </div>

      <div>
        <label className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase" htmlFor="fw-version">
          {t('Versão do firmware')}
        </label>
        <input
          id="fw-version"
          className={input}
          value={version}
          disabled={!canCheck}
          maxLength={80}
          placeholder={t('ex.: 1.1.4 Build 20230105')}
          data-testid="firmware-version"
          onChange={(e) => setVersion(e.target.value)}
        />
        <p className="mt-0.5 text-[11.5px] text-[#6E6E73]">
          {t(
            'Copie do painel do roteador (Sistema > Atualização de firmware, ou Status). Quase nenhum roteador informa a versão pela rede.',
          )}
        </p>
      </div>

      {canCheck && (
        <div className="flex flex-wrap gap-2">
          {dirty && <Pill onClick={() => void save()}>{t('Salvar')}</Pill>}
          <Pill primary disabled={!!ri.vulns_running} onClick={() => void askLookup()}>
            {ri.vulns_running ? t('Procurando falhas…') : t('Procurar falhas conhecidas')}
          </Pill>
        </div>
      )}
      {msg && (
        <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#C46A00]">
          {msg}
        </p>
      )}

      {v && (
        <div className="flex flex-col gap-2" data-testid="firmware-result">
          <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">
            {t('Resultado')} · {fmt.format(new Date(v.checked_at))}
          </div>
          {stale && (
            <p className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#C46A00]">
              {t('Este resultado é da versão "') + (v.version ?? '') + t('". Procure de novo para a versão atual.')}
            </p>
          )}
          <p className="leading-snug" data-testid="firmware-summary">
            {firmwareSummary(v, t)}
          </p>
          {v.counts.total > 0 && (
            <p className="text-[11.5px] text-[#6E6E73]">
              {v.counts.total}
              {t(' falha(s) no modelo')} · {v.counts.affected}
              {t(' afeta(m) a versão')} · {v.counts.kev}
              {t(' no KEV')}
              {v.products.length > 0 ? ' · ' + v.products.join(', ') : ''}
            </p>
          )}
          {cves.length > 0 && (
            <ul className="divide-y divide-[#ECECF0] rounded-xl border border-[#ECECF0]">
              {cves.map((c) => {
                const st = cveStatusText(c, t);
                const sev = (lang === 'pt' ? sevPT : sevEN)[(c.severity ?? '').toUpperCase()] ?? '';
                return (
                  <li key={c.id} className="px-3 py-2" data-testid="firmware-cve">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-semibold text-[#007AFF] hover:underline"
                      >
                        {c.id}
                      </a>
                      {c.cvss >= 0 && (
                        <span className="text-[11.5px] text-[#6E6E73]">
                          {c.cvss.toFixed(1)} {sev}
                        </span>
                      )}
                      {c.kev_added && (
                        <span
                          className="rounded-full bg-[#FFE5E3] px-2 text-[10.5px] font-bold text-[#D70015]"
                          title={t('Na lista KEV da CISA desde ') + c.kev_added}
                        >
                          KEV
                        </span>
                      )}
                      {c.ransomware && (
                        <span className="rounded-full bg-[#FFE5E3] px-2 text-[10.5px] font-bold text-[#D70015]">{t('ransomware')}</span>
                      )}
                      <span className="text-[11.5px] font-semibold" style={{ color: st.color }}>
                        {st.text}
                      </span>
                    </div>
                    {c.fixed && c.status !== 'not_affected' && (
                      <div className="text-[11.5px] text-[#6E6E73]">{t('Corrigida na versão ') + c.fixed}</div>
                    )}
                    {c.desc && <div className="text-[11.5px] text-[#6E6E73]">{c.desc}</div>}
                  </li>
                );
              })}
            </ul>
          )}
          {v.cves.length > 12 && !showAll && (
            <button type="button" className="self-start text-[12px] text-[#007AFF] hover:underline" onClick={() => setShowAll(true)}>
              {t('Mostrar todas (') + v.cves.length + ')'}
            </button>
          )}
          <p className="text-[11px] text-[#86868B]">
            {t('Fontes: NVD (NIST) e catálogo KEV da CISA')}
            {v.kev.version ? t(' versão ') + v.kev.version : ''}.{' '}
            {t(
              'A comparação da versão é feita aqui no servidor. Limites: a revisão de hardware (v1, v2...) não é conferida, e falhas recentes podem ainda não ter faixa de versão no NVD.',
            )}
          </p>
        </div>
      )}

      {preview && <LookupConfirm preview={preview} onCancel={() => setPreview(null)} onConfirm={() => void confirmLookup()} />}
    </div>
  );
}

/** "Perguntar antes de sair": mostra exatamente o que vai para fora do servidor. */
function LookupConfirm({ preview, onCancel, onConfirm }: { preview: FirmwarePreview; onCancel: () => void; onConfirm: () => void }) {
  const { t } = useLang();
  const none = preview.queries.length === 0;
  return (
    <Modal label={t('Procurar falhas conhecidas')} onClose={onCancel} width={500}>
      <div className="flex flex-col gap-3 text-[13px] text-[#1D1D1F]" data-testid="firmware-confirm">
        <h2 className="text-[15px] font-bold">{t('Procurar falhas conhecidas')}</h2>
        {none ? (
          <p>{t('Sem modelo para procurar. Digite o modelo do roteador (está na etiqueta).')}</p>
        ) : (
          <>
            <p>{t('Para procurar, o servidor vai falar com a internet. Confira o que sai:')}</p>
            <div className="rounded-xl bg-white px-3 py-2">
              <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{t('Vai para ') + preview.nvd_host}</div>
              {preview.queries.map((q) => (
                <p key={q} className="font-mono text-[12.5px]" data-testid="firmware-confirm-query">
                  "{q}"
                </p>
              ))}
              <p className="text-[11.5px] text-[#6E6E73]">
                {t('Só o nome do modelo, para achar o produto e as falhas dele no banco público do NIST.')}
              </p>
            </div>
            <div className="rounded-xl bg-white px-3 py-2">
              <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{t('Catálogo KEV da CISA')}</div>
              <p className="text-[12.5px]">
                {preview.kev_hosts.length > 0
                  ? t('Download do catálogo inteiro de ') + preview.kev_hosts.join(t(' ou ')) + t('. Nada é enviado.')
                  : t('Já baixado hoje: nada sai.')}
              </p>
            </div>
            <div className="rounded-xl bg-white px-3 py-2">
              <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{t('Não sai')}</div>
              <p className="text-[12.5px]">
                {t(
                  'A versão do firmware, o IP, o nome da rede, os aparelhos e qualquer dado do cliente. A comparação da versão é feita aqui.',
                )}
              </p>
            </div>
            <p className="text-[11.5px] text-[#6E6E73]">
              {t('Buscas repetidas em 7 dias usam o cache e não saem de novo. Pode levar até 1 minuto.')}
            </p>
          </>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className={btn} onClick={onCancel}>
            {t('Cancelar')}
          </button>
          {!none && (
            <button type="button" className={btnPrimary} onClick={onConfirm} data-testid="firmware-confirm-go">
              {t('Consultar')}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}
