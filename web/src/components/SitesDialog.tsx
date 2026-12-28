import { useCallback, useEffect, useState } from 'react';
import { ApiError, type Api, type DeletedSite, type ImportedSite, type Site, type SiteDetails, type SiteRouter } from '../api';
import { useLang } from '../i18n/i18n';
import { networkLabel } from '../model';
import { AGENT_DOT, siteAgentState, siteColor } from '../sites';
import { DeleteSiteDialog } from './DeleteSiteDialog';
import { btn, btnPrimary, Modal } from './Dialogs';
import { NewRouterDialog, routerDetail, routerName, routerSeenBy } from './NewRouterDialog';
import { ExportSiteDialog, ImportSiteDialog } from './TransferDialogs';

/** dd/mm hh:mm na hora local (ou mm-dd em inglês). */
function when(iso: string | undefined, pt: boolean): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  const day = pt ? `${p(d.getDate())}/${p(d.getMonth() + 1)}` : `${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  return `${day} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const field =
  'h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-3 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25 disabled:bg-[#F2F2F7] disabled:text-[#6E6E73]';

const empty: SiteDetails = { name: '', contact: '', address: '', notes: '' };

/**
 * Gerenciar locais (LocationsWindow da v0.8.5, Marco 2): locais à esquerda,
 * ficha (nome, contato, endereço, notas) e roteadores à direita, arquivar e
 * desarquivar. Só o owner cria locais; só o admin do local edita a ficha.
 * Diferente da v0.8.5, todos os locais ficam ao vivo (cada um com seu agente).
 */
export function SitesDialog({
  api,
  currentId,
  onChanged,
  onOpen,
  onClose,
}: {
  api: Api;
  currentId: string;
  /** Algo mudou (nome, local novo, arquivado): o App relê redes e locais. */
  onChanged: () => void;
  onOpen: (id: string) => void;
  onClose: () => void;
}) {
  const { t, lang } = useLang();
  const pt = lang === 'pt';
  const [sites, setSites] = useState<Site[] | null>(null);
  const [canCreate, setCanCreate] = useState(false);
  const [sel, setSel] = useState(currentId);
  const [form, setForm] = useState<SiteDetails>(empty);
  const [dirty, setDirty] = useState(false);
  const [routers, setRouters] = useState<SiteRouter[] | null>(null);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [nick, setNick] = useState<{ id: string; value: string } | null>(null);
  const [moving, setMoving] = useState<{ id: string; dest: string } | null>(null);
  const [answering, setAnswering] = useState<SiteRouter | null>(null);
  const [transfer, setTransfer] = useState<'export' | 'import' | null>(null);
  const [imported, setImported] = useState<ImportedSite | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleted, setDeleted] = useState<DeletedSite | null>(null);
  const [info, setInfo] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [loadErr, setLoadErr] = useState(false);

  const load = useCallback(
    (select?: string) =>
      api
        .sites()
        .then((r) => {
          setSites(r.sites);
          setCanCreate(r.can_create);
          if (select) setSel(select);
        })
        .catch(() => setLoadErr(true)),
    [api],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const site = sites?.find((s) => s.id === sel) ?? sites?.[0];
  const isAdmin = site?.role === 'admin';
  // Para onde dá para mover um roteador: locais ativos em que o usuário é admin.
  const destinations = (sites ?? []).filter((x) => !x.archived && x.role === 'admin' && x.id !== site?.id);

  // Troca de local: carrega a ficha e os roteadores.
  useEffect(() => {
    if (!site) return;
    setForm({ name: site.name, contact: site.contact, address: site.address, notes: site.notes });
    setDirty(false);
    setNick(null);
    setMoving(null);
    setInfo('');
    setRouters(null);
    api
      .siteRouters(site.id)
      .then(setRouters)
      .catch(() => setRouters([]));
    // Só ao trocar de local; o resto da lista não importa aqui.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, site?.id]);

  const nameOK = form.name.trim() !== '' && form.name.trim().length <= 64;

  const save = async (quiet = false): Promise<boolean> => {
    if (!site || !dirty || !isAdmin) return true;
    if (!nameOK) {
      if (!quiet) setErr(t('A rede precisa de um nome.'));
      return false;
    }
    setBusy(true);
    setErr('');
    try {
      await api.updateSite(site.id, { ...form, name: form.name.trim() });
      setDirty(false);
      await load();
      onChanged();
      return true;
    } catch {
      if (!quiet) setErr(t('Não consegui salvar a ficha do local.'));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const select = async (id: string) => {
    if (id === site?.id) return;
    await save(true);
    setErr('');
    setDeleted(null);
    setSel(id);
  };

  const create = async () => {
    const name = newName.trim();
    if (!name || busy) return;
    if (!(await save(true))) return;
    setBusy(true);
    setErr('');
    try {
      const r = await api.createSite(name);
      setCreating(false);
      setNewName('');
      await load(r.id);
      onChanged();
    } catch {
      setErr(t('Não consegui criar a rede.'));
    } finally {
      setBusy(false);
    }
  };

  const archive = async () => {
    if (!site || busy) return;
    setBusy(true);
    setErr('');
    try {
      await api.archiveSite(site.id, !site.archived);
      await load();
      onChanged();
    } catch (e) {
      setErr(
        e instanceof ApiError && e.code === 'last_site'
          ? t('Este é o único local ativo. Crie ou desarquive outro antes de arquivar.')
          : t('Não consegui arquivar o local.'),
      );
    } finally {
      setBusy(false);
    }
  };

  const saveNick = async () => {
    if (!site || !nick || busy) return;
    setBusy(true);
    try {
      await api.setRouterNickname(site.id, nick.id, nick.value.trim());
      setNick(null);
      setRouters(await api.siteRouters(site.id));
    } catch {
      setErr(t('Não consegui salvar o apelido.'));
    } finally {
      setBusy(false);
    }
  };

  const move = async () => {
    if (!site || !moving || !moving.dest || busy) return;
    setBusy(true);
    try {
      await api.moveRouter(site.id, moving.id, moving.dest);
      setMoving(null);
      setInfo(`${t('Roteador movido para ')}${sites?.find((x) => x.id === moving.dest)?.name ?? moving.dest}.`);
      setRouters(await api.siteRouters(site.id));
      onChanged();
    } catch (e) {
      setErr(
        e instanceof ApiError && e.code === 'router_exists'
          ? t('O local de destino já tem um roteador com esta identificação. Para não misturar os aparelhos dos dois, ele não foi movido.')
          : t('Não consegui mover o roteador.'),
      );
    } finally {
      setBusy(false);
    }
  };

  const set = (k: keyof SiteDetails) => (e: { target: { value: string } }) => {
    setForm((f) => ({ ...f, [k]: e.target.value }));
    setDirty(true);
  };

  const agentText = (s: Site) => {
    const st = siteAgentState(s);
    if (st === 'none') return t('Sem agente nesta rede');
    return st === 'online' ? t('Agente online') : t('Agente offline');
  };

  return (
    <Modal label={t('Gerenciar locais')} onClose={onClose} width={840}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Gerenciar locais')}</h2>
      <p className="mt-0.5 text-[12px] text-[#6E6E73]">
        {t(
          'Cada local é uma rede de cliente (casa, loja, escritório), com seus roteadores, aparelhos e agente. Arquivar só esconde o local; excluir apaga tudo de vez.',
        )}
      </p>
      {loadErr && <p className="mt-3 text-[12px] text-[#D70015]">{t('Não consegui carregar os locais.')}</p>}

      <div className="mt-4 flex gap-4">
        {/* Esquerda: locais */}
        <div className="flex w-[230px] shrink-0 flex-col">
          <div
            role="listbox"
            aria-label={t('Locais')}
            className="max-h-[400px] min-h-[200px] overflow-y-auto rounded-[10px] border border-[#D2D2D7] bg-white p-1"
          >
            {sites?.map((s) => {
              const on = s.id === site?.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  role="option"
                  aria-selected={on}
                  onClick={() => void select(s.id)}
                  className={`flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left ${on ? 'bg-[#1E7BFF] text-white' : 'hover:bg-[#F2F2F7]'}`}
                >
                  <span
                    className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] text-[12px] font-bold text-white"
                    style={{ background: siteColor(s) }}
                  >
                    {(networkLabel(s, lang) || '?').slice(0, 1).toUpperCase()}
                  </span>
                  <span className="min-w-0">
                    <span className={`block truncate text-[13px] ${!on && s.archived ? 'text-[#8E8E93]' : ''}`}>
                      {networkLabel(s, lang)}
                    </span>
                    <span className={`block truncate text-[11px] ${on ? 'text-[#E8F1FE]' : 'text-[#8E8E93]'}`}>
                      {s.archived ? t('arquivado · ') : ''}
                      {s.routers}
                      {s.routers === 1 ? t(' roteador') : t(' roteadores')} · {s.devices}
                      {t(' aparelhos')}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
          {canCreate &&
            (creating ? (
              <form
                className="mt-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  void create();
                }}
              >
                <input
                  autoFocus
                  aria-label={t('Nome da rede nova')}
                  placeholder={t('ex.: Padaria Sol, Clínica Vida')}
                  value={newName}
                  maxLength={64}
                  onChange={(e) => setNewName(e.target.value)}
                  className={field}
                />
                <div className="mt-1.5 flex justify-end gap-2">
                  <button type="button" className={btn} onClick={() => setCreating(false)}>
                    {t('Cancelar')}
                  </button>
                  <button type="submit" className={btnPrimary} disabled={!newName.trim() || busy}>
                    {t('Criar')}
                  </button>
                </div>
              </form>
            ) : (
              <>
                <button type="button" className={`${btn} mt-2 w-full`} onClick={() => setCreating(true)}>
                  {t('+ Nova rede')}
                </button>
                <button
                  type="button"
                  className={`${btn} mt-2 w-full`}
                  title={t('Traz uma rede de outro servidor do ASM, de um arquivo de Exportar rede.')}
                  onClick={() => setTransfer('import')}
                >
                  {t('Importar rede…')}
                </button>
              </>
            ))}
        </div>

        {/* Direita: ficha e roteadores */}
        {site && (
          <div className="min-w-0 flex-1">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void save();
              }}
              className="grid grid-cols-[84px_1fr] items-center gap-x-3 gap-y-2 text-[12.5px] text-[#3A3A3C]"
            >
              <label htmlFor="site-name">{t('Rede')}</label>
              <input id="site-name" className={field} value={form.name} maxLength={64} disabled={!isAdmin} onChange={set('name')} />
              <label htmlFor="site-contact">{t('Contato')}</label>
              <input
                id="site-contact"
                className={field}
                value={form.contact}
                maxLength={200}
                placeholder={t('Nome e telefone de quem atende')}
                disabled={!isAdmin}
                onChange={set('contact')}
              />
              <label htmlFor="site-address">{t('Endereço')}</label>
              <input
                id="site-address"
                className={field}
                value={form.address}
                maxLength={200}
                disabled={!isAdmin}
                onChange={set('address')}
              />
              <label htmlFor="site-notes">{t('Notas')}</label>
              <input
                id="site-notes"
                className={field}
                value={form.notes}
                maxLength={2000}
                placeholder={t('Horário de visita, senha do Wi-Fi fica com o dono, etc.')}
                disabled={!isAdmin}
                onChange={set('notes')}
              />
              <span />
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-[11.5px] text-[#6E6E73]">
                  <span aria-hidden className="h-2 w-2 rounded-full" style={{ background: AGENT_DOT[siteAgentState(site)] }} />
                  {agentText(site)}
                  {site.last_scan_at ? ` · ${t('última varredura ')}${when(site.last_scan_at, pt)}` : ''}
                </span>
                {isAdmin ? (
                  <button type="submit" className={btnPrimary} disabled={!dirty || !nameOK || busy}>
                    {t('Salvar')}
                  </button>
                ) : (
                  <span className="text-[11.5px] text-[#8E8E93]">{t('Só o admin do local altera a ficha.')}</span>
                )}
              </div>
            </form>

            <h3 className="mt-5 text-[11px] font-semibold tracking-wide text-[#6E6E73]">{t('ROTEADORES DESTA REDE')}</h3>
            <div className="mt-1.5 max-h-[170px] overflow-y-auto rounded-[10px] border border-[#D2D2D7] bg-white">
              {routers === null && <p className="px-3 py-2 text-[12.5px] text-[#6E6E73]">…</p>}
              {routers?.length === 0 && (
                <p className="px-3 py-2 text-[12.5px] text-[#6E6E73]">
                  {t('Nenhum roteador ainda. Ele aparece na primeira varredura do agente deste local.')}
                </p>
              )}
              {routers?.map((r) => (
                <div key={r.id} className="flex items-center gap-3 border-b border-[#E5E5EA] px-3 py-1.5 last:border-b-0">
                  {nick?.id === r.id ? (
                    <form
                      className="flex flex-1 items-center gap-2"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void saveNick();
                      }}
                    >
                      <input
                        autoFocus
                        aria-label={t('Apelido do roteador')}
                        placeholder={t('Ex.: Loja Centro, Recepção, Visitantes. Deixe vazio para mostrar a sub-rede.')}
                        value={nick.value}
                        maxLength={64}
                        onChange={(e) => setNick({ id: r.id, value: e.target.value })}
                        className={field}
                      />
                      <button type="button" className={btn} onClick={() => setNick(null)}>
                        {t('Cancelar')}
                      </button>
                      <button type="submit" className={btnPrimary} disabled={busy}>
                        {t('Salvar')}
                      </button>
                    </form>
                  ) : (
                    moving?.id === r.id ? (
                    <form
                      className="flex flex-1 flex-col gap-1.5"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void move();
                      }}
                    >
                      <div className="text-[12px] text-[#1D1D1F]">
                        {t('Mover')} <b>{routerName(r)}</b> {t('para:')}
                      </div>
                      <div className="flex items-center gap-2">
                        <select
                          autoFocus
                          aria-label={t('Local de destino')}
                          value={moving.dest}
                          onChange={(e) => setMoving({ id: r.id, dest: e.target.value })}
                          className={field}
                        >
                          {destinations.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.name}
                            </option>
                          ))}
                        </select>
                        <button type="button" className={btn} onClick={() => setMoving(null)}>
                          {t('Cancelar')}
                        </button>
                        <button type="submit" className={btnPrimary} disabled={busy || !moving.dest}>
                          {t('Mover')}
                        </button>
                      </div>
                      <p className="text-[11px] leading-snug text-[#6E6E73]">
                        {t('O roteador vai com os aparelhos, o histórico e os achados. O agente que o enxerga continua neste local e passa a atender os dois.')}
                      </p>
                    </form>
                  ) : (
                    <>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5 truncate text-[13px] text-[#1D1D1F]">
                          <span className="truncate">{routerName(r)}</span>
                          {r.pending && (
                            <span className="shrink-0 rounded bg-[#FFE7B3] px-1.5 text-[10.5px] font-semibold text-[#8A5A00]">{t('novo')}</span>
                          )}
                        </div>
                        <div className="truncate text-[11.5px] text-[#6E6E73]">
                          {routerDetail(r, t)}
                          {' · '}
                          {r.devices}
                          {t(' aparelhos')}
                          {r.last_scan_at ? ` · ${when(r.last_scan_at, pt)}` : ''}
                        </div>
                        {routerSeenBy(r, t) && <div className="truncate text-[11px] text-[#8E8E93]">{routerSeenBy(r, t)}</div>}
                      </div>
                      {isAdmin && r.pending && (
                        <button type="button" className={btnPrimary} onClick={() => setAnswering(r)}>
                          {t('Responder…')}
                        </button>
                      )}
                      {isAdmin && (
                        <button type="button" className={btn} onClick={() => setNick({ id: r.id, value: r.nickname ?? '' })}>
                          {t('Renomear…')}
                        </button>
                      )}
                      {isAdmin && destinations.length > 0 && (
                        <button
                          type="button"
                          className={btn}
                          title={t('Passa este roteador (com aparelhos e histórico) para outra rede.')}
                          onClick={() => setMoving({ id: r.id, dest: destinations[0]?.id ?? '' })}
                        >
                          {t('Mover…')}
                        </button>
                      )}
                    </>
                  )
                  )}
                </div>
              ))}
            </div>
            <p className="mt-2 text-[11px] text-[#8E8E93]">
              {t('Cada roteador é reconhecido pelo MAC. Se a rede trocar de roteador, o app pergunta e junta com o antigo.')}
            </p>

            {imported?.id === site.id && !err && (
              <p role="status" className="mt-3 text-[12px] text-[#248A3D]">
                {t('Rede importada: ')}
                {imported.devices}
                {imported.devices === 1 ? t(' aparelho') : t(' aparelhos')}
                {t(', como estavam em ')}
                {when(imported.exported_at, pt)}.
              </p>
            )}
            {deleted && !err && (
              <p role="status" className="mt-3 text-[12px] text-[#248A3D]">
                {t('Rede excluída: ')}
                {deleted.name} ({deleted.devices}
                {deleted.devices === 1 ? t(' aparelho') : t(' aparelhos')}).
              </p>
            )}
            {err && <p className="mt-3 text-[12px] text-[#D70015]">{err}</p>}
            {info && !err && <p className="mt-3 text-[12px] text-[#248A3D]">{info}</p>}

            <div className="mt-4 flex items-start justify-between gap-2 whitespace-nowrap">
              <div className="flex flex-wrap gap-2">
                {isAdmin && (
                  <button
                    type="button"
                    className={btn}
                    disabled={busy}
                    onClick={() => void archive()}
                    title={t('Some do seletor. Nada é apagado; dá para desarquivar aqui.')}
                  >
                    {site.archived ? t('Desarquivar') : t('Arquivar rede')}
                  </button>
                )}
                {isAdmin && (
                  <button
                    type="button"
                    className={btn}
                    disabled={busy}
                    title={t('Baixa esta rede inteira num arquivo, para abrir em outro servidor do ASM.')}
                    onClick={async () => {
                      if (await save()) setTransfer('export');
                    }}
                  >
                    {t('Exportar rede…')}
                  </button>
                )}
                {canCreate && (
                  <button
                    type="button"
                    className={btn}
                    disabled={busy}
                    title={t('Apaga esta rede e tudo o que há nela. Não dá para desfazer.')}
                    onClick={async () => {
                      if (await save()) setDeleting(true);
                    }}
                  >
                    {t('Excluir rede…')}
                  </button>
                )}
                {!site.archived && site.id !== currentId && (
                  <button
                    type="button"
                    className={btn}
                    onClick={async () => {
                      if (await save(true)) onOpen(site.id);
                    }}
                  >
                    {t('Abrir')}
                  </button>
                )}
              </div>
              <button
                type="button"
                className={btn}
                onClick={async () => {
                  if (await save()) onClose();
                }}
              >
                {t('Fechar')}
              </button>
            </div>
          </div>
        )}
      </div>
      {deleting && site && (
        <DeleteSiteDialog
          api={api}
          site={site}
          onExport={() => {
            setDeleting(false);
            setTransfer('export');
          }}
          onDeleted={async (r) => {
            setDeleting(false);
            setErr('');
            await load();
            onChanged();
            setDeleted(r);
          }}
          onClose={() => setDeleting(false)}
        />
      )}
      {transfer === 'export' && site && <ExportSiteDialog api={api} site={site} onClose={() => setTransfer(null)} />}
      {transfer === 'import' && (
        <ImportSiteDialog
          api={api}
          onClose={() => setTransfer(null)}
          onImported={async (r) => {
            setTransfer(null);
            await save(true);
            setErr('');
            await load(r.id);
            onChanged();
            setImported(r);
          }}
        />
      )}
      {answering && site && routers && (
        <NewRouterDialog
          api={api}
          networkId={site.id}
          router={answering}
          routers={routers}
          sites={destinations}
          onClose={() => setAnswering(null)}
          onDone={async (msg) => {
            setAnswering(null);
            setInfo(msg);
            setRouters(await api.siteRouters(site.id).catch(() => []));
            onChanged();
          }}
        />
      )}
    </Modal>
  );
}
