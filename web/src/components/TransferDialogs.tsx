import { useRef, useState } from 'react';
import { ApiError, type Api, type ImportedSite, type ImportPreview, type Site } from '../api';
import { downloadBlob, fileSafe, today } from '../csv';
import { useLang } from '../i18n/i18n';
import { networkLabel } from '../model';
import { btn, btnPrimary, Modal } from './Dialogs';
import { routerName } from './NewRouterDialog';

/** Extensão própria: com .gz, o Safari descompacta o arquivo ao baixar. */
const EXT = '.asmrede';

/** Exportar rede: baixa um arquivo com o local inteiro, para abrir em outra instalação do ASM. */
export function ExportSiteDialog({ api, site, onClose }: { api: Api; site: Site; onClose: () => void }) {
  const { t, lang } = useLang();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const name = networkLabel(site, lang);
  const go = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      downloadBlob(`asm-rede-${fileSafe(name)}-${today()}${EXT}`, await api.exportSite(site.id));
      onClose();
    } catch {
      setErr(t('Não consegui exportar a rede.'));
      setBusy(false);
    }
  };
  return (
    <Modal label={t('Exportar rede')} onClose={onClose} width={500}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Exportar rede')}</h2>
      <p className="mt-0.5 text-[12px] text-[#6E6E73]">{name}</p>
      <div className="mt-4 flex flex-col gap-2 text-[13px] leading-5 text-[#1D1D1F]">
        <p>{t('Baixa um arquivo com esta rede inteira. Abra em outro servidor do ASM, em Redes > Importar.')}</p>
        <p className="text-[12.5px] text-[#424245]">
          {t('Vai no arquivo: dados da rede, roteadores, aparelhos com nomes e notas, portas, histórico, riscos, autorizados, indicadores e relatórios do Guia.')}
        </p>
        <p className="text-[12.5px] text-[#424245]">{t('Não vai: usuários, senhas, chave da IA e auditoria.')}</p>
        <p className="text-[12.5px] text-[#424245]">
          {t('É uma foto deste momento: o que mudar aqui depois não aparece lá.')}
        </p>
        <p className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#7A4300]">
          {t('O arquivo não tem senha e mostra os aparelhos e as falhas da rede do cliente. Guarde e envie só para quem precisa.')}
        </p>
      </div>
      {err && <p className="mt-3 text-[12px] text-[#D70015]">{err}</p>}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose}>
          {t('Cancelar')}
        </button>
        <button type="button" className={btnPrimary} disabled={busy} onClick={() => void go()}>
          {busy ? t('Preparando…') : t('Baixar arquivo')}
        </button>
      </div>
    </Modal>
  );
}

/** Importar rede: cria um local novo com o arquivo de Exportar rede. */
export function ImportSiteDialog({
  api,
  onImported,
  onClose,
}: {
  api: Api;
  onImported: (site: ImportedSite) => void;
  onClose: () => void;
}) {
  const { t } = useLang();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  /** Faixas desmarcadas: por padrão entram todas. */
  const [skip, setSkip] = useState<string[]>([]);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  /** Nome do local em que esta rede já está; '' = não perguntou. */
  const [existing, setExisting] = useState('');

  const message = (e: unknown): string => {
    switch (e instanceof ApiError ? e.code : '') {
      case 'bad_file':
        return t('Este arquivo não é de Exportar rede, ou chegou incompleto. Baixe de novo no outro servidor. O CSV não serve aqui.');
      case 'newer_file':
        return t('O arquivo veio de uma versão mais nova do ASM. Atualize este servidor e tente de novo.');
      case 'file_too_large':
        return t('Arquivo grande demais (o limite é 100 MB).');
      default:
        return t('Não consegui importar a rede. Nada foi alterado.');
    }
  };
  const ranges = preview?.routers ?? [];
  const chosen = ranges.filter((r) => !skip.includes(r.id));
  const picked = useRef<File | null>(null);
  const pick = async (f: File | null) => {
    picked.current = f;
    setFile(f);
    setPreview(null);
    setSkip([]);
    setErr('');
    setExisting('');
    if (!f) return;
    try {
      const p = await api.previewImport(f);
      if (picked.current === f) setPreview(p);
    } catch (e) {
      if (picked.current === f) setErr(message(e));
    }
  };
  const go = async (duplicate: boolean) => {
    if (busy || !file || !preview) return;
    setBusy(true);
    setErr('');
    try {
      onImported(await api.importSite(file, name.trim(), duplicate, chosen.length < ranges.length ? chosen.map((r) => r.id) : []));
    } catch (e) {
      if (e instanceof ApiError && e.code === 'already_imported') setExisting(String(e.body.name ?? ''));
      else setErr(message(e));
      setBusy(false);
    }
  };
  return (
    <Modal label={t('Importar rede')} onClose={onClose} width={500}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Importar rede')}</h2>
      <div className="mt-3 flex flex-col gap-2 text-[13px] leading-5 text-[#1D1D1F]">
        <p>{t('Traz para cá uma rede de outro servidor do ASM. No outro servidor, use Redes > Mais > Exportar e escolha aqui o arquivo.')}</p>
        <p className="text-[12.5px] text-[#424245]">
          {t('Ela entra como uma rede nova e nada se mistura com as que já existem. Os aparelhos aparecem sem estado atual, porque nenhum agente daqui os vê.')}
        </p>
      </div>
      <div className="mt-4 flex items-center gap-3">
        <input
          ref={input}
          type="file"
          accept={EXT}
          aria-label={t('Arquivo da rede')}
          className="hidden"
          onChange={(e) => void pick(e.target.files?.[0] ?? null)}
        />
        <button type="button" className={btn} disabled={busy} onClick={() => input.current?.click()}>
          {t('Escolher arquivo…')}
        </button>
        <span className="min-w-0 truncate text-[12.5px] text-[#6E6E73]">{file ? file.name : t('Nenhum arquivo escolhido')}</span>
      </div>
      {file && !preview && !err && <p className="mt-3 text-[12.5px] text-[#6E6E73]">{t('Lendo o arquivo…')}</p>}
      {ranges.length > 1 && (
        <fieldset className="mt-4">
          <legend className="text-[12.5px] font-semibold text-[#1D1D1F]">{t('O arquivo tem mais de uma faixa. Escolha as que entram:')}</legend>
          <p className="mt-0.5 text-[12px] text-[#6E6E73]">{t('Desmarque o que não é deste lugar, como a rede da sua casa.')}</p>
          <div className="mt-2 rounded-[10px] border border-[#D2D2D7] bg-white">
            {ranges.map((r) => (
              <label
                key={r.id}
                className="flex cursor-pointer items-center gap-2.5 border-b border-[#E5E5EA] px-3 py-2 text-[13px] text-[#1D1D1F] last:border-b-0"
              >
                <input
                  type="checkbox"
                  checked={!skip.includes(r.id)}
                  onChange={(e) => setSkip((l) => (e.target.checked ? l.filter((x) => x !== r.id) : [...l, r.id]))}
                />
                <span className="min-w-0 flex-1 truncate">{routerName(r)}</span>
                <span className="text-[12px] text-[#6E6E73]">
                  {r.devices}
                  {r.devices === 1 ? t(' aparelho') : t(' aparelhos')}
                </span>
              </label>
            ))}
          </div>
          {chosen.length === 0 && <p className="mt-1.5 text-[12px] text-[#D70015]">{t('Escolha pelo menos uma faixa.')}</p>}
        </fieldset>
      )}
      <label htmlFor="import-name" className="mt-4 block text-[12px] font-semibold text-[#6E6E73]">
        {t('Nome da rede (opcional)')}
      </label>
      <input
        id="import-name"
        value={name}
        maxLength={64}
        placeholder={t('Vazio usa o nome que veio no arquivo')}
        onChange={(e) => setName(e.target.value)}
        className="mt-1 h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-3 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
      />
      {existing && (
        <p role="alert" className="mt-3 rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#7A4300]">
          {t('Esta rede já está neste servidor, com o nome ')}
          <b>{existing}</b>
          {t('. Importar de novo cria outra rede e não atualiza a que já existe. Para ficar só com a nova, arquive a antiga depois.')}
        </p>
      )}
      {err && (
        <p role="alert" className="mt-3 text-[12px] text-[#D70015]">
          {err}
        </p>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose}>
          {t('Cancelar')}
        </button>
        <button type="button" className={btnPrimary} disabled={busy || !preview || (ranges.length > 0 && chosen.length === 0)} onClick={() => void go(existing !== '')}>
          {busy ? t('Importando…') : existing ? t('Importar mesmo assim') : t('Importar')}
        </button>
      </div>
    </Modal>
  );
}
