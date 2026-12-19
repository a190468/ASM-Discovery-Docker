import { useEffect, useRef, useState } from 'react';
import { ApiError, type Api, type VendorSource, type VendorsInfo, type VendorsResult } from '../api';
import icOui from '../assets/sidebar/oui.png';
import { useLang, type Lang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/** Base com mais de 60 dias merece o aviso "vale atualizar". */
const staleDays = 60;

function fmtDate(iso: string, lang: Lang): string {
  const [y, m, d] = iso.slice(0, 10).split('-');
  if (!y || !m || !d) return iso;
  return lang === 'pt' ? `${d}/${m}/${y}` : `${y}-${m}-${d}`;
}

function ageDays(iso: string): number {
  const t = Date.parse(iso.slice(0, 10) + 'T00:00:00Z');
  return Number.isNaN(t) ? 0 : Math.floor((Date.now() - t) / 86_400_000);
}

const originText: Record<VendorsInfo['origin'], string> = {
  embedded: 'veio junto com esta versão do ASM',
  ieee: 'baixada da IEEE',
  project: 'baixada da cópia conferida do projeto',
  file: 'importada de arquivo',
};

const whatText: Record<VendorSource['what'], string> = {
  ma_l: 'lista principal (prefixos de 6 dígitos)',
  ma_m: 'blocos médios (7 dígitos)',
  ma_s: 'blocos pequenos (9 dígitos)',
  project: 'cópia conferida do projeto',
};

/**
 * Atualizar fabricantes (LoadOUIManual da v0.8.5). O original só abria um
 * arquivo; aqui o servidor baixa, mas só depois que um administrador lê de
 * onde e clica "Baixar agora" (pedido do André). Importar arquivo continua
 * para redes sem internet.
 */
export function VendorsDialog({ api, onClose, onUpdated }: { api: Api; onClose: () => void; onUpdated: () => void }) {
  const { t, lang } = useLang();
  const [data, setData] = useState<{ info: VendorsInfo; sources: VendorSource[]; can_update: boolean } | null>(null);
  const [loadErr, setLoadErr] = useState(false);
  const [busy, setBusy] = useState<'' | 'download' | 'import'>('');
  const [result, setResult] = useState<VendorsResult | null>(null);
  const [err, setErr] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);
  const n = (v: number) => v.toLocaleString(lang === 'pt' ? 'pt-BR' : 'en');

  useEffect(() => {
    api
      .vendors()
      .then(setData)
      .catch(() => setLoadErr(true));
  }, [api]);

  async function run(kind: 'download' | 'import', go: () => Promise<VendorsResult>) {
    setBusy(kind);
    setErr('');
    setResult(null);
    try {
      const r = await go();
      setResult(r);
      setData((d) => (d ? { ...d, info: r.info } : d));
      onUpdated();
    } catch (e) {
      if (e instanceof ApiError && typeof e.body.message === 'string') {
        setErr(
          (e.code === 'invalid' ? t('A lista foi recusada e nada mudou: ') : t('Não consegui baixar e nada mudou: ')) + e.body.message,
        );
      } else if (e instanceof ApiError && e.code === 'busy') {
        setErr(t('Já há uma atualização em andamento. Espere terminar.'));
      } else if (e instanceof ApiError && e.code === 'file_too_large') {
        setErr(t('Arquivos grandes demais (máximo de 40 MB no total).'));
      } else {
        setErr(t('Não consegui falar com o servidor.'));
      }
    } finally {
      setBusy('');
    }
  }

  async function importFiles(list: FileList | null) {
    if (!list || list.length === 0) return;
    const files = await Promise.all([...list].slice(0, 5).map(async (f) => ({ name: f.name, text: await f.text() })));
    await run('import', () => api.vendorsImport(files));
    if (fileRef.current) fileRef.current.value = '';
  }

  const info = data?.info;
  const ieee = data?.sources.filter((s) => s.what !== 'project') ?? [];
  const project = data?.sources.find((s) => s.what === 'project');
  const stale = info ? ageDays(info.date) > staleDays : false;
  const can = !!data?.can_update;

  return (
    <Modal label={t('Atualizar fabricantes')} onClose={() => !busy && onClose()} width={560}>
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF]">
          <img src={icOui} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Atualizar fabricantes')}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('A lista que diz quem fabricou cada aparelho, pelo MAC.')}</p>
        </div>
      </div>

      <p className="mt-4 text-[13px] leading-5 text-[#1D1D1F]">
        {t(
          'Todo aparelho de rede tem um MAC. O começo dele diz quem fabricou (Apple, Samsung, Intelbras…). Essa lista é publicada pela IEEE, a entidade que distribui esses números, e ganha fabricantes novos toda semana. Com a lista velha, aparelhos lançados há pouco aparecem sem fabricante.',
        )}
      </p>

      {loadErr && <p className="mt-3 text-[12px] text-[#D70015]">{t('Não consegui falar com o servidor.')}</p>}
      {info && (
        <div className="mt-4 rounded-lg border border-[#E5E5EA] bg-white px-3 py-2.5 text-[13px]" data-testid="vendors-current">
          <div className="font-semibold text-[#1D1D1F]">
            {t('Lista em uso: ')}
            {n(info.prefixes)}
            {t(' prefixos, de ')}
            {fmtDate(info.date, lang)}
          </div>
          <div className="text-[12px] text-[#6E6E73]">
            {t(originText[info.origin])}
            {info.by ? `${t(', por ')}${info.by}` : ''}
          </div>
          {stale && <div className="mt-1.5 text-[12px] font-semibold text-[#C46A00]">{t('Tem mais de 2 meses. Vale atualizar.')}</div>}
        </div>
      )}

      {data && (
        <div className="mt-4 text-[12.5px] leading-5 text-[#424245]">
          <div className="mb-1 font-semibold text-[#1D1D1F]">{t('De onde vou baixar, se você clicar em Baixar agora:')}</div>
          <ol className="ml-4 list-decimal">
            <li>
              {t('Da IEEE, a fonte oficial (uns 5 MB):')}
              <ul className="ml-3 list-disc">
                {ieee.map((s) => (
                  <li key={s.url}>
                    <code className="break-all text-[11.5px]">{s.url}</code> <span className="text-[#86868B]">· {t(whatText[s.what])}</span>
                  </li>
                ))}
              </ul>
            </li>
            {project && (
              <li>
                {t('Só se a IEEE recusar: a cópia já conferida que o projeto atualiza toda semana:')}{' '}
                <code className="break-all text-[11.5px]">{project.url}</code>
              </li>
            )}
          </ol>
          <p className="mt-1.5 text-[12px] text-[#6E6E73]">
            {t(
              'Nada é baixado sem o seu clique. O servidor do ASM precisa de acesso à internet nesses endereços. A lista nova é conferida antes de entrar e vale na hora para todos os aparelhos.',
            )}
          </p>
        </div>
      )}

      {data && !can && (
        <p className="mt-3 rounded-lg bg-[#EEF0F4] px-3 py-2 text-[12.5px] text-[#424245]">
          {t('Só um administrador pode atualizar a lista, porque ela vale para todas as redes.')}
        </p>
      )}
      {busy === 'download' && (
        <p role="status" className="mt-3 text-[12.5px] text-[#1E7BFF]">
          {t('Baixando e conferindo a lista… pode levar até 1 minuto.')}
        </p>
      )}
      {busy === 'import' && (
        <p role="status" className="mt-3 text-[12.5px] text-[#1E7BFF]">
          {t('Lendo e conferindo o arquivo…')}
        </p>
      )}
      {result && (
        <div role="status" className="mt-3 rounded-lg bg-[#E3F7E8] px-3 py-2 text-[12.5px] text-[#1F6B32]" data-testid="vendors-result">
          <div className="font-semibold">
            {t('Pronto. Lista nova com ')}
            {n(result.info.prefixes)}
            {t(' prefixos (antes ')}
            {n(result.previous)}
            {t(').')}
          </div>
          <div>
            {result.changed === 1
              ? t('1 aparelho teve o fabricante atualizado.')
              : `${n(result.changed)}${t(' aparelhos tiveram o fabricante atualizado.')}`}
          </div>
          {result.merged && <div>{t('O arquivo tinha só parte da lista; ele foi somado à lista que já estava em uso.')}</div>}
          {result.ieee_error && (
            <div className="mt-1 text-[#7A4300]">
              {t('A IEEE não respondeu direito, então usei a cópia conferida do projeto. Detalhe: ')}
              {result.ieee_error}
            </div>
          )}
        </div>
      )}
      {err && (
        <p role="alert" className="mt-3 text-[12.5px] text-[#D70015]">
          {err}
        </p>
      )}

      <input
        ref={fileRef}
        type="file"
        multiple
        accept=".csv,.txt,text/csv,text/plain"
        className="hidden"
        data-testid="vendors-file"
        onChange={(e) => void importFiles(e.target.files)}
      />
      <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
        <span className="mr-auto text-[11.5px] text-[#86868B]">
          {t('Sem internet? Importe oui.csv, mam.csv, oui36.csv ou oui.txt da IEEE.')}
        </span>
        <button type="button" className={btn} disabled={!can || !!busy} onClick={() => fileRef.current?.click()}>
          {t('Importar arquivo…')}
        </button>
        <button type="button" className={btn} disabled={!!busy} onClick={onClose}>
          {t('Fechar')}
        </button>
        <button type="button" className={btnPrimary} disabled={!can || !!busy} onClick={() => void run('download', api.vendorsDownload)}>
          {t('Baixar agora')}
        </button>
      </div>
    </Modal>
  );
}
