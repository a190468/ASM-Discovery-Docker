import { useState } from 'react';
import icExportar from '../assets/sidebar/exportar.png';
import type { CsvFormat } from '../csv';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/**
 * Janela do Exportar CSV: explica em linguagem simples o que vai no arquivo e
 * para que serve, e deixa escolher entre o formato do Excel em português
 * (ponto e vírgula, padrão) e o padrão internacional (vírgula).
 */
export function ExportDialog({
  title,
  intro,
  contents,
  count,
  format,
  onExport,
  onClose,
}: {
  title: string;
  /** O que o arquivo é, já traduzido. */
  intro: string;
  /** O que vai no arquivo, já traduzido. */
  contents: string;
  count: number;
  format: CsvFormat;
  onExport: (format: CsvFormat) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [f, setF] = useState<CsvFormat>(format);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const go = async () => {
    if (busy || count === 0) return;
    setBusy(true);
    setErr('');
    try {
      await onExport(f);
    } catch {
      setErr(t('Não consegui falar com o servidor.'));
      setBusy(false);
    }
  };
  const option = (value: CsvFormat, label: string, hint: string) => (
    <label
      className={`flex cursor-pointer gap-2.5 rounded-lg border px-3 py-2 ${
        f === value ? 'border-[#1E7BFF] bg-[rgba(30,123,255,0.06)]' : 'border-[#D2D2D7] bg-white'
      }`}
    >
      <input type="radio" name="csv-format" className="mt-0.5" checked={f === value} onChange={() => setF(value)} />
      <span>
        <span className="block text-[13px] font-semibold text-[#1D1D1F]">{label}</span>
        <span className="block text-[12px] text-[#6E6E73]">{hint}</span>
      </span>
    </label>
  );
  return (
    <Modal label={title} onClose={onClose} width={500}>
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF]">
          <img src={icExportar} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{title}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('Uma planilha para abrir no Excel, Numbers ou Google Planilhas.')}</p>
        </div>
      </div>
      <div className="mt-4 flex flex-col gap-2 text-[13px] leading-5 text-[#1D1D1F]">
        <p>{intro}</p>
        <p className="text-[12.5px] text-[#424245]">{contents}</p>
        <p className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#7A4300]">
          {t('O arquivo tem IPs, MACs e nomes dos aparelhos da rede do cliente. Guarde e envie só para quem precisa.')}
        </p>
      </div>
      <fieldset className="mt-4 flex flex-col gap-2">
        <legend className="mb-1.5 text-[12px] font-semibold text-[#6E6E73]">{t('Onde você vai abrir o arquivo?')}</legend>
        {option('excel', t('Excel em português'), t('Separa as colunas com ponto e vírgula, que é o que o Excel brasileiro espera.'))}
        {option(
          'standard',
          t('Outro programa (formato padrão)'),
          t('Separa com vírgula. Use para Excel em inglês, Google Planilhas, Numbers ou sistemas que importam CSV.'),
        )}
      </fieldset>
      {count === 0 && <p className="mt-3 text-[12px] text-[#6E6E73]">{t('Nada para exportar.')}</p>}
      {err && <p className="mt-3 text-[12px] text-[#D70015]">{err}</p>}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose}>
          {t('Cancelar')}
        </button>
        <button type="button" className={btnPrimary} disabled={busy || count === 0} onClick={() => void go()}>
          {t('Baixar CSV')}
        </button>
      </div>
    </Modal>
  );
}
