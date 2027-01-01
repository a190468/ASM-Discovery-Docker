import { useState } from 'react';
import icFonte from '../assets/topbar/fonte.png';
import { FONT_OPTIONS, fontOption, fontZoom, SIZE_OPTIONS, sizeOption } from '../fonts';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Header, Modal } from './Dialogs';
import { SettingsTabs, type SettingsTab } from './ParamsDialog';

/** Aba "Fonte e tamanho" de Ajustes: preferência de cada usuário, qualquer papel muda a sua. */
export function FontDialog({
  font,
  size,
  onSave,
  onClose,
  onTab,
}: {
  font: string;
  size: string;
  /** Grava a escolha; false = o servidor não gravou. */
  onSave: (font: string, size: string) => Promise<boolean>;
  onClose: () => void;
  onTab: (t: SettingsTab) => void;
}) {
  const { t } = useLang();
  const [f, setF] = useState(fontOption(font).id);
  const [s, setS] = useState<string>(sizeOption(size).id);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<'ok' | 'error' | null>(null);
  const changed = f !== fontOption(font).id || s !== sizeOption(size).id;
  const chosen = fontOption(f);

  async function save() {
    setBusy(true);
    setResult(null);
    const ok = await onSave(f, s);
    setResult(ok ? 'ok' : 'error');
    setBusy(false);
  }

  return (
    <Modal label={t('Fonte e tamanho do texto')} onClose={() => !busy && onClose()} width={600}>
      <SettingsTabs tab="font" onTab={(k) => !busy && onTab(k)} />
      <Header
        icon={icFonte}
        tint="#E8F1FF"
        title={t('Fonte e tamanho do texto')}
        sub={t('Vale só para o seu usuário, em todas as telas do app.')}
      />
      <div className="mt-5 rounded-[10px] border border-[#E5E5EA] bg-white p-1.5" role="radiogroup" aria-label={t('Fonte')}>
        {FONT_OPTIONS.map((o) => (
          <label
            key={o.id}
            className={`flex cursor-pointer items-start gap-2.5 rounded-lg px-2.5 py-1.5 ${f === o.id ? 'bg-[rgba(30,123,255,0.10)]' : 'hover:bg-[#F2F2F7]'}`}
          >
            <input type="radio" name="font" className="mt-1 accent-[#1E7BFF]" checked={f === o.id} disabled={busy} onChange={() => {
                setF(o.id);
                setResult(null);
              }} />
            <span className="min-w-0">
              <span className="block text-[13.5px] text-[#1D1D1F]" style={{ fontFamily: o.family }}>
                {t(o.label)}
              </span>
              <span className="block text-[11px] text-[#6E6E73]">{t(o.hint)}</span>
            </span>
          </label>
        ))}
      </div>
      <div className="mt-3 flex items-center justify-between gap-3 text-[12.5px]">
        <span className="text-[#6E6E73]">{t('Tamanho')}</span>
        <div className="flex h-[30px] items-center rounded-[10px] bg-[#EEEEF1] p-0.5" role="radiogroup" aria-label={t('Tamanho')}>
          {SIZE_OPTIONS.map((o) => (
            <button
              key={o.id}
              type="button"
              role="radio"
              aria-checked={s === o.id}
              disabled={busy}
              onClick={() => {
                setS(o.id);
                setResult(null);
              }}
              className={`h-[26px] rounded-lg px-3 ${s === o.id ? 'bg-white font-semibold text-[#1D1D1F] shadow-sm' : 'text-[#6E6E73]'}`}
            >
              {t(o.label)}
            </button>
          ))}
        </div>
      </div>
      <div
        className="mt-3 rounded-[10px] border border-[#E5E5EA] bg-white px-3 py-2 text-[#1D1D1F] tabular-nums"
        data-testid="font-preview"
        style={{ fontFamily: chosen.family, fontSize: `${Math.round(13 * fontZoom(f, s) * 10) / 10}px` }}
      >
        iPhone da Ana · 192.168.0.25 · 02:1c:8b:4e:f0:6a
        <span className="block text-[#6E6E73]">0O 1lI · 10 aparelhos online</span>
      </div>
      {result === 'error' && (
        <p role="alert" className="mt-3 text-[12.5px] text-[#D70015]">
          {t('Não consegui falar com o servidor.')}
        </p>
      )}
      {result === 'ok' && (
        <p role="status" className="mt-3 text-[12.5px] text-[#1F8A3B]">
          {t('Fonte e tamanho salvos.')}
        </p>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} disabled={busy} onClick={onClose}>
          {t('Fechar')}
        </button>
        <button type="button" className={btnPrimary} disabled={busy || !changed} onClick={() => void save()}>
          {t('Salvar')}
        </button>
      </div>
    </Modal>
  );
}
