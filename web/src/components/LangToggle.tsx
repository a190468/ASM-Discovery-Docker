import { useLang } from '../i18n/i18n';

/** Botão PT / EN: troca o idioma na hora, sem recarregar. */
export function LangToggle() {
  const { lang, setLang } = useLang();
  return (
    <div className="flex shrink-0 overflow-hidden rounded-md border border-[#D2D2D7] text-[11px] font-semibold" role="group" aria-label="Idioma / Language">
      {(['pt', 'en'] as const).map((l) => (
        <button
          key={l}
          type="button"
          aria-pressed={lang === l}
          onClick={() => setLang(l)}
          className={`px-2 py-1 ${lang === l ? 'bg-[#1E7BFF] text-white' : 'bg-white text-[#6E6E73] hover:bg-[#F2F2F7]'}`}
        >
          {l.toUpperCase()}
        </button>
      ))}
    </div>
  );
}
