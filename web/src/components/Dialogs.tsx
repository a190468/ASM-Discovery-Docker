import { useEffect, useState, type ReactNode } from 'react';
import type { About } from '../api';
import appIcon from '../assets/sidebar/app.png';
import icBug from '../assets/topbar/bug.png';
import icFonte from '../assets/topbar/fonte.png';
import { FONT_OPTIONS, fontOption, fontZoom, SIZE_OPTIONS, sizeOption } from '../fonts';
import { useFocusTrap } from '../focusTrap';
import { useLang } from '../i18n/i18n';

/** Fundo escurecido e cartão centralizado; Esc ou clique fora fecham, e o Tab não sai da janela. */
export function Modal({
  label,
  onClose,
  children,
  width = 440,
  flush = false,
}: {
  label: string;
  onClose: () => void;
  children: ReactNode;
  width?: number;
  /** Sem margem interna: o conteúdo encosta nas bordas e cuida da própria rolagem. */
  flush?: boolean;
}) {
  const box = useFocusTrap<HTMLDivElement>();
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    // O fundo é só um atalho do mouse; pelo teclado, Esc fecha.
    <div
      role="presentation"
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/25"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        ref={box}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        style={{ width }}
        className={`max-h-[calc(100vh-32px)] max-w-[calc(100vw-32px)] rounded-2xl bg-[#F5F5F7] shadow-2xl outline-none ${flush ? 'overflow-hidden' : 'overflow-y-auto p-6'}`}
      >
        {children}
      </div>
    </div>
  );
}

function Header({ icon, tint, title, sub }: { icon: string; tint: string; title: string; sub: string }) {
  return (
    <div className="flex items-center gap-4">
      <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px]" style={{ background: tint }}>
        <img src={icon} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
      </span>
      <div className="min-w-0">
        <h2 className="text-[15px] font-bold text-[#1D1D1F]">{title}</h2>
        <p className="text-[12px] text-[#6E6E73]">{sub}</p>
      </div>
    </div>
  );
}

export const btn = 'h-7 rounded-md border border-[#D2D2D7] bg-white px-3 text-[13px] text-[#1D1D1F] hover:bg-[#F2F2F7]';
export const btnPrimary = 'h-7 rounded-md bg-[#1E7BFF] px-3 text-[13px] font-semibold text-white hover:bg-[#1468E8] disabled:opacity-50';

export function FontDialog({
  font,
  size,
  onSave,
  onClose,
}: {
  font: string;
  size: string;
  onSave: (font: string, size: string) => void;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [f, setF] = useState(fontOption(font).id);
  const [s, setS] = useState<string>(sizeOption(size).id);
  const changed = f !== fontOption(font).id || s !== sizeOption(size).id;
  const chosen = fontOption(f);
  return (
    <Modal label={t('Fonte e tamanho do texto')} onClose={onClose} width={480}>
      <Header
        icon={icFonte}
        tint="#E8F1FF"
        title={t('Fonte e tamanho do texto')}
        sub={t('Vale para a lista, a barra e as janelas do app.')}
      />
      <div className="mt-5 rounded-[10px] border border-[#E5E5EA] bg-white p-1.5" role="radiogroup" aria-label={t('Fonte')}>
        {FONT_OPTIONS.map((o) => (
          <label
            key={o.id}
            className={`flex cursor-pointer items-start gap-2.5 rounded-lg px-2.5 py-1.5 ${f === o.id ? 'bg-[rgba(30,123,255,0.10)]' : 'hover:bg-[#F2F2F7]'}`}
          >
            <input type="radio" name="font" className="mt-1 accent-[#1E7BFF]" checked={f === o.id} onChange={() => setF(o.id)} />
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
              onClick={() => setS(o.id)}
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
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose}>
          {t('Cancelar')}
        </button>
        <button type="button" className={btnPrimary} disabled={!changed} onClick={() => onSave(f, s)}>
          {t('Salvar')}
        </button>
      </div>
    </Modal>
  );
}

/** Renomear a rede aberta (o "local" do seletor da barra superior). */
export function RenameNetworkDialog({
  name,
  onSave,
  onClose,
}: {
  name: string;
  onSave: (name: string) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [v, setV] = useState(name);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const trimmed = v.trim();
  const ok = trimmed !== '' && trimmed.length <= 64 && trimmed !== name;
  const save = async () => {
    if (!ok || busy) return;
    setBusy(true);
    setErr('');
    try {
      await onSave(trimmed);
    } catch {
      setErr(t('Não foi possível renomear a rede.'));
      setBusy(false);
    }
  };
  return (
    <Modal label={t('Renomear rede')} onClose={onClose}>
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#1E7BFF] text-[18px] font-bold text-white">
          {(trimmed || name).slice(0, 1).toUpperCase()}
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Renomear rede')}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('O nome aparece na barra superior e no seletor de redes.')}</p>
        </div>
      </div>
      <form
        className="mt-5"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <input
          autoFocus
          aria-label={t('Nome da rede')}
          value={v}
          maxLength={64}
          onChange={(e) => setV(e.target.value)}
          className="h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-3 text-[13px] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
        />
        {err && <p className="mt-2 text-[12px] text-[#D70015]">{err}</p>}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" className={btn} onClick={onClose}>
            {t('Cancelar')}
          </button>
          <button type="submit" className={btnPrimary} disabled={!ok || busy}>
            {t('Salvar')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function AboutDialog({ about, onClose }: { about: About | null; onClose: () => void }) {
  const { t } = useLang();
  const rows: [string, string][] = [
    [t('Versão do app'), about ? `${about.version}${about.commit && about.commit !== 'unknown' ? ` (${about.commit})` : ''}` : '…'],
    [t('Versão do banco'), about ? `v${about.schema_version}` : '…'],
    [t('Licença'), t('Apache 2.0 · código aberto')],
  ];
  return (
    <Modal label={t('Sobre o ASM - Discovery')} onClose={onClose} width={420}>
      <div className="flex flex-col items-center text-center">
        <img src={appIcon} alt="" width={64} height={64} className="h-16 w-16" />
        <h2 className="mt-3 text-[18px] font-bold text-[#1D1D1F]">ASM - Discovery</h2>
        <p className="text-[12px] text-[#6E6E73]">{t('Descubra e acompanhe os aparelhos da sua rede')}</p>
      </div>
      <dl className="mt-5 rounded-[10px] border border-[#E5E5EA] bg-white px-4 text-[12.5px]" data-testid="about-rows">
        {rows.map(([k, v], i) => (
          <div key={k} className={`flex justify-between gap-4 py-2.5 ${i > 0 ? 'border-t border-[#EDEDF0]' : ''}`}>
            <dt className="text-[#6E6E73]">{k}</dt>
            <dd className="font-medium text-[#1D1D1F]">{v}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-3 text-center text-[11.5px] leading-snug text-[#6E6E73]" data-testid="about-trademark">
        {t('O código é livre. O nome ASM - Discovery e o ícone são marcas: versões modificadas precisam usar outro nome.')}
      </p>
      <div className="mt-5 flex justify-end">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}

export function BugDialog({ about, onClose }: { about: About | null; onClose: () => void }) {
  const { t } = useLang();
  const [copied, setCopied] = useState(false);
  const email = about?.support_email ?? '';
  const version = about ? `ASM Discovery ${about.version}` : 'ASM Discovery';
  const body = [
    `${t('Versão: ASM Discovery ')}${about?.version ?? ''}`,
    '',
    t('O que aconteceu:'),
    '',
    t('O que eu esperava:'),
    '',
    t('Passos para repetir:'),
    '',
    t('(Se puder, anexe um print da tela.)'),
  ].join('\n');
  const mailto = `mailto:${email}?subject=${encodeURIComponent(`${version}${t(': problema ou sugestão')}`)}&body=${encodeURIComponent(body)}`;
  async function copy() {
    try {
      await navigator.clipboard.writeText(email);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* sem permissão de área de transferência */
    }
  }
  return (
    <Modal label={t('Relatar um problema')} onClose={onClose} width={480}>
      <Header
        icon={icBug}
        tint="#EFEEFF"
        title={t('Relatar um problema ou sugerir melhoria')}
        sub={t('Conte o que aconteceu e, se puder, mande um print.')}
      />
      <div className="mt-5 rounded-[10px] border border-[#E5E5EA] bg-white px-4 py-3.5">
        <div className="text-[10.5px] font-bold text-[#6E6E73]">E-MAIL</div>
        {email ? (
          <>
            <div className="mt-1 flex items-baseline justify-between gap-3">
              <span className="truncate text-[15px] font-bold text-[#1D1D1F]">{email}</span>
              {copied && <span className="text-[11.5px] font-bold text-[#1F8A3B]">{t('✓ Copiado')}</span>}
            </div>
            <div className="mt-3 flex gap-2">
              <button type="button" className={btn} onClick={() => void copy()}>
                {t('Copiar e-mail')}
              </button>
              <a className={`${btnPrimary} inline-flex items-center`} href={mailto}>
                {t('Escrever e-mail…')}
              </a>
            </div>
          </>
        ) : (
          <p className="mt-1 text-[12.5px] text-[#6E6E73]">{t('Nenhum contato configurado. Defina ASM_SUPPORT_EMAIL no servidor.')}</p>
        )}
      </div>
      <p className="mt-4 text-[11px] text-[#A1A1A6]">
        {version}
        {t(' · a versão já vai no texto do e-mail.')}
      </p>
      <div className="mt-4 flex justify-end">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}
