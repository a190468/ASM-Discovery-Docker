import { useEffect, useRef, useState, type ReactNode } from 'react';
import { btn } from './Dialogs';

export interface MenuItem {
  label: string;
  title?: string;
  danger?: boolean;
  onClick: () => void;
}

/** Botão que abre uma lista de ações. Esc e clique fora fecham só o menu, não a janela em que ele está. */
export function Menu({ label, items, children, disabled }: { label: string; items: MenuItem[]; children: ReactNode; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    box.current?.querySelector<HTMLElement>('[role=menuitem]')?.focus();
    const out = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    window.addEventListener('mousedown', out);
    return () => window.removeEventListener('mousedown', out);
  }, [open]);
  if (items.length === 0) return null;
  return (
    <div
      ref={box}
      className="relative shrink-0"
      onKeyDown={(e) => {
        if (!open) return;
        if (e.key === 'Escape') {
          e.stopPropagation();
          setOpen(false);
          trigger.current?.focus();
        } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          const all = [...(box.current?.querySelectorAll<HTMLElement>('[role=menuitem]') ?? [])];
          const i = all.indexOf(document.activeElement as HTMLElement);
          all[(i + (e.key === 'ArrowDown' ? 1 : -1) + all.length) % all.length]?.focus();
        }
      }}
    >
      <button
        ref={trigger}
        type="button"
        className={btn}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        disabled={disabled}
        onClick={() => setOpen((o) => !o)}
      >
        {children}
      </button>
      {open && (
        <div
          role="menu"
          aria-label={label}
          className="absolute top-[32px] right-0 z-10 min-w-48 rounded-[10px] border border-[#D2D2D7] bg-white p-1 shadow-xl"
        >
          {items.map((i) => (
            <button
              key={i.label}
              type="button"
              role="menuitem"
              title={i.title}
              className={`block w-full rounded-md px-2.5 py-1.5 text-left text-[13px] whitespace-nowrap hover:bg-[#F2F2F7] focus:bg-[#F2F2F7] focus:outline-none ${
                i.danger ? 'mt-1 border-t border-[#E5E5EA] text-[#D70015]' : 'text-[#1D1D1F]'
              }`}
              onClick={() => {
                setOpen(false);
                i.onClick();
              }}
            >
              {i.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
