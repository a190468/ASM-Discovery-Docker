import { useEffect, useRef, useState } from 'react';

const FOCUSABLE =
  'a[href], button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled), summary, iframe, [tabindex]:not([tabindex^="-"])';

/** Janelas abertas, da mais antiga para a mais recente. Só a última prende o foco. */
const open: HTMLElement[] = [];

/** O que o Tab alcança dentro da janela, na ordem da página. */
function tabStops(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => {
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility()) return false;
    // Num grupo de opções, o Tab para só na marcada.
    if (el instanceof HTMLInputElement && el.type === 'radio' && el.name && !el.checked) {
      return ![...root.querySelectorAll<HTMLInputElement>('input[type="radio"]:checked')].some((r) => r.name === el.name);
    }
    return true;
  });
}

/**
 * Mantém o teclado dentro de uma janela modal: o foco entra ao abrir, o Tab dá
 * a volta sem ir para a página de trás e, ao fechar, o foco volta para onde
 * estava. O elemento que recebe a ref precisa de tabIndex={-1}.
 */
export function useFocusTrap<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  // Lido na renderização, antes de um autoFocus da janela mudar o foco.
  const [before] = useState(() => document.activeElement);

  useEffect(() => {
    const root = ref.current;
    if (!root) return;
    open.push(root);
    const isTop = () => open[open.length - 1] === root;
    if (!root.contains(document.activeElement)) root.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || !isTop()) return;
      const stops = tabStops(root);
      const first = stops[0];
      const last = stops[stops.length - 1];
      const at = document.activeElement;
      if (!first || !last) {
        e.preventDefault();
        root.focus();
      } else if (!root.contains(at) || at === (e.shiftKey ? first : last) || (e.shiftKey && at === root)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      }
    };
    // Rede de segurança: foco que chegou à página de trás por outro caminho.
    const onFocusIn = (e: FocusEvent) => {
      if (isTop() && !root.contains(e.target as Node)) (tabStops(root)[0] ?? root).focus();
    };
    document.addEventListener('keydown', onKey);
    document.addEventListener('focusin', onFocusIn);
    return () => {
      document.removeEventListener('keydown', onKey);
      document.removeEventListener('focusin', onFocusIn);
      open.splice(open.indexOf(root), 1);
      const lost = !document.activeElement || document.activeElement === document.body;
      if (!root.isConnected && lost && before instanceof HTMLElement && before.isConnected) before.focus();
    };
  }, [before]);

  return ref;
}
