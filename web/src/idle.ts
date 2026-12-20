import { useCallback, useEffect, useRef, useState } from 'react';

/**
 * Tempo de inatividade da interface web (parâmetro do servidor).
 *
 * Conta o tempo desde o último uso de verdade (mouse, teclado, toque, rolagem)
 * em qualquer aba do ASM aberta no navegador: o último uso fica em
 * localStorage, então quem trabalha numa aba não é desconectado pela outra.
 * Um minuto antes do fim mostra o aviso; no fim encerra a sessão.
 *
 * Avisos automáticos (WebSocket, recargas depois de uma varredura) não contam
 * como uso. Enquanto a pessoa usa a tela sem chamar o servidor, keepAlive
 * avisa o servidor de tempos em tempos, para a sessão de lá não vencer antes.
 */
export const activityKey = 'asm.activity';
/** Segundos de aviso antes de encerrar. */
export const warnSeconds = 60;
/** De quanto em quanto tempo, no máximo, o uso é repassado ao servidor. */
export const keepAliveMs = 60_000;

const events = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove', 'scroll'] as const;

function readShared(): number {
  try {
    return Number(localStorage.getItem(activityKey)) || 0;
  } catch {
    return 0;
  }
}

function writeShared(at: number) {
  try {
    localStorage.setItem(activityKey, String(at));
  } catch {
    // Sem localStorage (modo privado restrito): vale só esta aba.
  }
}

export interface IdleState {
  /** Segundos até encerrar, quando o aviso está aberto; null sem aviso. */
  warning: number | null;
  /** "Continuar conectado": conta como uso. */
  stay: () => void;
}

export function useIdleLogout(o: {
  /** Minutos sem uso; null/0 desliga (parâmetros ainda não carregados). */
  idleMinutes: number | null;
  onIdle: () => void;
  keepAlive: () => void;
}): IdleState {
  const [warning, setWarning] = useState<number | null>(null);
  const last = useRef(Date.now());
  const lastPing = useRef(Date.now());
  const lastWrite = useRef(0);
  const fired = useRef(false);
  const cb = useRef(o);
  cb.current = o;

  const touch = useCallback(() => {
    const now = Date.now();
    last.current = now;
    // Grava no máximo a cada 5 s: mousemove dispara dezenas de vezes por segundo.
    if (now - lastWrite.current > 5_000) {
      lastWrite.current = now;
      writeShared(now);
    }
  }, []);

  useEffect(() => {
    if (!o.idleMinutes) return;
    const limit = o.idleMinutes * 60_000;
    fired.current = false;
    last.current = Math.max(Date.now(), readShared());
    writeShared(last.current);
    const onStorage = (e: StorageEvent) => {
      if (e.key === activityKey && e.newValue) last.current = Math.max(last.current, Number(e.newValue) || 0);
    };
    for (const ev of events) window.addEventListener(ev, touch, { passive: true, capture: true });
    window.addEventListener('storage', onStorage);
    const tick = () => {
      if (fired.current) return;
      const now = Date.now();
      last.current = Math.max(last.current, readShared());
      const idle = now - last.current;
      if (idle >= limit) {
        fired.current = true;
        setWarning(null);
        cb.current.onIdle();
        return;
      }
      const left = Math.ceil((limit - idle) / 1000);
      setWarning(left <= warnSeconds ? left : null);
      if (last.current > lastPing.current && now - lastPing.current >= keepAliveMs) {
        lastPing.current = now;
        cb.current.keepAlive();
      }
    };
    const id = setInterval(tick, 1000);
    return () => {
      clearInterval(id);
      for (const ev of events) window.removeEventListener(ev, touch, { capture: true });
      window.removeEventListener('storage', onStorage);
    };
  }, [o.idleMinutes, touch]);

  const stay = useCallback(() => {
    lastWrite.current = 0;
    touch();
    setWarning(null);
  }, [touch]);

  return { warning, stay };
}
