import { useEffect, useRef } from 'react';
import type { LiveEvent } from './api';

/**
 * Avisos em tempo real do servidor (GET /api/ws): varredura e sondagem
 * terminadas, agente mudou de estado. Reconecta com espera crescente (até
 * 30 s). onOpen roda a cada (re)conexão, para a tela recarregar o que pode ter
 * perdido enquanto estava desconectada.
 */
export function useLiveEvents(enabled: boolean, onEvent: (e: LiveEvent) => void, onOpen: () => void) {
  const handlers = useRef({ onEvent, onOpen });
  handlers.current = { onEvent, onOpen };

  useEffect(() => {
    if (!enabled || typeof WebSocket === 'undefined') return;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let wait = 1000;
    let stopped = false;
    let first = true;

    const connect = () => {
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${proto}//${location.host}/api/ws`);
      ws.onopen = () => {
        wait = 1000;
        if (!first) handlers.current.onOpen();
        first = false;
      };
      ws.onmessage = (m) => {
        try {
          handlers.current.onEvent(JSON.parse(String(m.data)) as LiveEvent);
        } catch {
          /* mensagem inválida: ignora */
        }
      };
      ws.onclose = () => {
        if (stopped) return;
        timer = setTimeout(connect, wait);
        wait = Math.min(wait * 2, 30_000);
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      ws?.close();
    };
  }, [enabled]);
}
