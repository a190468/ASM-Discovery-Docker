import type { Site } from './api';

/** Cores do quadrado com a inicial do local (paleta da v0.8.5, ClientColor). */
export const SITE_COLORS = ['#1A7CF5', '#AF52DE', '#34C759', '#FF9500', '#FF2D55', '#5AC8FA', '#8E8E93'] as const;
/** Local arquivado: quadrado cinza claro. */
export const SITE_ARCHIVED = '#C7C7CC';

export function siteColor(s: Pick<Site, 'color' | 'archived'> | undefined): string {
  if (!s) return SITE_COLORS[0];
  if (s.archived) return SITE_ARCHIVED;
  const n = SITE_COLORS.length;
  return SITE_COLORS[((s.color % n) + n) % n] ?? SITE_COLORS[0];
}

/** Estado do agente do local, para o seletor e Gerenciar locais. */
export type SiteAgentState = 'online' | 'offline' | 'none';

export function siteAgentState(s: Pick<Site, 'agents' | 'agents_online'>): SiteAgentState {
  if (s.agents === 0) return 'none';
  return s.agents_online > 0 ? 'online' : 'offline';
}

export const AGENT_DOT: Record<SiteAgentState, string> = { online: '#34C759', offline: '#FF9500', none: '#AEAEB2' };
