import type { KPIVisit } from './api';

/**
 * Regras do painel Indicadores (IndicatorsWindow do v0.8.5): semáforo de cada
 * indicador, textos dos cartões, veredito e linhas de "O que fazer". O
 * servidor manda uma foto por semana (segunda a domingo); a "visita" do
 * original virou a semana, porque o agente olha a rede todo dia. Tudo o que é
 * cor e texto fica aqui.
 */

/** 0 = sem dado (cinza), 1 = verde, 2 = amarelo, 3 = vermelho. */
export type Status = 0 | 1 | 2 | 3;

/** Indicadores, na ordem dos cartões. */
export const KPI_KEYS = ['points', 'high', 'services', 'resolved_new', 'coverage'] as const;
export type KPIKey = (typeof KPI_KEYS)[number];

export const statusHex: Record<Status, string> = { 0: '#C7C7CC', 1: '#34C759', 2: '#FFAA00', 3: '#FF3B30' };
/** Fundo do veredito por cor. */
export const verdictTint: Record<Status, string> = { 0: '#EDEDF0', 1: '#E3F7E8', 2: '#FFF2DF', 3: '#FFE5E3' };

type T = (s: string) => string;

/** "AAAA-MM-DD" → "dd/mm". */
export function dayLabel(day: string): string {
  if (day.length < 10) return day;
  return day.slice(8, 10) + '/' + day.slice(5, 7);
}

/** Semana "dd/mm–dd/mm". */
export function weekLabel(v: KPIVisit): string {
  return dayLabel(v.week_start) + '–' + dayLabel(v.week_end);
}

/** "AAAA-MM-DD" + 7 dias. */
function nextWeek(day: string): string {
  const d = new Date(day + 'T12:00:00Z');
  d.setUTCDate(d.getUTCDate() + 7);
  return d.toISOString().slice(0, 10);
}

/** Desde quando o veredito compara: "a semana passada" ou "a semana de dd/mm". */
export function sinceLabel(prev: KPIVisit, cur: KPIVisit, t: T): string {
  if (nextWeek(prev.week_start) === cur.week_start) return t('a semana passada');
  return t('a semana de ') + dayLabel(prev.week_start);
}

/** Novos sem contar os que só vieram de checagem nova de uma versão nova do app. */
export function newAdj(v: KPIVisit): number {
  if (v.new < 0) return -1;
  return v.version_changed ? Math.max(0, v.new - v.new_check) : v.new;
}

function covPct(v: KPIVisit): number {
  return v.cov_den > 0 ? (v.cov_num * 100) / v.cov_den : -1;
}

/** Semáforo do indicador na visita mais recente (Status do original). */
export function status(visits: KPIVisit[], key: KPIKey): Status {
  const cur = visits[visits.length - 1];
  if (!cur) return 0;
  const prev = visits.length > 1 ? visits[visits.length - 2] : undefined;
  switch (key) {
    case 'points': {
      if (cur.points === 0) return 1;
      if (!prev) return 0;
      if (cur.points < prev.points) return 1;
      if (cur.points === prev.points) return 2;
      return cur.version_changed ? 2 : 3;
    }
    case 'high':
      return cur.high === 0 ? 1 : 3;
    case 'services':
      return cur.services === 0 ? 1 : 3;
    case 'resolved_new': {
      const r = cur.resolved;
      const n = newAdj(cur);
      if (r < 0 || n < 0) return 0;
      if (n === 0) return r > 0 ? 1 : 0;
      if (r > n) return 1;
      return r === n ? 2 : 3;
    }
    case 'coverage': {
      const p = covPct(cur);
      if (p < 0) return 0;
      if (p >= 90) return 1;
      return p >= 80 ? 2 : 3;
    }
  }
}

/** Altura relativa da barra de uma visita (-1 = sem dado). */
export function barValue(v: KPIVisit, key: KPIKey): number {
  switch (key) {
    case 'points':
      return v.points;
    case 'high':
      return v.high;
    case 'services':
      return v.services;
    case 'resolved_new': {
      const r = v.resolved;
      const n = newAdj(v);
      if (r < 0 || n < 0) return -1;
      if (n === 0) return r > 0 ? 3 : 0;
      return Math.min(3, r / n);
    }
    case 'coverage':
      return covPct(v);
  }
}

export interface CardText {
  label: string;
  big: string;
  delta: string;
  /** 1 melhorou, -1 piorou, 0 neutro. */
  deltaGood: 1 | 0 | -1;
  goal: string;
}

function fmt1(n: number, lang: string): string {
  return n.toLocaleString(lang === 'pt' ? 'pt-BR' : 'en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
}

/** Textos de um cartão (CardTexts do original). */
export function cardText(visits: KPIVisit[], key: KPIKey, t: T, lang: string): CardText {
  const cur = visits[visits.length - 1];
  const prev = visits.length > 1 ? visits[visits.length - 2] : undefined;
  const out: CardText = { label: '', big: '—', delta: '', deltaGood: 0, goal: '' };
  if (key === 'points' || key === 'high' || key === 'services') {
    out.label = t(key === 'points' ? 'PONTOS DE RISCO' : key === 'high' ? 'ALTOS ABERTOS' : 'SERVIÇOS DE RISCO');
    out.goal = key === 'points' ? t('meta: cair') : t('meta 0');
    if (cur) {
      const c = cur[key];
      out.big = String(c);
      if (prev) {
        const p = prev[key];
        if (c < p) {
          out.delta = '↓ ' + (p - c);
          out.deltaGood = 1;
        } else if (c > p) {
          out.delta = '↑ ' + (c - p);
          out.deltaGood = -1;
        } else out.delta = '=';
      }
    }
  } else if (key === 'resolved_new') {
    out.label = t('RESOLVIDOS × NOVOS');
    out.goal = t('meta: maior que 1');
    if (cur) {
      const r = cur.resolved;
      const n = newAdj(cur);
      if (r >= 0 && n >= 0) {
        out.big = n > 0 ? fmt1(r / n, lang) : r > 0 ? r + ' × 0' : '0 × 0';
        out.delta = r + ' × ' + n;
      }
    }
  } else {
    out.label = t('COBERTURA');
    out.goal = t('meta: 90% ou mais');
    if (cur && cur.cov_den > 0) {
      out.big = Math.round(covPct(cur)) + '%';
      out.delta = cur.cov_num + t(' de ') + cur.cov_den;
    }
  }
  return out;
}

export interface Verdict {
  title: string;
  detail: string;
  kind: Status;
}

/** Resposta direta a "a segurança está melhorando?" (Verdict do original). */
export function verdict(visits: KPIVisit[], t: T): Verdict {
  const names = [t('pontos de risco'), t('achados altos'), t('serviços de risco'), t('resolvidos × novos'), t('cobertura')];
  let ok = 0;
  const out: string[] = [];
  KPI_KEYS.forEach((k, i) => {
    const s = status(visits, k);
    if (s === 1) ok++;
    if (s === 3) out.push(names[i] ?? k);
  });
  const cur = visits[visits.length - 1];
  if (!cur) {
    return {
      title: t('Ainda não há dados nesta rede'),
      detail: t('Faça uma varredura e rode a Central de riscos para os indicadores aparecerem.'),
      kind: 0,
    };
  }
  const head = ok + t(' de 5 indicadores na meta.');
  const prev = visits.length > 1 ? visits[visits.length - 2] : undefined;
  if (!prev) {
    return { title: t('Primeira semana desta rede'), detail: head + t(' A comparação começa na semana que vem.'), kind: 0 };
  }
  const since = sinceLabel(prev, cur, t);
  const c = cur.points;
  const p = prev.points;
  let title: string;
  let kind: Status;
  if (c < p) {
    title = t('A segurança melhorou desde ') + since;
    kind = 1;
  } else if (c > p && cur.version_changed) {
    title = t('Os pontos subiram com as checagens novas da versão ') + cur.version;
    kind = 2;
  } else if (c > p) {
    title = t('A segurança piorou desde ') + since;
    kind = 3;
  } else {
    title = t('A segurança ficou igual desde ') + since;
    kind = c === 0 ? 1 : 2;
  }
  let detail = head + t(' Pontos de risco: de ') + p + t(' para ') + c + '.';
  const r = cur.resolved;
  const n = newAdj(cur);
  if (r >= 0 && n >= 0) detail += t(' Na semana, resolvidos: ') + r + t(', novos: ') + n + '.';
  if (out.length > 0) detail += t(' Fora da meta: ') + out.join(', ') + '.';
  return { title, detail, kind };
}

export interface TodoRow {
  title: string;
  text: string;
  /** Onde se resolve: riscos = Riscos da rede; probe = varrer e sondar. */
  action: 'riscos' | 'probe' | '';
  status: Status;
}

/** Linhas de "O que fazer para ficar tudo verde" (Todo do original). */
export function todo(visits: KPIVisit[], t: T): TodoRow[] {
  const cur = visits[visits.length - 1];
  if (!cur) return [];
  const rows: TodoRow[] = [];
  if (status(visits, 'high') === 3) {
    rows.push({
      title: t('Achados altos abertos: ') + cur.high + t(' → meta 0'),
      text: t('Abra a Central de riscos e comece pelos altos. Cada um mostra O que é, Risco real e O que fazer.'),
      action: 'riscos',
      status: 3,
    });
  }
  if (status(visits, 'services') === 3) {
    rows.push({
      title: t('Serviços de risco expostos: ') + cur.services + t(' → meta 0'),
      text: t('Telnet, FTP, SMBv1, ADB, SNMP com senha de fábrica, UPnP ou gerência remota do roteador. Desligar o serviço resolve.'),
      action: 'riscos',
      status: 3,
    });
  }
  const sp = status(visits, 'points');
  if (sp >= 2) {
    rows.push({
      title: t('Pontos de risco: ') + cur.points + t(' → fazer cair'),
      text: t('Alto vale 3, médio 2 e baixo 1. Resolver um alto tira 3 pontos.'),
      action: 'riscos',
      status: sp,
    });
  }
  const sr = status(visits, 'resolved_new');
  if (sr >= 2) {
    rows.push({
      title: t('Resolvidos × novos abaixo da meta'),
      text: t('Nesta semana apareceram mais achados do que foram resolvidos. Veja os novos na Central de riscos.'),
      action: 'riscos',
      status: sr,
    });
  }
  const sc = status(visits, 'coverage');
  if (sc >= 2) {
    rows.push({
      title: t('Cobertura abaixo de 90%'),
      text: t('Há aparelhos online que ainda não tiveram as portas sondadas. Sem isso, os achados deles não aparecem.'),
      action: 'probe',
      status: sc,
    });
  }
  if (rows.length === 0) {
    rows.push({
      title: t('Tudo na meta'),
      text: t('Nada a fazer agora. Na semana que vem, confira se continua assim.'),
      action: '',
      status: 1,
    });
  }
  return rows;
}
