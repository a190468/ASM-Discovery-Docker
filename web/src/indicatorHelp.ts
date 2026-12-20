import type { Lang } from './i18n/i18n';
import type { KPIKey } from './indicators';

/**
 * Ajuda do painel Indicadores (botão "?"): o que cada cartão mede e o que o
 * técnico faz em cada cor, em palavras simples. Mesmo padrão de
 * routerHelp.ts e eventHelp.ts: escrito para técnico de campo, não para
 * especialista em segurança.
 */
export interface IndicatorHelp {
  key: KPIKey;
  title: Record<Lang, string>;
  what: Record<Lang, string>;
  ok: Record<Lang, string>;
  bad: Record<Lang, string>;
}

export const INDICATOR_INTRO: Record<Lang, string> = {
  pt: 'Este painel responde uma pergunta: a segurança desta rede está melhorando? O agente olha a rede todo dia, mas o painel junta tudo por semana, de segunda a domingo, porque de um dia para o outro quase nada muda. Os cartões comparam esta semana (ainda em andamento) com a semana passada. Pontos, altos, serviços e cobertura mostram como a rede está agora; Resolvidos × novos soma tudo o que foi resolvido e tudo o que apareceu na semana. As barrinhas embaixo de cada cartão são as últimas 8 semanas: a azul é a semana atual e a roxa marca uma semana com versão nova do app, que pode trazer checagens novas e subir os pontos sem a rede ter piorado.',
  en: 'This panel answers one question: is this network getting more secure? The agent looks at the network every day, but the panel groups everything by week, Monday to Sunday, because almost nothing changes from one day to the next. The cards compare this week (still in progress) with last week. Points, high findings, services and coverage show how the network is right now; Fixed × new adds up everything fixed and everything that showed up during the week. The small bars under each card are the last 8 weeks: blue is the current week and purple marks a week with a new app version, which can bring new checks and raise the points without the network getting worse.',
};

export const INDICATOR_HELP: IndicatorHelp[] = [
  {
    key: 'points',
    title: { pt: 'Pontos de risco', en: 'Risk points' },
    what: {
      pt: 'A soma de todos os problemas abertos da rede, pesando a gravidade: alto vale 3, médio 2 e baixo 1. É o número que resume a segurança da casa.',
      en: 'The sum of every open problem on the network, weighted by severity: high is 3, medium 2 and low 1. It is the one number that sums up the home security.',
    },
    ok: { pt: 'Verde: zero, ou caiu desde a semana passada.', en: 'Green: zero, or it dropped since last week.' },
    bad: {
      pt: 'Amarelo: ficou igual (ou subiu só por causa de checagens novas do app). Vermelho: subiu. Abra Riscos da rede e resolva primeiro os altos: cada alto resolvido tira 3 pontos.',
      en: 'Yellow: unchanged (or it rose only because of new app checks). Red: it rose. Open Network risks and fix the high ones first: each high fixed removes 3 points.',
    },
  },
  {
    key: 'high',
    title: { pt: 'Altos abertos', en: 'Open high findings' },
    what: {
      pt: 'Problemas graves ainda sem solução: alguém de fora, ou um vírus dentro da rede, consegue usar isso para entrar num aparelho.',
      en: 'Serious problems not fixed yet: someone outside, or malware inside the network, can use them to get into a device.',
    },
    ok: { pt: 'Verde: nenhum.', en: 'Green: none.' },
    bad: {
      pt: 'Vermelho: um alto já basta para ficar vermelho. Abra Riscos da rede e siga o "O que fazer" de cada alto.',
      en: 'Red: a single high is enough to turn it red. Open Network risks and follow the "What to do" of each high one.',
    },
  },
  {
    key: 'services',
    title: { pt: 'Serviços de risco', en: 'Risky services' },
    what: {
      pt: 'Quantos serviços perigosos estão ligados: Telnet, FTP, SMBv1, ADB, SNMP com senha de fábrica, UPnP e portas abertas pelo UPnP. São recursos antigos ou sem senha que quase nunca fazem falta numa casa.',
      en: 'How many dangerous services are on: Telnet, FTP, SMBv1, ADB, SNMP with the factory password, UPnP and ports opened by UPnP. They are old or passwordless features a home almost never needs.',
    },
    ok: { pt: 'Verde: nenhum ligado.', en: 'Green: none on.' },
    bad: {
      pt: 'Vermelho: desligar o serviço no aparelho (ou no roteador, no caso do UPnP) resolve. Riscos da rede mostra em qual aparelho está cada um.',
      en: 'Red: turning the service off on the device (or on the router, for UPnP) fixes it. Network risks shows which device has each one.',
    },
  },
  {
    key: 'resolved_new',
    title: { pt: 'Resolvidos × novos', en: 'Fixed × new' },
    what: {
      pt: 'Compara quantos problemas foram resolvidos com quantos apareceram nesta semana (de segunda até agora). Acima de 1 quer dizer que você está resolvendo mais rápido do que surgem problemas. Achados que só apareceram por checagem nova do app não contam.',
      en: 'Compares how many problems were fixed with how many showed up this week (from Monday until now). Above 1 means you are fixing faster than problems appear. Findings that showed up only because of a new app check do not count.',
    },
    ok: {
      pt: 'Verde: resolveu mais do que apareceu. Cinza: primeira semana, ou nada mudou ainda nesta semana (na segunda de manhã é comum).',
      en: 'Green: more fixed than new. Gray: first week, or nothing has changed yet this week (common on Monday morning).',
    },
    bad: {
      pt: 'Amarelo: empatou. Vermelho: apareceu mais do que foi resolvido. Veja os novos em Riscos da rede: costuma ser aparelho novo ou porta nova.',
      en: 'Yellow: a tie. Red: more new than fixed. See the new ones in Network risks: it is usually a new device or a new port.',
    },
  },
  {
    key: 'coverage',
    title: { pt: 'Cobertura', en: 'Coverage' },
    what: {
      pt: 'Quantos aparelhos online já tiveram as portas sondadas. Aparelho sem sondagem é ponto cego: os problemas dele não entram nos outros indicadores.',
      en: 'How many online devices already had their ports probed. A device without a probe is a blind spot: its problems do not count in the other indicators.',
    },
    ok: { pt: 'Verde: 90% ou mais.', en: 'Green: 90% or more.' },
    bad: {
      pt: 'Amarelo: entre 80% e 89%. Vermelho: abaixo de 80%. Clique em "Sondar portas agora" com os aparelhos ligados; celulares com a tela apagada costumam ficar de fora.',
      en: 'Yellow: between 80% and 89%. Red: below 80%. Click "Probe ports now" with the devices on; phones with the screen off are often left out.',
    },
  },
];
