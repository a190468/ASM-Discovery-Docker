import type { FirmwareCVE, FirmwareVulns, RouterInfo } from './api';

type T = (pt: string) => string;
export type FwColor = 'g' | 'o' | 'r' | 'n';

/** Modelo do roteador: o digitado pelo técnico ou o anunciado pelo UPnP. */
export function routerModel(ri: RouterInfo): {
  text: string;
  source: 'manual' | 'upnp' | '';
} {
  const f = ri.firmware;
  if (f?.model)
    return {
      text: `${f.vendor ?? ri.result?.manufacturer ?? ''} ${f.model}`.trim(),
      source: 'manual',
    };
  const r = ri.result;
  let model = `${r?.manufacturer ?? ''} ${r?.model_name ?? ''}`.trim();
  const num = r?.model_number ?? '';
  if (num && !model.includes(num)) model = `${model} ${num}`.trim();
  return { text: model, source: model ? 'upnp' : '' };
}

/** O resultado guardado já não vale para a versão digitada agora. */
export function vulnsStale(ri: RouterInfo): boolean {
  const v = ri.vulns;
  if (!v) return false;
  return (v.version ?? '') !== (ri.firmware?.version ?? '');
}

export interface FwTile {
  value: string;
  sub: string;
  color: FwColor;
}

/** Caixa FIRMWARE da tela Roteador. */
export function firmwareTile(ri: RouterInfo, checked: boolean, t: T): FwTile {
  const model = routerModel(ri).text;
  const version = ri.firmware?.version ?? '';
  const label = [model, version].filter(Boolean).join(' · ');
  if (ri.vulns_running) return { value: t('Procurando falhas…'), sub: label, color: 'n' };
  const v = ri.vulns;
  if (!v) {
    if (!model)
      return {
        value: t('Não informado'),
        sub: checked ? t('O roteador não anuncia o modelo: digite-o aqui') : t('Ainda não verificado'),
        color: 'n',
      };
    return {
      value: model,
      sub: version ? t('Clique para procurar falhas conhecidas') : t('Digite a versão e procure falhas conhecidas'),
      color: 'n',
    };
  }
  if (vulnsStale(ri))
    return {
      value: t('Versão mudou'),
      sub: t('Procure de novo para esta versão'),
      color: 'n',
    };
  const c = v.counts;
  switch (v.state) {
    case 'affected_kev':
      return {
        value: t('Falha usada por atacantes'),
        sub: label + ' · ' + t('atualize hoje'),
        color: 'r',
      };
    case 'affected':
      return {
        value: c.affected + (c.affected === 1 ? t(' falha nesta versão') : t(' falhas nesta versão')),
        sub: label + ' · ' + t('atualize'),
        color: 'o',
      };
    case 'model_kev':
      return {
        value: t('Modelo com falha do KEV'),
        sub: t('Digite a versão para saber se a sua está afetada'),
        color: 'o',
      };
    case 'model_cves':
      return {
        value: c.total + (c.total === 1 ? t(' falha no modelo') : t(' falhas no modelo')),
        sub: t('Digite a versão para saber se a sua está afetada'),
        color: 'n',
      };
    case 'unknown_kev':
      return {
        value: t('Confira a versão'),
        sub: t('Falha do KEV sem faixa de versão no NVD'),
        color: 'o',
      };
    case 'unknown':
      return {
        value: t('Nenhuma falha confirmada'),
        sub: c.unknown + t(' sem faixa de versão no NVD'),
        color: 'n',
      };
    case 'clean':
      return {
        value: t('Nenhuma falha conhecida'),
        sub: label + ' · ' + t('não é garantia'),
        color: 'g',
      };
    case 'none':
      return { value: t('Nenhuma falha no NVD'), sub: model, color: 'n' };
    case 'not_in_nvd':
      return {
        value: t('Não deu para cruzar'),
        sub: t('Modelo não encontrado no NVD'),
        color: 'n',
      };
    case 'error':
      return {
        value: t('NVD não respondeu'),
        sub: t('Tente de novo mais tarde'),
        color: 'n',
      };
    case 'no_model':
      return {
        value: t('Não informado'),
        sub: t('Sem modelo para procurar'),
        color: 'n',
      };
  }
  return { value: model || t('Não informado'), sub: '', color: 'n' };
}

/** Frase do resultado, em linguagem simples, para o topo do detalhe. */
export function firmwareSummary(v: FirmwareVulns, t: T): string {
  const c = v.counts;
  switch (v.state) {
    case 'affected_kev':
      return (
        t('A versão ') +
        (v.version ?? '') +
        t(
          ' tem falha que atacantes já usam de verdade (lista KEV da CISA). Atualize o firmware hoje. Se não houver atualização, troque o roteador.',
        )
      );
    case 'affected':
      return t('A versão ') + (v.version ?? '') + t(' tem falha conhecida e corrigida em versão mais nova. Atualize o firmware.');
    case 'model_kev':
      return (
        t('Este modelo já teve ') +
        c.kev +
        t(
          ' falha(s) usadas por atacantes. Sem a versão não dá para saber se a sua está afetada: copie a versão do painel (Sistema > Atualização) e procure de novo.',
        )
      );
    case 'model_cves':
      return (
        t('Este modelo já teve ') +
        c.total +
        t(' falha(s) conhecida(s). Sem a versão não dá para saber se a sua está afetada: copie a versão do painel e procure de novo.')
      );
    case 'unknown_kev':
      return t(
        'Nenhuma falha confirmada para esta versão, mas há falha usada por atacantes que o NVD ainda não diz quais versões afeta. Confira no site do fabricante se a sua versão já corrige.',
      );
    case 'unknown':
      return t('Nenhuma falha confirmada para esta versão. Algumas falhas do modelo ainda não têm faixa de versão no NVD.');
    case 'clean':
      return t(
        'Nenhuma falha conhecida para esta versão no NVD. Não é garantia: falhas novas aparecem toda semana, e o NVD pode estar atrasado. Mantenha a atualização automática ligada.',
      );
    case 'none':
      return t('O modelo está no NVD sem nenhuma falha registrada. Não é garantia de segurança.');
    case 'not_in_nvd':
      return t(
        'O modelo não aparece no NVD nem no catálogo KEV. É comum em roteadores de operadora (firmware próprio). Confira com a operadora se o aparelho recebe atualização.',
      );
    case 'error':
      return t('O NVD não respondeu. Nada foi alterado; tente de novo mais tarde.');
    case 'no_model':
      return t('Sem modelo para procurar. Digite o modelo do roteador (está na etiqueta).');
  }
  return '';
}

/** Situação de uma CVE em relação à versão. */
export function cveStatusText(c: FirmwareCVE, t: T): { text: string; color: string } {
  switch (c.status) {
    case 'affected':
      return {
        text: t('Afeta a sua versão') + (c.why && c.why !== '*' ? ' (' + c.why + ')' : t(' (todas as versões)')),
        color: '#D70015',
      };
    case 'not_affected':
      return {
        text: t('Não afeta a sua versão') + (c.why ? ' (' + c.why + ')' : ''),
        color: '#248A3D',
      };
  }
  return {
    text: c.from_kev ? t('Sem dado de versão (só no catálogo KEV)') : t('Sem dado de versão'),
    color: '#6E6E73',
  };
}
