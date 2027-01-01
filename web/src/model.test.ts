import { describe, expect, it } from 'vitest';
import { translate, translateLine, sidebarLabel } from './i18n/i18n';
import { device } from './test/fixtures';
import { displayName, groupOf, grouped, matchesFilter, matchesSearch, networkLabel, rttBars } from './model';

describe('groupOf (DeviceCardList do v0.8.5)', () => {
  it.each([
    ['Equipamento de rede', 'rede'],
    ['Roteador', 'rede'],
    ['Apple (iPhone, iPad ou Mac)', 'celulares'],
    ['Celular ou computador (MAC privado)', 'celulares'],
    ['Google Nest / Chromecast', 'casa'],
    ['Raspberry Pi', 'computadores'],
    ['Computador (Mac)', 'computadores'],
    ['Casa inteligente', 'casa'],
    ['Impressora', 'casa'],
    ['Desconhecido', 'outros'],
    ['', 'outros'],
  ])('%s → %s', (type, group) => {
    expect(groupOf(device({ type }))).toBe(group);
  });

  it('ausente vai para fora; gateway para rede; agente para computadores', () => {
    expect(groupOf(device({ type: 'Roteador', state: 'absent' }))).toBe('fora');
    expect(groupOf(device({ type: 'Impressora', is_gateway: true }))).toBe('rede');
    expect(groupOf(device({ type: 'Desconhecido', is_agent: true }))).toBe('computadores');
  });

  it('agrupa na ordem fixa e omite grupos vazios', () => {
    const g = grouped([device({ ip: '1', state: 'absent' }), device({ ip: '2', type: 'Celular' }), device({ ip: '3', is_gateway: true })]);
    expect(g.map((x) => x.key)).toEqual(['rede', 'celulares', 'fora']);
  });
});

describe('displayName (NameFor)', () => {
  it('usa o nome quando existe', () => {
    expect(displayName(device({ name: 'TV da Sala' }), 'pt')).toEqual({ text: 'TV da Sala', placeholder: false });
  });
  it('nome técnico (UUID) ou vazio vira descrição', () => {
    expect(displayName(device({ name: '3c7e2f10-1dd2-11b2-a5c4-f09fc2112233', type: 'Impressora', vendor: 'Brother Industries' }), 'pt')).toEqual({
      text: 'Impressora Brother',
      placeholder: true,
    });
    expect(displayName(device({ private_mac: true, type: 'Celular' }), 'pt').text).toBe('Celular · MAC privado');
    expect(displayName(device({}), 'pt').text).toBe('Aparelho sem nome');
    expect(displayName(device({}), 'en').text).toBe('Device unnamed');
  });
});

describe('busca e filtro', () => {
  const d = device({ name: 'MacBook da Ana', type: 'Computador (Mac)', ip: '192.168.0.12', vendor: 'Apple, Inc.', room: 'Escritório' });
  it('toda palavra precisa aparecer, sem diferenciar maiúsculas', () => {
    expect(matchesSearch(d, 'ana apple', 'pt')).toBe(true);
    expect(matchesSearch(d, 'ana samsung', 'pt')).toBe(false);
    expect(matchesSearch(d, '0.12 ESCRIT', 'pt')).toBe(true);
    expect(matchesSearch(d, 'computer', 'pt')).toBe(true); // tipo traduzido
    expect(matchesSearch(d, 'criticidade não informada', 'pt')).toBe(true);
    expect(matchesSearch({ ...d, criticality: 'high', impact: 'caixa' }, 'criticidade alta caixa', 'pt')).toBe(true);
    // Uma pergunta respondida e a outra não: aparece nas duas buscas.
    expect(matchesSearch({ ...d, leak: 'high' }, 'criticidade alta', 'pt')).toBe(true);
    expect(matchesSearch({ ...d, leak: 'high' }, 'impacto alto', 'pt')).toBe(true); // texto da etiqueta
    expect(matchesSearch({ ...d, leak: 'medium' }, 'impacto alto', 'pt')).toBe(false);
    expect(matchesSearch({ ...d, leak: 'high' }, 'criticidade não informada', 'pt')).toBe(true);
    expect(matchesSearch({ ...d, criticality: 'low', leak: 'low' }, 'criticidade não informada', 'pt')).toBe(false);
  });
  it('offline = ausente ou desconhecido; online inclui novo', () => {
    expect(matchesFilter(device({ state: 'new' }), 'online')).toBe(true);
    expect(matchesFilter(device({ state: 'absent' }), 'offline')).toBe(true);
    expect(matchesFilter(device({ state: 'unknown' }), 'online')).toBe(false);
    expect(matchesFilter(device({ state: 'absent' }), 'all')).toBe(true);
  });
  it('barrinhas de RTT', () => {
    expect(rttBars(5).bars).toBe(3);
    expect(rttBars(45).bars).toBe(2);
    expect(rttBars(95).bars).toBe(1);
  });
});

describe('i18n com o dicionário do v0.8.5', () => {
  it('traduz pela chave em PT', () => {
    expect(translate('en', 'Varrer agora')).toBe('Scan now');
    expect(translate('pt', 'Varrer agora')).toBe('Varrer agora');
    expect(translate('en', 'texto sem tradução')).toBe('texto sem tradução');
    expect(sidebarLabel('en', 'S|VISÃO GERAL|')).toBe('OVERVIEW');
    expect(sidebarLabel('en', 'I|aparelhos|Aparelhos')).toBe('Devices');
  });
  it('traduz linhas do histórico mantendo os valores', () => {
    expect(translateLine('en', 'IP mudou: 192.168.0.5 → 192.168.0.9')).toBe('IP changed: 192.168.0.5 → 192.168.0.9');
    expect(translateLine('en', 'Saiu da rede')).toBe('Left the network');
    expect(translateLine('en', 'Análise de vulnerabilidade: 1 se aplica(m), 2 provável(is), de 9 CVE(s) candidata(s)')).toBe(
      'Vulnerability analysis: 1 apply, 2 likely, out of 9 candidate CVE(s)',
    );
    expect(translateLine('en', 'Saiu e voltou à rede 4 vezes')).toBe('Left and came back to the network 4 times');
    expect(translateLine('en', 'Autorizado por Ana')).toBe('Authorized by Ana');
    expect(translateLine('en', 'Fora da lista aprovada')).toBe('Not on the approved list');
    expect(translateLine('en', 'Registros juntados (MAC privado: nome mDNS, IP)')).toBe('Records merged (private MAC: mDNS name, IP)');
  });
});

describe('networkLabel', () => {
  it('traduz só a rede padrão criada pelo servidor', () => {
    expect(networkLabel({ id: 'net_default', name: 'Rede padrão' }, 'en')).toBe('Default network');
    expect(networkLabel({ id: 'net_default', name: 'Rede padrão' }, 'pt')).toBe('Rede padrão');
    expect(networkLabel({ id: 'net_default', name: 'Casa do João' }, 'en')).toBe('Casa do João');
    expect(networkLabel({ id: 'net_x', name: 'Rede' }, 'en')).toBe('Rede');
  });
  it('tipo do host do agente tem texto em inglês', () => {
    expect(translate('en', 'Host do agente')).toBe('Agent host');
  });
});
