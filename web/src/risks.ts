import type { Confidence, RiskFinding, Severity } from './api';
import { tcpServiceName } from './services';

/**
 * Textos do Centro de Riscos montados como na v0.8.5: título e evidência do
 * RiskChecker/RouterChecker/Inventory e o resumo fixo do RiskChecks.Explain
 * (o que é, risco real, o que fazer). O servidor guarda só os fatos (detail);
 * cada pedaço passa por t() para usar a tradução do dicionário do original.
 */

type T = (pt: string) => string;

export interface RiskText {
  title: string;
  evidence: string;
  what: string;
  risk: string;
  action: string;
}

export const severityOrder: Severity[] = ['high', 'medium', 'low', 'info'];

export const severityLabel: Record<Severity, string> = {
  high: 'ALTO',
  medium: 'MÉDIO',
  low: 'BAIXO',
  info: 'INFORMATIVO',
};

/** Gravidade no rodapé do detalhe ("Gravidade média"). */
export const severityWord: Record<Severity, string> = { high: 'alta', medium: 'média', low: 'baixa', info: 'informativa' };

export const severityColor: Record<Severity, string> = {
  high: '#FF3B30',
  medium: '#FF9500',
  low: '#FFCC00',
  info: '#8E8E93',
};

export const confidenceLabel: Record<Confidence, string> = {
  certain: 'Certeza',
  high: 'Confiança alta',
  medium: 'Confiança média',
  low: 'Confiança baixa',
};

/** 189.45.120.12 → 189.•.•.12 (RiskChecks.MaskIP). */
export function maskIP(ip: string): string {
  const p = ip.split('.');
  return p.length === 4 ? `${p[0]}.•.•.${p[3]}` : ip;
}

const str = (v: unknown): string => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '');
const num = (v: unknown): number => (typeof v === 'number' ? v : Number(v) || 0);

function serviceLabel(port: string, t: T): string {
  const n = Number(port);
  const s = n > 0 ? tcpServiceName[n] : undefined;
  return s ? t(s) : '';
}

function fmtDate(iso: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : iso;
}

function opened(t: T, port: string, banner: string): string {
  return t('A porta ') + port + t(' aceitou conexão agora') + (banner ? t('. Anúncio: "') + banner + '"' : '.');
}

/** Título e evidência do achado (texto do original). */
function titleEvidence(f: RiskFinding, t: T): [string, string] {
  const d = f.detail ?? {};
  const port = f.target ?? '';
  switch (f.rule_key) {
    case 'telnet':
      return [t('Telnet aberto (porta ') + port + ')', opened(t, port, str(d.banner))];
    case 'ftp':
      return [t('FTP aberto (porta ') + port + ')', opened(t, port, str(d.banner))];
    case 'adb':
      return [
        t('Depuração Android (ADB) aberta (porta ') + port + ')',
        t(
          'A porta 5555, padrão do ADB, aceitou conexão. O app não conversa com o ADB (isso pediria autorização na tela do aparelho), por isso a confiança é média.',
        ),
      ];
    case 'smb1':
      return [t('SMBv1 ativo (porta 445)'), t('O aparelho aceitou negociar SMB1 com o dialeto "NT LM 0.12".')];
    case 'http_admin': {
      const ev: string[] = [str(d.status_line) + t(' em http://') + (f.device_ip ?? '') + (port !== '80' ? ':' + port : '') + '/'];
      if (str(d.title)) ev.push(t('título: "') + str(d.title) + '"');
      if (d.reason === 'www_authenticate')
        ev.push(t('pede senha pelo navegador (WWW-Authenticate: ') + str(d.www_authenticate).slice(0, 40) + ')');
      else if (d.reason === 'password_field') ev.push(t('a página tem campo de senha'));
      else ev.push(t('o título parece de painel, mas o campo de senha não veio no HTML (pode ser montado por JavaScript)'));
      return [t('Painel de administração sem criptografia (HTTP, porta ') + port + ')', ev.join(' · ')];
    }
    case 'tls_old':
      return [t('TLS 1.0 aceito (porta ') + port + ')', t('Aperto de mão com TLS 1.0 concluído (cifra ') + str(d.cipher) + ').'];
    case 'cert_expired':
      return [
        t('Certificado vencido (porta ') + port + ')',
        t('Venceu em ') + fmtDate(str(d.not_after)) + (str(d.issuer) ? t(' · emissor: ') + str(d.issuer).slice(0, 80) : ''),
      ];
    case 'snmp_public':
      return [
        t('SNMP aceita a comunidade "public"'),
        t('Respondeu à leitura com a comunidade "public"') + (str(d.descr) ? t('. Descrição do sistema: "') + str(d.descr) + '"' : '.'),
      ];
    case 'upnp_igd':
      return [
        t('UPnP IGD ativo no roteador'),
        t('Respondeu ao M-SEARCH pelo serviço InternetGatewayDevice') + (str(d.server) ? '. SERVER: "' + str(d.server) + '"' : '.'),
      ];
    case 'inet_port': {
      const svc = serviceLabel(port, t);
      return [
        t('Porta ') + port + (svc ? ` (${svc})` : '') + t(' aberta para a internet'),
        t('Shodan InternetDB viu a porta ') +
          port +
          t(' aberta em ') +
          maskIP(str(d.ip)) +
          t('. Os dados do Shodan podem ter alguns dias.'),
      ];
    }
    case 'inet_vulns': {
      const n = num(d.count);
      const shown = Array.isArray(d.vulns) ? d.vulns.map(str) : [];
      const kev = Array.isArray(d.kev) ? d.kev.map(str) : [];
      return [
        t('Shodan associa ') + n + (n === 1 ? ' CVE' : ' CVEs') + t(' ao seu IP público'),
        t('Inferido pela versão anunciada, sem teste: ') +
          shown.join(', ') +
          (n > shown.length ? t(' e mais ') + (n - shown.length) : '') +
          (kev.length > 0 ? t(' · na lista KEV da CISA (atacantes já usam): ') + kev.join(', ') : ''),
      ];
    }
    case 'router_kev':
    case 'router_cve': {
      const cves = Array.isArray(d.cves) ? d.cves.map(str) : [];
      const n = num(d.count);
      const ver = str(d.version);
      const title =
        f.rule_key === 'router_kev'
          ? t('Firmware do roteador com falha usada por atacantes (KEV)')
          : t('Firmware do roteador com falha conhecida');
      const how =
        f.rule_key === 'router_kev' && num(d.confirmed) === 0
          ? t('Falha do KEV no modelo; sem a versão do firmware não dá para confirmar. ')
          : ver
            ? t('A versão ') + ver + t(' cai na faixa afetada informada pelo NVD. ')
            : '';
      const more = n > cves.length ? t(' e mais ') + (n - cves.length) : '';
      return [title, how + cves.join(', ') + more + (str(d.product) ? ' · ' + str(d.product) : '')];
    }
    case 'inet_tag':
      return [
        t('Seu IP público está marcado como "') + str(d.tag) + '"',
        t('Etiqueta do Shodan InternetDB para ') + maskIP(str(d.ip)) + '.',
      ];
    case 'upnp_map': {
      const ext = str(d.external_port);
      const pr = str(d.protocol);
      const client = str(d.internal_client);
      return [
        t('UPnP abriu a porta ') + ext + '/' + pr + t(' para ') + client,
        t('Regra lida no próprio roteador pelo UPnP: internet ') +
          ext +
          '/' +
          pr +
          ' → ' +
          client +
          ':' +
          str(d.internal_port) +
          (str(d.description) ? t(' · descrição "') + str(d.description) + '"' : '') +
          (str(d.remote_host) ? t(' · só de ') + str(d.remote_host) : ''),
      ];
    }
    case 'dns_unknown': {
      const ip = str(d.ip) || port;
      const ptr = str(d.ptr);
      return [
        t('DNS entregue pelo roteador não é conhecido (') + ip + ')',
        t('O agente usa ') +
          ip +
          t(' como servidor DNS') +
          (ptr ? t(' (nome reverso: ') + ptr + ')' : t(' (sem nome reverso)')) +
          t('. Não é o roteador, nem um endereço da rede local, nem um provedor público conhecido.'),
      ];
    }
    case 'guest_leak': {
      const leaks = Array.isArray(d.leaks) ? (d.leaks as Record<string, unknown>[]) : [];
      const how = leaks.map((l) => {
        const ports = Array.isArray(l.ports) ? (l.ports as number[]).join(', ') : '';
        const name = l.router ? t('Roteador principal') : str(l.name) || str(l.ip);
        const by = ports ? (l.router ? t('página de gerência (porta ') + ports + ')' : t('porta ') + ports) : l.ping || !l.arp ? 'ping' : 'ARP';
        return name + ' (' + str(l.ip) + t(') por ') + by;
      });
      const from = str(d.guest_name) ? '"' + str(d.guest_name) + '"' : t('outra rede');
      return [t('Rede de visitantes não está isolada'), t('Testado de ') + from + ' (' + str(d.guest_subnet) + '): ' + how.join('; ')];
    }
    case 'not_approved': {
      const base = [f.device_name, str(d.ip), str(d.mac)].filter(Boolean).join(' · ');
      if (d.status === 'unrecognized') {
        return [
          t('Aparelho que ninguém reconhece na rede'),
          base + t('. Marcado como não reconhecido') + (str(d.by) ? t(' por ') + str(d.by) : '') + (str(d.note) ? ': ' + str(d.note) : '.'),
        ];
      }
      return [
        t('Aparelho fora da lista aprovada'),
        base + (d.private_mac ? t(' (MAC privado)') : '') + t('. Apareceu depois da aprovação de ') + fmtDate(str(d.baseline_at)) + '.',
      ];
    }
  }
  return [f.rule_key + (port ? ` (${port})` : ''), ''];
}

/** Resumo fixo (RiskChecks.Explain): o que é, risco real, o que fazer. */
export function explain(rule: string, p: string, t: T): [string, string, string] {
  switch (rule) {
    case 'telnet':
      return [
        t(
          'Telnet é acesso remoto por linha de comando, sem criptografia. Usuário, senha e tudo o que se digita passam em texto aberto pela rede.',
        ),
        t(
          'É a porta preferida das botnets de IoT (Mirai e derivadas), que testam senhas de fábrica em massa. Quem estiver na sua rede (um aparelho infectado, um visitante no Wi-Fi) consegue ler a senha ou entrar com a de fábrica.',
        ),
        t(
          'Desligue o Telnet no painel do aparelho (costuma ficar em Sistema, Manutenção ou Avançado). Se precisar de acesso remoto, use SSH. Se não houver como desligar, atualize o firmware ou isole o aparelho na rede de convidados.',
        ),
      ];
    case 'ftp':
      return [
        t('FTP é transferência de arquivos sem criptografia: login e arquivos trafegam em texto aberto.'),
        t(
          'Qualquer aparelho da rede consegue capturar a senha do FTP, que muitas vezes é a mesma do painel do NAS ou do roteador. Alguns aparelhos ainda aceitam login anônimo (o app não testa isso).',
        ),
        t(
          'Se ninguém usa, desligue o FTP no painel. Se usa, troque por SFTP (via SSH) ou SMB com criptografia, e use uma senha só para isso.',
        ),
      ];
    case 'adb':
      return [
        t('ADB é a depuração do Android pela rede, feita para desenvolvedores. Em TV boxes e Android TVs às vezes vem ligada de fábrica.'),
        t(
          'Pelo ADB dá para instalar apps e rodar comandos sem senha. Existem botnets que procuram exatamente essa porta para minerar criptomoeda.',
        ),
        t(
          'Em Configurações > Opções do desenvolvedor, desligue Depuração USB e Depuração por rede. Se o aparelho não deixar desligar, isole-o na rede de convidados.',
        ),
      ];
    case 'smb1':
      return [
        t('SMBv1 é a primeira versão do compartilhamento de arquivos do Windows. A Microsoft desliga por padrão desde 2017.'),
        t(
          'Foi a porta de entrada do WannaCry e do NotPetya (EternalBlue). Mesmo com correções, o SMBv1 não tem as proteções do SMB2 e do SMB3 e permite ataques de intermediário dentro da rede.',
        ),
        t(
          'Desligue o SMBv1: em NAS, ajuste a versão mínima para SMB2 ou SMB3; no Windows, desmarque "Suporte para compartilhamento de arquivos SMB 1.0/CIFS" em Recursos do Windows. Aparelho antigo que só fala SMBv1 (scanner, TV) é candidato a troca.',
        ),
      ];
    case 'upnp_igd':
      return [
        t('UPnP IGD é o recurso que deixa programas e aparelhos da casa abrirem portas no roteador para a internet sozinhos, sem pedir.'),
        t(
          'Facilita jogos e chamadas de vídeo, mas um aparelho infectado ou mal feito (câmera, DVR) pode se expor para a internet sem ninguém saber. Botnets usam isso para continuar acessíveis.',
        ),
        t(
          'No painel do roteador, desligue o UPnP (geralmente em Avançado > NAT > UPnP). Se um jogo ou console parar de funcionar, abra só a porta que ele precisa em Encaminhamento de portas.',
        ),
      ];
    case 'snmp_public':
      return [
        t('SNMP é um protocolo de monitoramento. A "comunidade" funciona como senha, e "public" é a de fábrica.'),
        t(
          'Qualquer aparelho da rede lê modelo, versão de firmware, interfaces e, em alguns equipamentos, tabelas de rede. É o primeiro passo para escolher um ataque. Em aparelhos antigos a comunidade de escrita também costuma ser a de fábrica (o app não testa escrita).',
        ),
        t(
          'Se ninguém monitora esse aparelho, desligue o SNMP no painel. Se usa, troque a comunidade por um valor longo e aleatório ou passe para SNMPv3 com usuário e senha.',
        ),
      ];
    case 'http_admin':
      return [
        t('O painel de configuração abre em HTTP, sem o cadeado. A senha digitada no login viaja em texto aberto pela rede.'),
        t(
          'Em casa o risco é moderado: é preciso alguém, ou algum aparelho infectado, já dentro da rede para capturar a senha. Com ela dá para mudar o DNS, abrir portas ou trocar o firmware.',
        ),
        t(
          'Se o painel tiver opção HTTPS, ligue e desligue o HTTP. Se não tiver, use uma senha exclusiva para o painel (nunca a do Wi-Fi) e evite configurar o aparelho com visitantes na rede.',
        ),
      ];
    case 'tls_old':
      return [
        t('O serviço na porta ') + p + t(' ainda aceita TLS 1.0, versão da criptografia que os navegadores desativaram em 2020.'),
        t(
          'Em casa, o risco direto é baixo: os ataques conhecidos contra TLS 1.0 exigem alguém interceptando o tráfego e bastante esforço. O dado mais útil é o sinal: firmware que aceita TLS 1.0 costuma estar sem atualização há anos.',
        ),
        t('Atualize o firmware. Se o painel tiver opção de versão mínima de TLS, escolha 1.2 ou mais nova.'),
      ];
    case 'cert_expired':
      return [
        t('O certificado HTTPS da porta ') + p + t(' está vencido. O navegador mostra alerta toda vez que você abre o painel.'),
        t(
          'O risco direto é baixo, mas o hábito de clicar em "continuar mesmo assim" é perigoso: você deixa de perceber quando o alerta é de verdade (alguém se passando pelo aparelho).',
        ),
        t(
          'Veja no painel se há opção de renovar ou gerar um novo certificado (comum em NAS e roteadores). Em aparelhos sem essa opção, uma atualização de firmware às vezes traz um certificado novo.',
        ),
      ];
    case 'inet_port': {
      const svc = serviceLabel(p, t);
      return [
        t('O Shodan, que varre a internet inteira o tempo todo, viu a porta ') +
          p +
          (svc ? ` (${svc})` : '') +
          t(' aberta no IP público da sua casa. Qualquer pessoa no mundo pode tentar se conectar nela.'),
        t(
          'Tudo o que está exposto recebe tentativas automáticas de senha e de exploração várias vezes por dia. Se foi você que abriu de propósito (servidor, câmera, jogo), o risco depende de o serviço estar atualizado e com senha forte. Se não foi, pode ser UPnP ou um aparelho infectado. Se o provedor compartilha o IP entre várias casas (CGNAT), a porta pode ser de outro cliente.',
        ),
        t(
          'No roteador, veja Encaminhamento de portas (Port Forwarding) e a lista do UPnP, e feche o que você não reconhece. Para acessar a casa de fora, prefira VPN (WireGuard, Tailscale) a abrir portas. O dado do Shodan pode ter alguns dias: depois de fechar, ele some numa verificação futura.',
        ),
      ];
    }
    case 'inet_vulns':
      return [
        t('O Shodan leu as versões anunciadas pelos serviços abertos no seu IP público e cruzou com bancos de CVEs.'),
        t(
          'É uma inferência pela versão anunciada, não um teste: pode ser falso positivo (fabricante que corrige sem mudar o número da versão). Mesmo assim, serviço exposto com CVE conhecida é exatamente o que os robôs procuram.',
        ),
        t('Descubra qual aparelho atende essas portas (Encaminhamento de portas no roteador) e atualize-o, ou feche a porta.'),
      ];
    case 'inet_tag':
      return [
        t('O Shodan marcou o seu IP público com uma etiqueta de comportamento suspeito.'),
        t(
          'Etiquetas como compromised, malware ou botnet indicam que algum serviço no seu IP se comportou como máquina infectada. Pode ser algo antigo, ou de outro cliente se o provedor compartilha o mesmo IP entre várias casas (CGNAT).',
        ),
        t(
          'Reinicie o roteador para tentar trocar de IP, troque a senha do painel, atualize o firmware e rode Verificar agora. Se a etiqueta continuar, comece pelos aparelhos com achados altos.',
        ),
      ];
    case 'upnp_map':
      return [
        t('O roteador tem uma regra, criada por UPnP, que deixa a internet entrar na porta ') +
          p +
          t(' e manda essa conexão para um aparelho da casa. Ninguém abriu isso pelo painel: foi o próprio aparelho que pediu.'),
        t(
          'Esse aparelho fica acessível de qualquer lugar do mundo, sem passar por nenhuma senha do roteador. Câmeras, DVRs e servidores de arquivos expostos assim são o alvo número um das botnets.',
        ),
        t(
          'Desligue o UPnP no roteador (Avançado > NAT > UPnP) e reinicie o aparelho que pediu a porta. Se a porta for mesmo necessária, abra à mão em Encaminhamento de portas, só para esse aparelho, e prefira VPN para acesso de fora.',
        ),
      ];
    case 'dns_unknown':
      return [
        t('O roteador entrega aos aparelhos da casa o DNS ') +
          p +
          t(', que não é o próprio roteador nem um provedor conhecido. O DNS é quem traduz nomes como banco.com.br em endereços.'),
        t(
          'Trocar o DNS do roteador é o ataque clássico contra roteadores domésticos (DNSChanger, GhostDNS): o atacante manda os aparelhos para sites falsos de banco e e-mail. Também pode ser só o DNS do seu provedor ou de um filtro que alguém configurou.',
        ),
        t(
          'Confira no painel do roteador (WAN ou DHCP > DNS) quem configurou esse endereço. Se for do provedor ou de um serviço que você usa, clique em Marcar como esperado. Se ninguém sabe, volte para Automático (provedor) ou use 1.1.1.1 / 8.8.8.8, troque a senha do painel e atualize o firmware.',
        ),
      ];
    case 'router_remote':
      return [
        t(
          'Gerência remota é o acesso ao roteador pela internet: o painel de administração ou o TR-069 (porta 7547), que a operadora usa para configurar o aparelho de longe.',
        ),
        t(
          'Painel ou TR-069 respondendo para a internet já foi usado para tomar milhares de roteadores de uma vez (Mirai, 2016, pela 7547). Com o painel exposto, qualquer um pode tentar a senha.',
        ),
        t(
          'No painel, desligue Gerenciamento remoto / Acesso pela WAN. O TR-069 costuma ser da operadora: se ele aparecer aberto para a internet, peça à operadora para restringir ao IP dela.',
        ),
      ];
    case 'router_firmware':
      return [
        t(
          'Modelo do roteador (anunciado pelo UPnP ou digitado) e a versão do firmware copiada do painel. Com os dois, o app procura falhas conhecidas no NVD e na lista KEV da CISA.',
        ),
        t(
          'Firmware antigo é a causa mais comum de roteador invadido: as falhas são públicas e os robôs testam em massa. A versão anunciada pode não ser exata.',
        ),
        t(
          'Confira a versão no painel (Sistema > Atualização) e no site do fabricante. Se o modelo não recebe atualização há anos, considere trocar.',
        ),
      ];
    case 'router_kev':
      return [
        t(
          'CVE é o número de uma falha de segurança conhecida. KEV é a lista da CISA (agência de segurança dos EUA) com as falhas que atacantes já usam de verdade, não só na teoria.',
        ),
        t(
          'Falha do KEV em roteador é usada em massa por robôs (botnets como Mirai) para tomar o aparelho, trocar o DNS e espionar ou derrubar a rede. Não precisa de ninguém dentro da casa.',
        ),
        t(
          'Atualize o firmware hoje (painel > Sistema > Atualização, ou o app do fabricante). Se não houver versão nova, troque o roteador. Se a versão não foi digitada, copie do painel e procure de novo na tela Roteador.',
        ),
      ];
    case 'router_cve':
      return [
        t('A versão do firmware digitada cai numa faixa de versões que o NVD lista como afetada por uma falha conhecida (CVE).'),
        t(
          'Não há registro de ataque em massa por essa falha (não está no KEV), mas ela é pública: quanto mais tempo sem atualizar, maior a chance de alguém usar.',
        ),
        t('Atualize o firmware para a versão corrigida (aparece no detalhe da caixa Firmware) e procure de novo na tela Roteador.'),
      ];
    case 'guest_leak':
      return [
        t(
          'De dentro da rede de visitantes, o app conseguiu alcançar aparelhos da rede principal (resposta a ARP ou ping, ou porta aberta).',
        ),
        t(
          'Um visitante, ou um aparelho infectado dele, enxerga e ataca impressoras, câmeras, NAS e computadores da casa como se estivesse na rede principal. A rede de visitantes só protege se for isolada.',
        ),
        t(
          'No roteador, ligue o isolamento da rede de convidados (Isolamento de clientes, AP isolation ou "Permitir acesso à rede local" desligado) e teste de novo. Coloque aparelhos IoT frágeis na rede de visitantes, nunca o contrário.',
        ),
      ];
    case 'not_approved':
      return [
        t('Um aparelho entrou na rede depois da aprovação e ainda não foi reconhecido pelo técnico ou pelo cliente.'),
        t(
          'Na maioria das vezes é um celular novo, uma visita ou um aparelho que trocou de MAC. Mas também é assim que aparece um vizinho usando o Wi-Fi ou um equipamento instalado sem ninguém saber.',
        ),
        t(
          'Abra Aparelhos autorizados. Se for um celular com MAC privado, use Mesclar para juntar com o registro antigo. Se for conhecido, clique em Autorizar e preencha nome e responsável. Se ninguém reconhecer, marque Não reconheço, bloqueie o MAC no roteador e troque a senha do Wi-Fi.',
        ),
      ];
  }
  return ['', '', ''];
}

/** Porta usada nos textos fixos (upnp_map: porta externa; dns_unknown: IP). */
function explainTarget(f: RiskFinding): string {
  const d = f.detail ?? {};
  if (f.rule_key === 'upnp_map') return str(d.external_port) || (f.target ?? '');
  if (f.rule_key === 'dns_unknown') return str(d.ip) || (f.target ?? '');
  return f.target ?? '';
}

export function riskText(f: RiskFinding, t: T): RiskText {
  const [title, evidence] = titleEvidence(f, t);
  const [what, risk, action] = explain(f.rule_key, explainTarget(f), t);
  return { title, evidence, what, risk, action };
}

/** Rótulo da fonte (RiskCenterWindow): Aparelhos, Rede, Roteador, Configuração. */
export function sourceLabel(f: RiskFinding, t: T): string {
  switch (f.source) {
    case 'internet':
      return t('IP público') + (f.detail?.ip ? ' ' + maskIP(str(f.detail.ip)) : '') + ' · Shodan InternetDB';
    case 'router':
      return t('Roteador');
    case 'devices':
      return t('Aparelhos');
    case 'config':
      return t('Configuração');
    case 'guest':
      return t('Rede de visitantes');
  }
  return t('Rede');
}
