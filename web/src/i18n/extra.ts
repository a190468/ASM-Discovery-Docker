/**
 * Textos da interface web que não existiam no app v0.8.5 (login, agente remoto,
 * períodos do histórico). Chave = texto em PT-BR, como no dicionário do original.
 */
export const extra: Record<string, string> = {
  Entrar: 'Sign in',
  'Entrando…': 'Signing in…',
  Usuário: 'Username',
  Senha: 'Password',
  Sair: 'Sign out',
  'Encerrar a sessão': 'Sign out',
  'Usuário ou senha incorretos.': 'Wrong username or password.',
  'Muitas tentativas. Tente de novo depois de ': 'Too many attempts. Try again after ',
  'Não consegui falar com o servidor.': 'I could not reach the server.',
  'Primeiro acesso': 'First access',
  'Ainda não há administrador. No host do servidor, rode:': 'There is no administrator yet. On the server host, run:',
  'Depois recarregue esta página.': 'Then reload this page.',
  'Agente online': 'Agent online',
  'Agente offline desde ': 'Agent offline since ',
  'Sem agente nesta rede': 'No agent on this network',
  'sincronizando ': 'syncing ',
  ' varreduras': ' scans',
  varreduras: 'scans',
  'aparelho medido': 'device measured',
  'aparelhos medidos': 'devices measured',
  'Últimas 24 horas': 'Last 24 hours',
  'Últimos 7 dias': 'Last 7 days',
  'Nenhum evento no período.': 'No events in this period.',
  'Selecione um aparelho na lista para ver o histórico.': 'Select a device in the list to see its history.',
  'Porta(s) aberta(s): ': 'Port(s) opened: ',
  'Porta(s) fechada(s): ': 'Port(s) closed: ',
  'Porta abriu e fechou: ': 'Port opened and closed: ',
  'Portas abriram e fecharam: ': 'Ports opened and closed: ',
  'Tipo detectado mudou: ': 'Detected type changed: ',
  'MAC mudou: ': 'MAC changed: ',
  'IP alternando (': 'IP alternating (',
  ' trocas): ': ' changes): ',
  'Porta(s) abrindo e fechando (': 'Port(s) opening and closing (',
  'Saiu e voltou à rede ': 'Left and came back to the network ',
  ' vezes': ' times',
  'Pode ser outro aparelho com o mesmo nome, ou MAC privado.': 'It may be another device with the same name, or a private MAC.',
  'Provável ruído: sondagem instável ou IP trocando de aparelho.': 'Probably noise: unstable probing or an IP moving between devices.',
  'Sinal fraco ou economia de bateria costumam causar isso.': 'Weak signal or battery saving usually cause this.',
  'Nenhum agente conectado nesta rede.': 'No agent connected on this network.',
  'Seu papel nesta rede não permite varrer.': 'Your role on this network does not allow scanning.',
  'Chega num próximo marco': 'Coming in a later milestone',
  'Nenhum aparelho ainda. Clique em Varrer agora.': 'No devices yet. Click Scan now.',
  'Nenhum aparelho bate com a busca.': 'No device matches the search.',
  ' novo': ' new',
  ' novos': ' new',
  AGENTE: 'AGENT',
  DESCONHECIDO: 'UNKNOWN',
  'Agente offline: estado desconhecido': 'Agent offline: unknown state',
  'Você não tem acesso a nenhuma rede.': 'You have no access to any network.',
  // Aparelhos autorizados (Marco 3)
  'Aparelhos a decidir': 'Devices to decide',
  'Seu papel nesta rede não permite aprovar aparelhos.': 'Your role on this network does not allow approving devices.',
  'Autorizado por ': 'Authorized by ',
  ' (MAC privado: ': ' (private MAC: ',
  hostname: 'hostname',
  modelo: 'model',
  portas: 'ports',
  tipo: 'type',
  IP: 'IP',
  // Tipo do host do agente ("Este Mac" no original) e rede criada pelo servidor.
  'Host do agente': 'Agent host',
  'Rede padrão': 'Default network',
  Filtro: 'Filter',
  // Log da sessão: linhas que o original não tinha (agente Linux, avisos).
  'Última varredura (': 'Last scan (',
  ' Tabela ARP do kernel: ': ' Kernel ARP table: ',
  ', ARP ativo: ': ', active ARP: ',
  'Aviso do agente: ': 'Agent warning: ',
  'Próxima varredura': 'Next scan',
  novos: 'new',
  diária: 'daily',
  Resumo: 'Summary',
  // Barra superior (botões da TopBarView).
  'Ajustes da análise com Claude (chega com a análise por IA)': 'Claude analysis settings (arrives with AI analysis)',
  'Rede aberta': 'Open network',
  Ferramentas: 'Tools',
  'Fonte do sistema': 'System font',
  'Nenhum contato configurado. Defina ASM_SUPPORT_EMAIL no servidor.': 'No contact configured. Set ASM_SUPPORT_EMAIL on the server.',
  'Não foi possível mudar a repetição.': 'Could not change the repeat setting.',
  // Renomear rede.
  'Renomear rede': 'Rename network',
  'Renomear esta rede…': 'Rename this network…',
  'Nome da rede': 'Network name',
  'O nome aparece na barra superior e no seletor de redes.': 'The name shows in the top bar and in the network picker.',
  'Não foi possível renomear a rede.': 'Could not rename the network.',
  // Centro de Riscos (Marco 3).
  informativa: 'informational',
  'O agente usa ': 'The agent uses ',
  'Descubra qual aparelho atende essas portas (Encaminhamento de portas no roteador) e atualize-o, ou feche a porta.':
    'Find out which device serves those ports (Port Forwarding on the router) and update it, or close the port.',
  'Seu papel nesta rede não permite mudar a consulta à internet.': 'Your role on this network does not allow changing the internet lookup.',
  'desligada no agente': 'disabled on the agent',
  'Checagens sem senha e sem exploit, nas portas que a sondagem já encontrou. Textos fixos, sem custo de API. Clique num achado para ver o resumo.':
    'Checks with no password and no exploit, on the ports the probe already found. Fixed texts, no API cost. Click a finding to see the summary.',
  'Consultar a exposição na internet': 'Look up exposure on the internet',
  'Envia só o IP público da rede ao Shodan InternetDB (gratuito, sem chave). Só o admin da rede muda isto; o agente também precisa permitir na política local.':
    "Sends only the network's public IP to Shodan InternetDB (free, no key). Only the network admin changes this; the agent's local policy must also allow it.",
  'Para isso o agente descobre o IP público da conexão (api.ipify.org) e o servidor envia só esse IP para o Shodan InternetDB, um serviço gratuito que mostra as portas que o Shodan viu abertas nele. Nenhum outro dado sai da rede. Dá para mudar depois na caixa "Consultar a exposição na internet", no pé desta tela.':
    'To do this the agent finds the connection\'s public IP (api.ipify.org) and the server sends only that IP to Shodan InternetDB, a free service that shows the ports Shodan saw open on it. No other data leaves the network. You can change this later with the "Look up exposure on the internet" box at the bottom of this screen.',
  // Seletor de fonte (fontes embutidas).
  'A do próprio sistema: SF no Mac, Segoe no Windows.': "The system's own: SF on Mac, Segoe on Windows.",
  'Feita para telas; números alinhados em IPs e contagens.': 'Made for screens; aligned digits in IPs and counts.',
  'Cara técnica, boa para MAC e IP.': 'Technical look, good for MAC and IP.',
  'Para baixa visão: diferencia 0/O e 1/l/I.': 'For low vision: tells 0/O and 1/l/I apart.',
  'Neutra, com muitos acentos e símbolos.': 'Neutral, with wide accent and symbol coverage.',
  Pequeno: 'Small',
  Médio: 'Medium',
  Grande: 'Large',
  // Ajuda do painel de eventos.
  'Ajuda: o que significa cada evento': 'Help: what each event means',
  'A letra é a inicial do nome do aparelho; sem nome, vem do tipo. Clique no aparelho para ver o histórico.':
    'The letter is the first letter of the device name; without a name, it comes from the type. Click the device to see its history.',
  'Vermelho: algo novo que pede atenção. Cinza: aviso do dia a dia. Negrito: ainda não visto.':
    'Red: something new that needs attention. Grey: everyday notice. Bold: not seen yet.',
  atenção: 'attention',
  'vaivém, quase sempre ruído': 'back and forth, almost always noise',
  'boa notícia': 'good news',
  informação: 'information',
  'O que fazer: ': 'What to do: ',
  // Tela Roteador (Marco 3).
  'Ajuda: o que significa cada caixa':
    'Help: what each box means',
  'Roteadores desta rede':
    'Routers on this network',
  'Marcado como esperado. O achado do DNS foi resolvido.':
    'Marked as expected. The DNS finding was resolved.',
  'Sem senha e sem mudar nada no roteador: lê o DNS que o agente usa e consulta o UPnP (só leitura). Gerência remota vem do Shodan, pela tela Riscos da rede. Achados vão para Riscos da rede.':
    'No password and nothing changed on the router: it reads the DNS the agent uses and queries UPnP (read-only). Remote management comes from Shodan, through the Network risks screen. Findings go to Network risks.',
  'tudo certo':
    'all good',
  'vale olhar, não é urgente':
    'worth a look, not urgent',
  'precisa agir':
    'needs action',
  'sem dado ainda ou só informação':
    'no data yet or information only',
  'Clique numa caixa para ver os detalhes. Nada aqui muda o roteador: só lemos o que ele informa.':
    'Click a box to see the details. Nothing here changes the router: we only read what it reports.',
  'Não testado (porta 1900 fora da política do agente)':
    'Not tested (port 1900 outside the agent policy)',
  'Ligue a consulta à internet em Riscos da rede':
    'Turn on the internet lookup in Network risks',
  'Shodan sem resposta · verifique Riscos da rede':
    'No answer from Shodan · check Network risks',
  'O host usa um DNS local (ex.: 127.0.0.53); veja o checklist do agente':
    'The host uses a local DNS (e.g. 127.0.0.53); see the agent checklist',
  'Sem DNS no agente':
    'No DNS on the agent',
  'Só informação: confira se há atualização':
    'Information only: check for updates',
  'Rode Riscos da rede':
    'Run Network risks',
  'Confira a versão no painel (Sistema > Atualização) e no site do fabricante. Se o modelo não recebe atualização há anos, considere trocar.':
    'Check the version in the panel (System > Update) and on the maker\'s website. If the model has not been updated in years, consider replacing it.',
  'Sem permissão nesta rede.':
    'No permission on this network.',
  'Carregando…':
    'Loading…',
  'Ajuda: o que significa cada indicador':
    'Help: what each indicator means',
  ' visitas (dias em que o agente olhou esta rede)':
    ' visits (days when the agent looked at this network)',
  'na meta':
    'on target',
  'quase lá ou igual à visita anterior':
    'almost there or same as the previous visit',
  'fora da meta, precisa agir':
    'off target, needs action',
  'sem dado ainda (primeira visita)':
    'no data yet (first visit)',
  ' está ligada, mas sem IP':
    ' is up, but has no IP',
  ' não deu para alcançar a rede principal. Aparelho fora do ar no último scan não entra na conta.':
    ' could not reach the main network. Devices offline in the last scan are not counted.',
  ' tem IP, mas o roteador de visitantes não respondeu':
    ' has an IP, but the guest router did not answer',
  '. Mesma faixa e mesmo roteador da principal: conecte esta interface no Wi-Fi de visitantes.':
    '. Same range and same router as the main network: connect this interface to the guest Wi-Fi.',
  '1. Redes':
    '1. Networks',
  '2. Interface de visitantes do agente':
    '2. Agent\'s guest interface',
  '3. ÚLTIMO TESTE':
    '3. LAST TEST',
  'A interface ':
    'Interface ',
  'A interface de visitantes está na rede principal':
    'The guest interface is on the main network',
  'Ainda não verificado. Clique em Verificar interface.':
    'Not checked yet. Click Check interface.',
  'Ajuda: como funciona o teste da rede de visitantes':
    'Help: how the guest network test works',
  'Confira se ela conectou no Wi-Fi de visitantes e se o roteador entregou um endereço (DHCP).':
    'Check that it joined the guest Wi-Fi and that the router handed out an address (DHCP).',
  'Desfazer':
    'Undo',
  'Motivo (ex.: cliente não recebe visitas no Wi-Fi)':
    'Reason (e.g. customer has no guests on Wi-Fi)',
  'Motivo':
    'Reason',
  'O agente não conseguiu abrir o socket de rede':
    'The agent could not open the network socket',
  'O agente não tem interface de visitantes configurada':
    'The agent has no guest interface configured',
  'Sem o roteador da rede de visitantes o teste não sai. Desligue e ligue a conexão da interface e verifique de novo.':
    'Without the guest network router the test cannot run. Turn the interface connection off and on and check again.',
  'Seu papel nesta rede não permite testar.':
    'Your role on this network does not allow testing.',
  'Testando a partir da interface de visitantes… Leva menos de 1 minuto.':
    'Testing from the guest interface… Takes under 1 minute.',
  'Verificar interface':
    'Check interface',
  'Desligada no agente':
    'Turned off on the agent',
  'O agente não tem permissão para ver o IP público':
    'The agent is not allowed to look up the public IP',
  'A rede autorizou a consulta, mas a política local do agente ainda bloqueia. No host do agente, edite deploy/agent/policy.yaml, troque internet_lookup_enabled para true, rode make up e clique em Verificar agora em Riscos da rede.':
    'The network allowed the lookup, but the agent\'s local policy still blocks it. On the agent host, edit deploy/agent/policy.yaml, set internet_lookup_enabled to true, run make up and click Check now in Network risks.',
  'Ainda não consultada':
    'Not looked up yet',
  'Clique em Verificar agora em Riscos da rede':
    'Click Check now in Network risks',
  'Confira se o host tem internet e tente de novo em Riscos da rede.':
    'Check that the host has internet access and try again in Network risks.',
  'O host usa DNS local (127.0.0.53): suba com make up para o agente ver o DNS real':
    'The host uses local DNS (127.0.0.53): start with make up so the agent sees the real DNS',
  'Erro: ':
    'Error: ',
};
