# Checklist manual — IA Claude em rede real (Marco 5)

O CI cobre a IA com servidores falsos da Anthropic e do NVD (`web/e2e/fake-ai.mjs`,
`server/internal/ai/*_test.go`) e o executor do Scan ativo com servidores TCP/HTTP falsos
(`agent/internal/active/`). Este checklist cobre o que só a rede e a conta de verdade provam:
a chave real, o NVD real, o agente conversando com aparelhos de verdade e o custo cobrado.
Rode antes de fechar o Marco 5 e depois de mudanças em `server/internal/ai/`,
`server/internal/control/active.go` ou `agent/internal/active/`.

**Custo:** o roteiro inteiro gasta poucos centavos de dólar a cerca de US$ 1,50 na sua conta
Anthropic (uma análise Rápida, uma Padrão e um Scan ativo).

## Ambiente

- A mesma VM Linux em *bridge* da validação do Marco 1, com servidor e agente pelo
  `docker compose` e acesso à internet (`api.anthropic.com` e `services.nvd.nist.gov`).
- Uma chave da API Anthropic com crédito (console.anthropic.com).
- Usuário `owner` (para os Ajustes) e um usuário `technician` na rede (para conferir papéis).
- Na LAN: o roteador, e de preferência uma câmera IP, NAS ou impressora (aparelhos com
  porta web aberta). **Só use aparelhos seus ou com autorização do dono.**

## 1. Chave e Ajustes

- [ ] Como `owner`, abra **Ajustes da análise com Claude** (engrenagem), ligue a análise,
      cole a chave e guarde. A tela passa a mostrar a chave mascarada.
- [ ] **Testar chave** responde "válida". Com uma chave errada, "recusada".
- [ ] Reinicie o servidor (`docker compose restart asm-server`): a chave continua lá
      (ela é cifrada com a chave mestra em `<dados>/keys/master.key` ou `ASM_MASTER_KEY`).
- [ ] Como `technician`, a engrenagem mostra o estado, mas não deixa trocar a chave.

## 2. Analisar aparelho (NVD + revisão)

- [ ] Selecione o roteador e clique em **Analisar aparelho**. O NVD responde e a janela
      mostra as CVEs candidatas, o texto que vai ser enviado e o custo estimado dos 3 níveis.
- [ ] Coloque um IP ou o nome do aparelho no texto: aparece o alerta de dado privado.
- [ ] Envie na **Rápida**. O resultado chega em até 3 minutos, com a tabela de CVEs.
- [ ] O Histórico do aparelho ganha "Análise de vulnerabilidade: N se aplica(m)…".
- [ ] **Consumo API** mostra a análise com tokens e custo; compare com o painel da Anthropic
      (Usage) no mesmo dia. A diferença deve ser de centavos.

## 3. Scan ativo

- [ ] Com o kill-switch desligado (padrão, `active_scan_enabled: false` em
      `deploy/agent/policy.yaml`), abra **Scan ativo** num aparelho: a janela explica que
      está desligado no agente e como ligar, e não deixa executar.
- [ ] Ligue `active_scan_enabled: true`, rode `docker compose restart asm-agent` e reabra a
      janela: aparece "Agente … conectado e com o Scan ativo ligado".
- [ ] Marque a declaração e clique em **Entendi, executar**. O andamento aparece ao vivo
      ("Rodada N", "Verificação N: testando a porta…"), com o que foi enviado ao Claude.
- [ ] No registro da janela, nenhum IP ou MAC aparece no que foi enviado (só `[IP]` e `[MAC]`).
- [ ] Feche a janela no meio e reabra: o scan continuou e aparece de novo.
- [ ] O scan termina em até 15 verificações com o relatório (Gravidade, Achado, Risco real,
      O que fazer). O Histórico ganha "Scan ativo: N alta(s), N média(s), N verificações" e
      o Consumo API mostra o scan.
- [ ] Rode outro e clique em **Parar**: para em segundos e grava como interrompido.
- [ ] Com um scan rodando, desligue o kill-switch e reinicie o agente: o scan para com a
      explicação do `policy.yaml`.
- [ ] O aparelho testado continuou funcionando normalmente. Anote o modelo se algum travou.
- [ ] Volte `active_scan_enabled: false` se o cliente preferir.

## 4. Guia do técnico, etapa 5

- [ ] A etapa 5 mostra "Análise com Claude ligada" e "N análises nos últimos 30 dias",
      contando as análises e scans que deram certo nesta rede.
- [ ] Desligue a análise nos Ajustes: a linha vira "desligada (opcional)" e a etapa continua ok.
- [ ] **Abrir Ajustes** e **Analisar aparelho** da etapa levam às telas certas.

## 5. Auditoria

- [ ] O log de auditoria tem `ai.settings`/`ai.key_set`, `ai.analyze` (com nível, hash e custo),
      `active_scan.start` (com a declaração), `active_scan.stop` e `active_scan.done`.

## Resultado

Anote data, versão (`/api/about`), aparelhos testados, custo total visto no painel da
Anthropic e qualquer diferença em relação à v0.8.5.
