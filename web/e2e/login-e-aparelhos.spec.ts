import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('login recusa senha errada e a API exige sessão', async ({ page, request }) => {
  expect((await request.get('/api/networks/net_default/devices')).status()).toBe(401);
  expect((await request.get('/api/agents')).status()).toBe(401);

  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill('senha-errada');
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByRole('alert')).toHaveText('Usuário ou senha incorretos.');
});

test('login e lista de aparelhos agrupada', async ({ page, context }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  // Grupos do original, com gateway em Rede e chips de portas TCP e UDP.
  const rede = page.getByRole('region', { name: 'Rede', exact: true });
  await expect(rede).toBeVisible();

  // Cookie de sessão HttpOnly e SameSite=Strict.
  const cookie = (await context.cookies()).find((c) => c.name === 'asm_session');
  expect(cookie?.httpOnly).toBe(true);
  expect(cookie?.sameSite).toBe('Strict');
  const gw = rede.locator('[data-ip="192.168.50.1"]');
  await expect(gw).toContainText('Roteador Sala');
  await expect(gw).toContainText('GATEWAY');
  await expect(gw.getByTestId('port-chips')).toContainText('80');
  await expect(gw.getByTestId('port-chips')).toContainText('53/udp');
  await expect(page.getByRole('region', { name: 'Computadores' }).locator('[data-ip="192.168.50.2"]')).toContainText('AGENTE');
  await expect(page.getByRole('region', { name: 'TV e casa conectada' })).toContainText('TV da Sala');

  // Ausentes começa recolhido; abre ao clicar.
  const fora = page.getByRole('region', { name: 'Ausentes e só no roteador' });
  await expect(fora.getByTestId('device-row')).toHaveCount(0);
  await fora.getByRole('button').first().click();
  await expect(fora.locator('[data-ip="192.168.50.40"]')).toContainText('AUSENTE');

  // Cartões: 7 de 8 online, com sparkline das 3 rodadas.
  const online = page.getByRole('article', { name: 'Aparelhos online' });
  await expect(online.getByTestId('card-value')).toHaveText('7 / 8');
  await expect(online.getByTestId('sparkline')).toBeVisible();

  // Log da sessão no rodapé: última rodada e a sondagem que veio depois.
  const log = page.getByTestId('session-log');
  await expect(log).toContainText('Log da sessão');
  await expect(log).toContainText('7 aparelhos responderam');
  await expect(log).toContainText('Banco: ');
  await expect(log).toContainText('Portas (');

  // Filtro e busca.
  await page.getByRole('button', { name: /^Offline/ }).click();
  await expect(page.getByTestId('device-row')).toHaveCount(1);
  await page.getByRole('button', { name: /^Todos/ }).click();
  await page.getByPlaceholder('Buscar nome, tipo, IP…').fill('impressora');
  await expect(page.getByTestId('device-row')).toHaveCount(1);
  await page.getByPlaceholder('Buscar nome, tipo, IP…').fill('');

  // Histórico do aparelho (duplo clique).
  await page.locator('[data-ip="192.168.50.20"]').dblclick();
  await page.getByRole('button', { name: 'Últimos 7 dias' }).click();
  await expect(page.getByTestId('history')).toContainText('Apareceu na rede pela primeira vez');

  // Botões da barra superior: eventos e Sobre.
  await page.getByTestId('topbar-eventos').click();
  await expect(page.getByTestId('events-panel')).toBeVisible();
  await page.getByTestId('events-panel').getByRole('button', { name: 'Últimos 7 dias →' }).click();
  await expect(page.getByTestId('events-panel')).toContainText('Apareceu na rede pela primeira vez');
  // Faixa de ajuda: abre pelo "?", explica os tipos presentes e fica lembrada.
  await page.getByTestId('events-help-button').click();
  await expect(page.getByTestId('events-help')).toContainText('O que fazer');
  await page.keyboard.press('Escape');
  await page.reload();
  await page.getByTestId('topbar-eventos').click();
  await expect(page.getByTestId('events-help')).toBeVisible();
  await page.getByTestId('events-help-button').click();
  await expect(page.getByTestId('events-help')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await page.getByTestId('topbar-sobre').click();
  await expect(page.getByTestId('about-rows')).toContainText('Versão do banco');
  await expect(page.getByTestId('about-trademark')).toContainText('marcas');
  await page.keyboard.press('Escape');

  // Interruptor de repetição: desliga, sobrevive ao recarregar e religa.
  const sw = page.getByTestId('auto-scan');
  await expect(sw).toHaveAttribute('aria-checked', 'true');
  await expect(sw).toBeEnabled();
  // O interruptor muda na hora (otimista); só recarrega depois que o PUT gravou.
  const saved = page.waitForResponse((r) => r.url().endsWith('/auto-scan') && r.request().method() === 'PUT');
  await sw.click();
  await expect(sw).toHaveAccessibleName('Repetição desligada');
  expect((await saved).ok()).toBe(true);
  await page.reload();
  // Enquanto carrega, o interruptor fica desativado com aria-checked "false"; o
  // nome "Repetição desligada" só aparece com o valor do servidor já lido.
  await expect(page.getByTestId('auto-scan')).toHaveAccessibleName('Repetição desligada');
  await expect(page.getByTestId('auto-scan')).toBeEnabled();
  await page.getByTestId('auto-scan').click();
  await expect(page.getByTestId('auto-scan')).toHaveAttribute('aria-checked', 'true');

  // Renomear a rede pelo seletor.
  await page.getByRole('button', { name: /^Rede: / }).click();
  await page.getByRole('menuitem', { name: 'Renomear esta rede…' }).click();
  await page.getByLabel('Nome da rede').fill('Casa Curitiba');
  await page.getByRole('dialog', { name: 'Renomear rede' }).getByRole('button', { name: 'Salvar' }).click();
  await expect(page.getByRole('button', { name: 'Rede: Casa Curitiba' })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('button', { name: 'Rede: Casa Curitiba' })).toBeVisible();

  // Fonte embutida (Ajustes > Fonte e tamanho): Atkinson grande, carregada do próprio servidor e gravada.
  await expect(page.getByTestId('topbar-fonte')).toHaveCount(0);
  await page.getByTestId('topbar-ajustes').click();
  await page.getByRole('tab', { name: 'Fonte e tamanho' }).click();
  await page.getByRole('radio', { name: /Atkinson Hyperlegible/ }).check();
  await page.getByRole('radio', { name: 'Grande' }).click();
  await page.getByRole('button', { name: 'Salvar' }).click();
  await expect(page.getByText('Fonte e tamanho salvos.')).toBeVisible();
  await expect.poll(() => page.evaluate(() => document.documentElement.style.zoom)).toBe('1.232');
  await page.reload();
  await expect.poll(() => page.evaluate(() => document.documentElement.style.fontFamily)).toContain('Atkinson Hyperlegible');
  expect(await page.evaluate(async () => (await document.fonts.load('15px "Atkinson Hyperlegible"')).length)).toBeGreaterThan(0);
  await page.getByTestId('topbar-ajustes').click();
  await page.getByRole('tab', { name: 'Fonte e tamanho' }).click();
  await page.getByRole('radio', { name: /Fonte do sistema/ }).check();
  await page.getByRole('radio', { name: 'Médio' }).click();
  await page.getByRole('button', { name: 'Salvar' }).click();
  await expect(page.getByText('Fonte e tamanho salvos.')).toBeVisible();
  if (process.env.E2E_SHOTS) await page.screenshot({ path: `${process.env.E2E_SHOTS}/ajustes-fonte.png` });
  await page.getByRole('button', { name: 'Fechar' }).click();
  // Ícone do app na aba do navegador.
  const icon = await page.request.get((await page.locator('link[rel=icon][type="image/png"]').getAttribute('href')) ?? '');
  expect(icon.headers()['content-type']).toBe('image/png');

  // PT/EN na hora e logout.
  await page.getByRole('button', { name: 'Idioma: Português' }).click();
  await expect(page.getByTestId('auto-scan')).toHaveAccessibleName('Repeat every 10 min');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  expect((await page.request.get('/api/me')).status()).toBe(401);
});
