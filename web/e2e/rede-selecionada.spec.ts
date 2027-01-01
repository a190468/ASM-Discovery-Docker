import { expect, test, type Page } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

async function login(page: Page) {
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByRole('button', { name: /^Rede: / })).toBeVisible();
}

test('a rede escolhida continua aberta depois de recarregar e de entrar de novo', async ({ page }) => {
  await page.goto('/');
  await login(page);
  const seletor = page.getByRole('button', { name: /^Rede: / });
  const original = (await seletor.getAttribute('aria-label'))!.replace('Rede: ', '');

  // O nome começa com "0" para vir antes na ordem alfabética: sem a escolha
  // gravada, seria esta a rede aberta ao recarregar.
  const nova = '0 Rede nova E2E';
  await seletor.click();
  await page.getByRole('menuitem', { name: 'Gerenciar redes…' }).click();
  const sites = page.getByRole('dialog', { name: 'Redes' });
  await sites.getByRole('button', { name: '+ Nova rede' }).click();
  await sites.getByLabel('Nome da rede nova').fill(nova);
  await sites.getByRole('button', { name: 'Criar', exact: true }).click();
  await expect(sites.getByRole('heading', { name: nova })).toBeVisible();
  await sites.getByRole('button', { name: 'Abrir' }).click();
  await expect(seletor).toHaveAccessibleName(`Rede: ${nova}`);

  // Volta para a rede de antes pelo seletor.
  const gravou = page.waitForResponse((r) => r.url().endsWith('/api/me/prefs') && r.request().method() === 'PUT');
  await seletor.click();
  await page.getByRole('menuitemradio', { name: original }).click();
  await expect(seletor).toHaveAccessibleName(`Rede: ${original}`);
  expect((await gravou).status()).toBe(204);

  await page.reload();
  await expect(seletor).toHaveAccessibleName(`Rede: ${original}`);

  await page.context().clearCookies();
  await page.reload();
  await login(page);
  await expect(seletor).toHaveAccessibleName(`Rede: ${original}`);

  // Arquiva a rede nova para não mudar o que os outros testes veem.
  await seletor.click();
  await page.getByRole('menuitem', { name: 'Gerenciar redes…' }).click();
  await sites.getByRole('option', { name: new RegExp(nova) }).click();
  await sites.getByRole('button', { name: 'Mais', exact: true }).click();
  await sites.getByRole('menuitem', { name: 'Arquivar' }).click();
  await expect(sites.getByRole('option', { name: new RegExp(nova) })).toContainText('arquivada');
});

test('ao entrar com outra rede aberta, pergunta se quer ir para a rede do agente', async ({ page }) => {
  await page.goto('/');
  await login(page);
  const seletor = page.getByRole('button', { name: /^Rede: / });
  const original = (await seletor.getAttribute('aria-label'))!.replace('Rede: ', '');
  const id = await page.evaluate(async () => {
    const r = await fetch('/api/sites', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Rede do agente E2E' }) });
    return ((await r.json()) as { id: string }).id;
  });
  // O servidor do E2E não tem agente: a resposta de /api/sites diz onde ele estaria.
  await page.route('**/api/sites', async (route) => {
    const res = await route.fetch();
    const body = (await res.json()) as { sites: { id: string; agent_here?: boolean }[] };
    for (const s of body.sites) s.agent_here = s.id === id;
    await route.fulfill({ response: res, json: body });
  });

  await page.reload();
  const ask = page.getByRole('dialog', { name: 'Mudar de rede?' });
  await expect(ask).toContainText('Rede do agente E2E');
  if (process.env.E2E_SHOTS) await page.screenshot({ path: `${process.env.E2E_SHOTS}/mudar-de-rede.png` });
  await ask.getByRole('button', { name: 'Continuar nesta' }).click();
  await page.reload();
  await expect(page.getByTestId('device-row').first()).toBeVisible();
  await expect(ask).toBeHidden();

  await page.context().clearCookies();
  await page.reload();
  await login(page);
  await ask.getByRole('button', { name: 'Mudar de rede' }).click();
  await expect(seletor).toHaveAccessibleName('Rede: Rede do agente E2E');
  // Sem agente de verdade no E2E, a rede fica só para consulta.
  await expect(page.getByText('Rede só para consulta')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Só consulta' })).toBeDisabled();
  if (process.env.E2E_SHOTS) await page.screenshot({ path: `${process.env.E2E_SHOTS}/so-consulta.png` });

  // Volta e arquiva, para não mudar o que os outros testes veem.
  await seletor.click();
  await page.getByRole('menuitemradio', { name: original }).click();
  const status = await page.evaluate(
    async (net) =>
      (await fetch(`/api/sites/${net}/archived`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: '{"archived":true}' })).status,
    id,
  );
  expect(status).toBeLessThan(300);
});
