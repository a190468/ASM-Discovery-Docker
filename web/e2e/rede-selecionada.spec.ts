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
  await page.getByRole('menuitem', { name: 'Gerenciar locais…' }).click();
  const sites = page.getByRole('dialog', { name: 'Gerenciar locais' });
  await sites.getByRole('button', { name: '+ Nova rede' }).click();
  await sites.getByLabel('Nome da rede nova').fill(nova);
  await sites.getByRole('button', { name: 'Criar', exact: true }).click();
  await expect(sites.getByLabel('Rede', { exact: true })).toHaveValue(nova);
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
  await page.getByRole('menuitem', { name: 'Gerenciar locais…' }).click();
  await sites.getByRole('option', { name: new RegExp(nova) }).click();
  await sites.getByRole('button', { name: 'Arquivar rede' }).click();
  await expect(sites.getByRole('button', { name: 'Desarquivar' })).toBeVisible();
});
