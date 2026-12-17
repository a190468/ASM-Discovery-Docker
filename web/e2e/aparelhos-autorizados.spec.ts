import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('aprova a lista da rede em Aparelhos autorizados', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Aparelhos autorizados' }).click();
  await expect(page.getByText('A lista desta rede ainda não foi aprovada')).toBeVisible();
  await page.getByRole('button', { name: 'Aprovar todos os atuais…' }).click();
  const dlg = page.getByRole('dialog');
  await dlg.getByLabel('Aprovado por (cliente)').fill('Cliente E2E');
  await dlg.getByRole('button', { name: 'Aprovar' }).click();

  await expect(page.getByText(/aprovado em .* por Cliente E2E/)).toBeVisible();
  // 8 aparelhos no banco de demonstração, menos o próprio agente.
  await expect(page.getByRole('article', { name: 'AUTORIZADOS' })).toContainText('7');
  await page.getByRole('button', { name: /TODOS OS AUTORIZADOS/ }).click();
  await expect(page.getByRole('list', { name: 'Autorizados' })).toContainText('Roteador Sala');
});
