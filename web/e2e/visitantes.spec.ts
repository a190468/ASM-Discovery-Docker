import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('rede de visitantes: interface pronta, último teste isolado, matriz e ajuda', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Rede de visitantes', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Rede de visitantes', level: 2 })).toBeVisible();
  // Banco de demonstração: agente com wlan1 em 192.168.60.0/24 e um teste anterior sem vazamento.
  await expect(page.getByTestId('guest-state')).toHaveAttribute('data-state', 'other');
  await expect(page.getByTestId('guest-verdict')).toHaveAttribute('data-result', 'isolated');
  await expect(page.getByTestId('guest-result')).toContainText('Casa_Visitas');

  await page.getByRole('button', { name: 'Ver detalhes' }).click();
  await expect(page.getByTestId('guest-matrix')).toContainText('Roteador principal');

  const helpButton = page.getByTestId('guest-help-button');
  if ((await helpButton.getAttribute('aria-pressed')) !== 'true') await helpButton.click();
  await expect(page.getByTestId('guest-help')).toBeVisible();
});
