import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

// A API da Anthropic do E2E é um servidor falso (e2e/fake-ai.mjs) que derruba
// o teste da chave: nada sai para a rede e o resultado é "Sem conexão para testar".
test('ajustes da IA: liga, guarda a chave cifrada e vê o consumo', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Ajustes: parâmetros, fonte e análise com Claude' }).click();
  await page.getByRole('tab', { name: 'Análise com Claude' }).click();
  await expect(page.getByRole('heading', { name: 'Análise de vulnerabilidade com Claude', level: 2 })).toBeVisible();
  const sw = page.getByRole('switch', { name: 'Ligar a análise com Claude' });
  await expect(sw).toHaveAttribute('aria-checked', 'false');
  await sw.click();
  await expect(sw).toHaveAttribute('aria-checked', 'true');

  await page.getByLabel('Chave da API').fill('sk-ant-api03-e2e-0000000000001234');
  await page.getByRole('button', { name: 'Guardar chave' }).click();
  await expect(page.getByTestId('ai-key-status')).toContainText('Guardada no servidor, cifrada: sk-ant-…1234');
  await page.getByRole('button', { name: 'Testar chave' }).click();
  await expect(page.getByTestId('ai-key-test')).toHaveText('Sem conexão para testar');
  await page.getByRole('button', { name: 'Fechar' }).click();

  await page.getByRole('button', { name: 'Consumo API', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Consumo da API', level: 2 })).toBeVisible();
  await expect(page.getByTestId('usage-tiles')).toContainText('US$ 0,00');
});
