import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('exportar e importar rede: o arquivo volta como um local novo com os mesmos aparelhos', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('device-row').first()).toBeVisible();

  const manage = async () => {
    await page.getByRole('button', { name: /^Rede: / }).click();
    await page.getByRole('menuitem', { name: 'Gerenciar locais…' }).click();
    return page.getByRole('dialog', { name: 'Gerenciar locais' });
  };
  const sites = await manage();
  await sites.getByRole('button', { name: 'Exportar rede…' }).click();
  const exp = page.getByRole('dialog', { name: 'Exportar rede' });
  const [download] = await Promise.all([page.waitForEvent('download'), exp.getByRole('button', { name: 'Baixar arquivo' }).click()]);
  expect(download.suggestedFilename()).toMatch(/^asm-rede-.+-\d{4}-\d{2}-\d{2}\.asmrede$/);

  await sites.getByRole('button', { name: 'Importar rede…' }).click();
  const imp = page.getByRole('dialog', { name: 'Importar rede' });
  await imp.getByLabel('Arquivo da rede').setInputFiles((await download.path())!);
  await imp.getByLabel('Nome do local (opcional)').fill('Rede importada E2E');
  await imp.getByRole('button', { name: 'Importar', exact: true }).click();
  await expect(imp.getByRole('alert')).toContainText('Esta rede já está neste servidor');
  await imp.getByRole('button', { name: 'Importar mesmo assim' }).click();

  await expect(sites.getByRole('status')).toContainText('Rede importada: ');
  await expect(sites.getByLabel('Rede', { exact: true })).toHaveValue('Rede importada E2E');
  await sites.getByRole('button', { name: 'Abrir' }).click();
  await expect(page.getByTestId('device-row').filter({ hasText: '192.168.50.30' })).toBeVisible();

  // Arquiva para não mudar o que os outros testes veem.
  const again = await manage();
  await again.getByRole('button', { name: 'Arquivar rede' }).click();
  await expect(again.getByRole('button', { name: 'Desarquivar' })).toBeVisible();
});
