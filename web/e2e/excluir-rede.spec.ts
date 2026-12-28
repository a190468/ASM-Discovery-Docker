import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS_DIR;

test('excluir rede: apaga só a cópia importada e a rede principal fica igual', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('device-row').first()).toBeVisible();
  const before = await page.getByTestId('device-row').count();

  await page.getByRole('button', { name: /^Rede: / }).click();
  await page.getByRole('menuitem', { name: 'Gerenciar locais…' }).click();
  const sites = page.getByRole('dialog', { name: 'Gerenciar locais' });

  // A rede da instalação não sai.
  await sites.getByRole('button', { name: 'Excluir rede…' }).click();
  const del = page.getByRole('dialog', { name: 'Excluir rede' });
  await expect(del).toContainText('Esta é a rede principal');
  if (shots) await page.screenshot({ path: `${shots}/3-rede-principal.png` });
  await del.getByRole('button', { name: 'Entendi' }).click();

  await sites.getByRole('button', { name: 'Exportar rede…' }).click();
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Baixar arquivo' }).click()]);
  await sites.getByRole('button', { name: 'Importar rede…' }).click();
  const imp = page.getByRole('dialog', { name: 'Importar rede' });
  await imp.getByLabel('Arquivo da rede').setInputFiles((await download.path())!);
  await imp.getByLabel('Nome do local (opcional)').fill('Cópia para excluir');
  await imp.getByRole('button', { name: 'Importar', exact: true }).click();
  await imp.getByRole('button', { name: 'Importar mesmo assim' }).click();
  await expect(sites.getByLabel('Rede', { exact: true })).toHaveValue('Cópia para excluir');
  if (shots) await page.screenshot({ path: `${shots}/1-botao.png` });

  await sites.getByRole('button', { name: 'Excluir rede…' }).click();
  await expect(del).toContainText('Não dá para desfazer');
  const go = del.getByRole('button', { name: 'Excluir para sempre' });
  await expect(go).toBeDisabled();
  await del.getByLabel(/Para confirmar, digite o nome da rede/).fill('Cópia para excluir');
  if (shots) await page.screenshot({ path: `${shots}/2-confirmar.png` });
  await go.click();

  await expect(sites.getByRole('status')).toContainText('Rede excluída: Cópia para excluir');
  await expect(sites.getByRole('option', { name: /Cópia para excluir/ })).toHaveCount(0);
  await sites.getByRole('button', { name: 'Fechar' }).click();
  await expect(page.getByTestId('device-row')).toHaveCount(before);
});
