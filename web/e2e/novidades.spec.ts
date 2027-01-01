import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
/** Pasta para os prints do PR; sem ela, o teste só confere. */
const shots = process.env.E2E_SHOTS;

test.use({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: shots ? 2 : 1 });

test('Novidades abre pela barra superior e mostra cada versão', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('device-row').first()).toBeVisible();

  await page.getByTestId('topbar-novidades').click();
  const dialog = page.getByRole('dialog', { name: 'Novidades' });
  await expect(dialog.getByTestId('whatsnew-detail')).toContainText('Versão atual');
  if (shots) await page.screenshot({ path: `${shots}/1-novidades.png` });

  await dialog.getByRole('button', { name: /Guia do técnico/ }).click();
  await expect(dialog.getByTestId('whatsnew-detail')).toContainText('Seis etapas');
  if (shots) await dialog.screenshot({ path: `${shots}/2-versao-anterior.png` });

  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId('topbar-novidades')).toBeFocused();
});
