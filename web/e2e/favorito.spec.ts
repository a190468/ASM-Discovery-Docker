import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS; // pasta para prints (opcional)

test.use({ deviceScaleFactor: shots ? 2 : 1 });

test('a estrela marca o favorito, sobrevive ao recarregar e não seleciona a linha', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  const row = page.locator('[data-ip="192.168.50.10"]');
  const star = row.getByRole('button', { name: /^Favorito/ });
  await expect(star).toHaveAttribute('aria-pressed', 'false');
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && r.url().includes('/api/devices/'));
  await star.click();
  expect((await saved).ok()).toBe(true);
  await expect(star).toHaveAttribute('aria-pressed', 'true');
  await expect(row).toHaveAttribute('aria-selected', 'false');

  await page.reload();
  await expect(star).toHaveAttribute('aria-pressed', 'true');
  if (shots) await page.screenshot({ path: `${shots}/favorito.png` });

  await star.click();
  await expect(star).toHaveAttribute('aria-pressed', 'false');
});
