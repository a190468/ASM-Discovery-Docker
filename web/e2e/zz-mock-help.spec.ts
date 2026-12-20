import { test } from '@playwright/test';
test.use({ deviceScaleFactor: 2, viewport: { width: 1280, height: 900 } });
const shots = '/tmp/shots';
for (const v of ['a', 'b', 'c']) {
  test(`mock ${v}`, async ({ page }) => {
    await page.goto('/');
    await page.evaluate((x) => localStorage.setItem('mockHelp', x), v);
    await page.getByLabel('Usuário').fill('admin');
    await page.getByLabel('Senha').fill('senha-e2e-123');
    await page.getByRole('button', { name: 'Entrar' }).click();
    await page.locator('[data-ip="192.168.50.12"]').click();
    await page.getByRole('button', { name: 'Sondar portas', exact: true }).click();
    const dlg = page.getByRole('dialog', { name: 'Sondar portas' });
    if (v === 'a') {
      await dlg.getByLabel(/^Padrão/).check();
      await dlg.getByRole('button', { name: /Quais portas o modo Padrão/ }).click();
      await page.getByRole('dialog', { name: /Portas do modo/ }).evaluate((el) => el.scrollIntoView({ block: 'end' }));
    } else if (v === 'b') {
      await dlg.getByLabel(/^Padrão/).check();
      await dlg.getByRole('button', { name: 'Quais portas?' }).click();
      await dlg.getByTestId('probe-ports-panel').scrollIntoViewIfNeeded();
    } else {
      await dlg.getByLabel(/^Padrão/).check();
      await dlg.getByRole('button', { name: 'Ver todas as portas' }).click();
      await page.getByPlaceholder(/Buscar porta/).fill('câmera');
    }
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${shots}/opcao-${v}.png` });
  });
}
