import { expect, test, type Page } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

/** O foco está dentro da janela de cima? */
const inside = (page: Page) =>
  page.evaluate(() => {
    const all = document.querySelectorAll('[role=dialog][aria-modal=true]');
    return !!all[all.length - 1]?.contains(document.activeElement);
  });

async function tabStays(page: Page, key: 'Tab' | 'Shift+Tab', times: number) {
  for (let i = 0; i < times; i++) {
    await page.keyboard.press(key);
    expect(await inside(page), `${key} ${i + 1}`).toBe(true);
  }
}

test('Tab não sai da janela aberta, e o foco volta ao botão ao fechar', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('device-row').first()).toBeVisible();

  // O grupo de opções fica no fim ou no começo da ordem do Tab, conforme a janela.
  for (const name of ['Exportar CSV', 'Atualizar fabricantes']) {
    const opener = page.getByRole('button', { name, exact: true });
    await opener.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('dialog')).toBeVisible();
    expect(await inside(page)).toBe(true);
    await tabStays(page, 'Tab', 12);
    await tabStays(page, 'Shift+Tab', 12);
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toBeHidden();
    await expect(opener).toBeFocused();
  }
});
