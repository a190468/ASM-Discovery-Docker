import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('atualizar fabricantes: mostra de onde baixa e importa um arquivo da IEEE', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('device-row').first()).toBeVisible();

  await page.getByRole('button', { name: 'Atualizar fabricantes', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Atualizar fabricantes' });
  await expect(dialog.getByTestId('vendors-current')).toContainText('veio junto com esta versão do ASM');
  // Antes de baixar, a janela diz de onde (pedido do André).
  for (const url of [
    'https://standards-oui.ieee.org/oui/oui.csv',
    'https://standards-oui.ieee.org/oui28/mam.csv',
    'https://standards-oui.ieee.org/oui36/oui36.csv',
    'raw.githubusercontent.com/a190468/ASM-Discovery-Docker',
  ]) {
    await expect(dialog).toContainText(url);
  }
  await expect(dialog.getByRole('button', { name: 'Baixar agora' })).toBeEnabled();

  // Automático a cada 15 dias: vem ligado e mostra a próxima data; desligar e religar.
  const auto = dialog.getByRole('switch', { name: /Atualizar automaticamente a cada 15 dias/ });
  await expect(auto).toHaveAttribute('aria-checked', 'true');
  await expect(dialog.getByTestId('vendors-next')).toContainText('Próxima atualização automática');
  await auto.click();
  await expect(auto).toHaveAttribute('aria-checked', 'false');
  await expect(dialog.getByTestId('vendors-auto')).toContainText('Desligado por admin');
  await auto.click();
  await expect(auto).toHaveAttribute('aria-checked', 'true');

  // Importar um mam.csv (só uma faixa): é somado à lista em uso.
  await dialog.getByTestId('vendors-file').setInputFiles({
    name: 'mam.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from('Registry,Assignment,Organization Name,Organization Address\r\nMA-M,0CBBCCD,Fabricante de Teste,Rua\r\n'),
  });
  const result = dialog.getByTestId('vendors-result');
  await expect(result).toContainText('Pronto. Lista nova com');
  await expect(result).toContainText('somado à lista');
  await expect(dialog.getByTestId('vendors-current')).toContainText('importada de arquivo, por admin');
});
