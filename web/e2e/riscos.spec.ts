import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('mostra os achados do Centro de Riscos e pergunta antes de consultar a internet', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Riscos da rede' }).click();
  await expect(page.getByRole('heading', { name: 'Riscos da rede', level: 2 })).toBeVisible();
  await expect(page.getByTestId('risks-last')).toContainText('Última verificação:');
  // Banco de demonstração: SNMP public e painel HTTP na impressora, UPnP IGD no roteador (3 médios) e a regra UPnP do DVR (alto).
  await expect(page.getByRole('article', { name: 'MÉDIOS' })).toContainText('3');
  await expect(page.getByTestId('inet-state')).toHaveText('não consultada');

  await page.getByText('SNMP aceita a comunidade "public"').click();
  const det = page.getByTestId('finding-detail');
  await expect(det).toContainText('O que fazer');
  await expect(det).toContainText('Brother NC-8300w');

  await page.getByRole('button', { name: 'Verificar agora' }).click();
  const dlg = page.getByRole('dialog');
  await expect(dlg).toContainText('Shodan InternetDB');
  await dlg.getByRole('button', { name: 'Agora não' }).click();
  await expect(page.getByRole('checkbox', { name: 'Consultar a exposição na internet' })).not.toBeChecked();
});
