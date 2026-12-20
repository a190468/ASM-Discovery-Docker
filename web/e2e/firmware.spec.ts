import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS;

// NVD e catálogo KEV são o servidor falso do E2E (e2e/fake-ai.mjs): nada sai para a rede.
test('firmware do roteador: digita a versão, confirma o que sai e cruza com CVE e KEV', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.getByRole('button', { name: 'Roteador', exact: true }).click();

  const tile = page.getByTestId('tile-router_firmware');
  await expect(tile).toContainText('Ubiquiti UniFi Dream Router UDR');
  await tile.click();
  const panel = page.getByTestId('firmware-panel');
  await panel.getByTestId('firmware-version').fill('2.0.0');
  await panel.getByRole('button', { name: 'Procurar falhas conhecidas' }).click();

  // Perguntar antes de sair: só o nome do modelo vai para o NVD.
  const dlg = page.getByTestId('firmware-confirm');
  await expect(dlg.getByTestId('firmware-confirm-query')).toHaveText(['"unifi dream router"', '"udr"']);
  await expect(dlg).toContainText('services.nvd.nist.gov');
  await expect(dlg).toContainText('Nada é enviado');
  if (shots) await page.screenshot({ path: `${shots}/firmware-confirmar.png` });
  await dlg.getByTestId('firmware-confirm-go').click();

  await expect(tile).toContainText('Falha usada por atacantes', { timeout: 30_000 });
  const res = panel.getByTestId('firmware-result');
  await expect(res).toContainText('atacantes já usam de verdade');
  const first = panel.getByTestId('firmware-cve').first();
  await expect(first).toContainText('CVE-2024-4242');
  await expect(first).toContainText('KEV');
  await expect(first).toContainText('Afeta a sua versão (< 3.0.0)');
  await expect(panel.getByTestId('firmware-cve').nth(1)).toContainText('Não afeta a sua versão (≥ 1.5.0)');
  if (shots) await panel.screenshot({ path: `${shots}/firmware-resultado.png` });

  // O achado vai para Riscos da rede.
  await page.getByRole('button', { name: 'Riscos da rede', exact: true }).click();
  await expect(page.getByText('Firmware do roteador com falha usada por atacantes (KEV)').first()).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/firmware-riscos.png` });

  // Limpa a versão para não afetar os outros testes.
  await page.getByRole('button', { name: 'Roteador', exact: true }).click();
  await page.getByTestId('tile-router_firmware').click();
  await page.getByTestId('firmware-version').fill('');
  await page.getByRole('button', { name: 'Salvar' }).click();
});
