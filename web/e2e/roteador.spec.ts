import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('mostra as caixas do roteador, a ajuda e a conferência manual', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Roteador', exact: true }).click();
  await expect(page.getByRole('heading', { name: /^Roteador · Roteador Sala/, level: 2 })).toBeVisible();
  await expect(page.getByTestId('router-sub')).toContainText('192.168.50.1 · verificado');
  // Banco de demonstração: uma regra UPnP para o DVR, UPnP ligado, DNS do roteador e do Google.
  await expect(page.getByTestId('tile-upnp_map')).toContainText('1 para a internet');
  await expect(page.getByTestId('tile-upnp_igd')).toContainText('Ligado');
  await expect(page.getByTestId('tile-dns_unknown')).toContainText('Conhecido');
  await expect(page.getByTestId('tile-router_firmware')).toContainText('Ubiquiti UniFi Dream Router UDR');

  await page.getByTestId('tile-upnp_map').click();
  const det = page.getByTestId('tile-detail');
  await expect(det).toContainText('37777/TCP → 192.168.50.77:37777');
  await expect(det).toContainText('O que fazer');

  // A faixa de ajuda fica salva por usuário: só abre se estiver fechada.
  const helpButton = page.getByTestId('router-help-button');
  if ((await helpButton.getAttribute('aria-pressed')) !== 'true') await helpButton.click();
  await expect(page.getByTestId('router-help')).toContainText('precisa agir');

  const wps = page.getByRole('checkbox', { name: /WPS desligado/ });
  await wps.click();
  await expect(wps).toBeChecked();
  await expect(page.getByText(/conferido em/)).toBeVisible();
});
