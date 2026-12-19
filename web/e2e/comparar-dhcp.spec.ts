import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

// Tabela como a de "aparelhos conectados" de um roteador doméstico: cabeçalho,
// tabulações e um aparelho (192.168.50.99) que a varredura nunca viu.
const lista = [
  'Nome\tEndereço IP\tEndereço MAC\tTempo',
  'UDR\t192.168.50.1\tF0-9F-C2-11-22-33\t-',
  'iPhone\t192.168.50.10\t3A:1F:9E:44:55:66\t2h',
  'MacBook\t192.168.50.12\ta4:83:e7:10:20:30\t5h',
  'Chromecast\t192.168.50.20\t54:60:09:AA:BB:CC\t1d',
  'Impressora\t192.168.50.30\t00:1b:a9:de:ad:01\t3d',
  'Echo\t192.168.50.40\t6c:56:97:40:40:40\t3d',
  'desconhecido\t192.168.50.99\t02:11:22:33:44:99\t10m',
].join('\n');

test('comparar com DHCP: cola a lista do roteador e vê a cobertura e o que faltou', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Comparar com DHCP', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Comparar com a lista do roteador', level: 2 })).toBeVisible();

  await page.getByRole('button', { name: 'Colar a lista' }).click();
  await page.getByTestId('dhcp-paste').fill(lista);
  await page.getByRole('button', { name: 'Comparar', exact: true }).click();

  // 7 na lista: 5 online, o Echo ausente e 1 nunca visto.
  const cov = page.getByTestId('dhcp-coverage');
  await expect(cov).toContainText('5 de 7');
  await expect(cov).toHaveAttribute('data-ok', 'false');
  await expect(page.getByTestId('dhcp-group-dhcp')).toContainText('192.168.50.99');
  await expect(page.getByTestId('dhcp-group-absent')).toContainText('192.168.50.40');
});
