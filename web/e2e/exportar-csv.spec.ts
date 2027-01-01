import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('exportar CSV: baixa todos os aparelhos no formato do Excel em português', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  const rows = page.getByTestId('device-row');
  await expect(rows.first()).toBeVisible();

  await page.getByRole('button', { name: 'Exportar CSV', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Exportar CSV' });
  await expect(dialog).toContainText('todos os aparelhos desta rede');
  await expect(dialog.getByLabel(/Excel em português/)).toBeChecked();

  const [download] = await Promise.all([page.waitForEvent('download'), dialog.getByRole('button', { name: 'Baixar CSV' }).click()]);
  expect(download.suggestedFilename()).toMatch(/^asm-inventario-.+-\d{4}-\d{2}-\d{2}\.csv$/);
  const text = await readFile((await download.path())!, 'utf8');
  expect(text.charCodeAt(0)).toBe(0xfeff);
  const lines = text.slice(1).trimEnd().split('\r\n');
  expect(lines[0]).toBe(
    '"Estado";"Nome";"Tipo";"IP";"MAC";"Portas abertas";"Fabricante (OUI)";"Cômodo";"Responsável";"Compra";"Notas";"Última vez";"Fontes";"DHCP";"Evidências e detalhes";"Criticidade se parar";"O que para";"Criticidade se os dados vazarem";"Que dados"',
  );
  // Um aparelho por linha, mesmo os que a lista recolhe (Ausentes).
  expect(lines.length).toBeGreaterThan(1);
  expect(text).toContain('"192.168.50.1"');
  await expect(dialog).toBeHidden();

  // Histórico do aparelho: CSV com vírgula, e a escolha fica lembrada.
  await rows.first().dblclick();
  await page.getByRole('button', { name: 'Últimos 7 dias' }).click();
  await page.getByRole('button', { name: 'Exportar CSV...' }).click();
  const hist = page.getByRole('dialog', { name: 'Exportar histórico em CSV' });
  await hist.getByLabel(/Outro programa/).check();
  const [d2] = await Promise.all([page.waitForEvent('download'), hist.getByRole('button', { name: 'Baixar CSV' }).click()]);
  const h = await readFile((await d2.path())!, 'utf8');
  expect(h.slice(1).split('\r\n')[0]).toBe('"Data e hora","Evento","Detalhe"');
});
