import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS; // pasta para prints (opcional)

test('duplo clique abre o histórico com a ficha; Editar grava e campo vazio volta ao detectado', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.locator('[data-ip="192.168.50.10"]').dblclick();
  const card = page.getByTestId('device-summary');
  await expect(card).toContainText('192.168.50.10');
  await expect(card).toContainText('MAC privado');
  if (shots) await page.screenshot({ path: `${shots}/historico-ficha.png` });

  await card.getByRole('button', { name: 'Editar informações' }).click();
  const dlg = page.getByRole('dialog', { name: 'Editar aparelho' });
  await dlg.getByLabel('Nome').fill('Celular da Ana');
  await dlg.getByLabel('Cômodo').fill('Quarto');
  await dlg.getByLabel('Responsável').fill('Ana');
  await dlg.getByLabel('Compra').fill('05/2024');
  await dlg.getByLabel('Notas').fill('Trocou de aparelho em dez/2026.');
  const stop = dlg.getByRole('group', { name: /parar/ });
  const leak = dlg.getByRole('group', { name: /vazarem/ });
  await expect(stop.getByRole('radio', { name: /^Não informada/ })).toBeChecked();
  await stop.getByRole('radio', { name: /^Baixa/ }).check();
  await dlg.getByLabel('O que para?').fill('os recados');
  await leak.getByRole('radio', { name: /^Alta/ }).check();
  await dlg.getByLabel('Que dados?').fill('contatos dos clientes');
  if (shots) await page.screenshot({ path: `${shots}/editar.png` });
  await dlg.getByRole('button', { name: 'Salvar' }).click();
  await expect(dlg).toBeHidden();
  await expect(card).toContainText('Celular da Ana');
  await expect(card).toContainText('05/2024');
  await expect(card).toContainText('Trocou de aparelho em dez/2026.');
  await expect(page.getByTestId('criticality')).toContainText('Se os dados vazaremAlta');
  await expect(page.getByTestId('criticality')).toContainText('contatos dos clientes');
  if (shots) await page.screenshot({ path: `${shots}/historico-editado.png` });
  await page.getByRole('button', { name: /^Aparelhos \d/ }).click();
  await expect(page.locator('[data-ip="192.168.50.10"]')).toContainText('CRITICIDADE ALTA');
  if (shots) await page.screenshot({ path: `${shots}/lista.png` });
  await page.locator('[data-ip="192.168.50.10"]').dblclick();

  // Desfaz: campos vazios voltam ao que a varredura detectou.
  await card.getByRole('button', { name: 'Editar informações' }).click();
  for (const f of ['Nome', 'Cômodo', 'Responsável', 'Compra', 'Notas']) await dlg.getByLabel(f).fill('');
  await stop.getByRole('radio', { name: /^Não informada/ }).check();
  await leak.getByRole('radio', { name: /^Não informada/ }).check();
  await dlg.getByRole('button', { name: 'Salvar' }).click();
  await expect(dlg).toBeHidden();
  await expect(card).not.toContainText('Celular da Ana');
  await expect(page.getByTestId('criticality')).not.toContainText('contatos');
});
