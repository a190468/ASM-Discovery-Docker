import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS;

// Roda depois de analisar-aparelho (MacBook com CVE-2024-0001) e de firmware
// (roteador com CVE-2024-4242). Registros CVE, KEV e EPSS são o servidor falso.
test('prioridades: confirma o que sai, ordena a fila e marca o aparelho na lista', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.getByRole('button', { name: /^Prioridades/ }).click();

  const view = page.getByTestId('priorities');
  await expect(view).toContainText('Faltam dados públicos de algumas falhas');
  await expect(view.getByTestId('priority-item').filter({ hasText: 'CVE-2024-0001' })).toHaveCount(1);

  // Perguntar antes de sair: só o código das falhas.
  await view.getByRole('button', { name: 'Atualizar dados das falhas' }).click();
  const dlg = page.getByTestId('priorities-confirm');
  await expect(dlg).toContainText('CVE-2024-0001');
  await expect(dlg).not.toContainText('192.168.50');
  await expect(dlg).toContainText('Nada é enviado');
  if (shots) await page.screenshot({ path: `${shots}/prioridades-confirmar.png` });
  await dlg.getByRole('button', { name: 'Buscar' }).click();
  await expect(view.getByRole('button', { name: 'Dados em dia' })).toBeVisible({ timeout: 30_000 });

  // Sem a resposta de importância a regra conta como média e avisa.
  const mac = view.getByTestId('priority-item').filter({ hasText: 'CVE-2024-0001' });
  await expect(mac).toContainText('já está sendo usada em ataques');
  await expect(mac).toContainText('Corrigir em breve');
  await mac.getByRole('button').first().click();
  const detail = mac.getByTestId('priority-detail');
  await expect(detail).toContainText('avaliação da CISA');
  await expect(detail).toContainText('62%');
  await expect(detail).toContainText('o item sobe para "Corrigir agora"');
  if (shots) await page.screenshot({ path: `${shots}/prioridades-detalhe.png` });

  // O roteador ficaria em "Manutenção normal" na tabela da CISA; a regra sobe.
  const router = view.getByTestId('priority-item').filter({ hasText: 'CVE-2024-4242' });
  await expect(router).toContainText('Corrigir em breve');
  await router.getByRole('button').first().click();
  await expect(router.getByTestId('priority-detail')).toContainText('Pela tabela da CISA seria "Manutenção normal"');
  if (shots) await page.screenshot({ path: `${shots}/prioridades-subiu.png` });
  await mac.getByRole('button').first().click();

  // Informar que a empresa para sem ele muda a posição.
  await detail.getByRole('button', { name: 'Abrir aparelho e informar a importância' }).click();
  await page.getByTestId('device-summary').getByRole('button', { name: 'Editar informações' }).click();
  const edit = page.getByRole('dialog', { name: 'Editar aparelho' });
  await edit.getByRole('group', { name: /parar/ }).getByRole('radio', { name: /^Alta/ }).check();
  await edit.getByLabel('O que para?').fill('a emissão de notas');
  await edit.getByRole('button', { name: 'Salvar' }).click();
  await expect(edit).toBeHidden();

  await page.getByRole('button', { name: /^Prioridades/ }).click();
  const first = view.getByTestId('priority-item').first();
  await expect(first).toContainText('CVE-2024-0001');
  await expect(first).toContainText('Corrigir agora');
  await expect(first).toContainText('a emissão de notas');
  if (shots) await page.screenshot({ path: `${shots}/prioridades-fila.png` });

  await page.getByRole('button', { name: /^Aparelhos \d/ }).click();
  const row = page.locator('[data-ip="192.168.50.12"]');
  await expect(row).toContainText('Corrigir agora');
  await expect(row).toContainText('Impacto alto');
  if (shots) await page.screenshot({ path: `${shots}/prioridades-lista.png` });
});
