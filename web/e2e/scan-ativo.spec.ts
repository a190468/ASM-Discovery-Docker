import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS_DIR;

test.use({ deviceScaleFactor: shots ? 2 : 1 });

// O E2E não tem agente conectado: a janela mostra a confirmação com os 6 cartões,
// explica que falta o agente e não deixa executar. O laço com o Claude e o envio
// ao agente são testados em Go (ai/active_test.go e control/active_test.go).
test('scan ativo: confirmação explica e bloqueia sem agente', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.locator('[data-ip="192.168.50.12"]')).toBeVisible();

  // Sem aparelho selecionado: aviso pedindo para escolher um.
  await page.getByRole('button', { name: /^Scan ativo/ }).click();
  await expect(page.getByText('Selecione um aparelho na lista e clique em Scan ativo de novo.')).toBeVisible();

  await page.locator('[data-ip="192.168.50.12"]').click();
  await page.getByRole('button', { name: /^Scan ativo/ }).click();
  const dlg = page.getByRole('dialog', { name: 'Scan ativo' });
  await expect(dlg.getByText('Só em aparelhos seus')).toBeVisible();
  await expect(dlg.getByText(/Nenhum agente conectado cobre este aparelho/)).toBeVisible();
  await expect(dlg.getByRole('checkbox')).toBeDisabled();
  await expect(dlg.getByRole('button', { name: 'Entendi, executar' })).toBeDisabled();
  if (shots) await page.screenshot({ path: `${shots}/scan-ativo-confirmacao.png` });
  await dlg.getByRole('button', { name: 'Cancelar' }).click();
  await expect(dlg).toBeHidden();
});
