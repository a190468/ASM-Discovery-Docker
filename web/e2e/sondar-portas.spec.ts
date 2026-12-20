import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS_DIR;

// Prints para revisão saem em 2x.
test.use({ deviceScaleFactor: shots ? 2 : 1 });

// O E2E não tem agente conectado: a janela explica, deixa escolher e o pedido
// volta "nenhum agente" (o envio ao agente é testado em Go, control_test.go).
test('sondar portas: janela explica, escolhe todos ou o selecionado e pede ao servidor', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.locator('[data-ip="192.168.50.12"]')).toBeVisible();

  await page.locator('[data-ip="192.168.50.12"]').click();
  await page.getByRole('button', { name: 'Sondar portas', exact: true }).click();
  const dlg = page.getByRole('dialog', { name: 'Sondar portas' });
  await expect(dlg.getByText(/não manda senha nem muda nada no aparelho/)).toBeVisible();
  await expect(dlg.getByText(/^Todos os aparelhos online \(\d+\)$/)).toBeVisible();
  const one = dlg.getByLabel(/Só o selecionado: MacBook-Pro/);
  await expect(one).toBeEnabled();
  await one.check();
  if (shots) await page.screenshot({ path: `${shots}/sondar-janela.png` });

  // Modos: Rápido por padrão; Profundo em todos os aparelhos avisa.
  await expect(dlg.getByLabel(/^Rápido/)).toBeChecked();
  await dlg.getByLabel(/^Padrão/).check();
  await expect(dlg.getByText(/câmeras e DVRs/)).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/sondar-modo-padrao.png` });
  await dlg.getByLabel(/^Todos os aparelhos online/).check();
  await dlg.getByLabel(/^Profundo/).check();
  await expect(dlg.getByRole('note')).toContainText('até 15 minutos');
  if (shots) await page.screenshot({ path: `${shots}/sondar-modo-profundo-todos.png` });
  await one.check();
  await expect(dlg.getByRole('note')).toBeHidden();

  // "?" abre a lista de portas de cada modo, com busca; Esc fecha só ela.
  await dlg.getByRole('button', { name: 'Ver as portas de cada modo' }).click();
  const ports = page.getByRole('dialog', { name: 'Portas de cada modo' });
  await expect(ports.getByRole('tab', { name: 'Profundo' })).toHaveAttribute('aria-selected', 'true');
  await ports.getByRole('tab', { name: 'Padrão' }).click();
  await ports.getByRole('searchbox').fill('câmera');
  await expect(ports.getByText(/ponto eletrônico/)).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/sondar-portas-de-cada-modo.png` });
  await page.keyboard.press('Escape');
  await expect(ports).toBeHidden();
  await expect(dlg).toBeVisible();

  const req = page.waitForRequest((r) => r.url().endsWith('/api/networks/net_default/probe') && r.method() === 'POST');
  await dlg.getByRole('button', { name: 'Sondar agora' }).click();
  expect((await req).postDataJSON()).toMatchObject({ mode: 'deep' });
  expect((await req).postDataJSON()).toHaveProperty('device_id');
  await expect(dlg.getByText('Nenhum agente conectado nesta rede.')).toBeVisible();
  await dlg.getByRole('button', { name: 'Fechar' }).click();
  await expect(dlg).toBeHidden();
});
