import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS_DIR;

// Prints para revisão saem em 2x.
test.use({ deviceScaleFactor: shots ? 2 : 1 });

// NVD e Anthropic são o servidor falso do E2E (e2e/fake-ai.mjs): nada sai para a rede.
test('analisar aparelho: busca no NVD, revisa o envio, envia e grava no histórico', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.locator('[data-ip="192.168.50.12"]')).toBeVisible();

  // Liga a análise e guarda uma chave (owner).
  for (const [path, body] of [
    ['/api/ai/key', { key: 'sk-ant-api03-e2e-analise-0000005678' }],
    ['/api/ai/settings', { enabled: true }],
  ] as const) {
    const r = await page.request.put(path, { data: body });
    expect(r.ok(), `${path}: ${r.status()} ${await r.text()}`).toBeTruthy();
  }

  // Sem aparelho selecionado, a barra lateral pede para escolher um.
  await page.getByRole('button', { name: 'Analisar aparelho', exact: true }).click();
  await expect(page.getByText('Selecione um aparelho na lista e clique em Analisar aparelho de novo.')).toBeVisible();

  // Aparelho sem modelo (o roteador da demonstração): sem busca no NVD, e a tela não quebra.
  await page.locator('[data-ip="192.168.50.1"]').click();
  await page.getByRole('button', { name: 'Analisar aparelho', exact: true }).click();
  const bare = page.getByRole('dialog', { name: /Analisar com Claude: Roteador Sala/ });
  await expect(bare.getByTestId('analysis-step')).toContainText('Sem modelo nem software identificado', { timeout: 20_000 });
  await bare.getByRole('button', { name: 'Fechar' }).click();

  await page.locator('[data-ip="192.168.50.12"]').click();
  await page.getByRole('button', { name: 'Analisar aparelho', exact: true }).click();
  const dlg = page.getByRole('dialog', { name: /Analisar com Claude: MacBook-Pro/ });
  await expect(dlg).toBeVisible();
  await expect(dlg.getByTestId('analysis-step')).toContainText('2 CVE(s) candidata(s) encontrada(s)', { timeout: 20_000 });
  await expect(dlg.getByTestId('analysis-body')).toContainText('CVE-2024-0001 | CVSS 9.8');
  await expect(dlg.getByTestId('analysis-body')).not.toContainText('192.168.50.12');
  if (shots) await page.screenshot({ path: `${shots}/analisar-1-pronto.png` });

  await dlg.getByRole('button', { name: 'Revisar e enviar...' }).click();
  await expect(dlg.getByRole('heading', { name: 'Revisar o que vai para a Anthropic' })).toBeVisible();
  await expect(dlg.getByTestId('private-warning')).toContainText('Não encontrei IP, MAC nem nomes da sua rede no texto.');
  const box = dlg.getByLabel(/MENSAGEM PARA O CLAUDE/);
  await box.fill((await box.inputValue()) + '\nIP: 192.168.50.12');
  await expect(dlg.getByText(/EDITADA/)).toBeVisible();
  await expect(dlg.getByTestId('private-warning')).toContainText('192.168.50.12');
  await dlg.getByRole('button', { name: /Instruções fixas do app/ }).click();
  if (shots) await page.screenshot({ path: `${shots}/analisar-2-revisar.png` });
  await dlg.getByRole('button', { name: 'Restaurar original' }).click();
  await dlg.getByRole('alertdialog').getByRole('button', { name: 'Restaurar' }).click();
  await expect(dlg.getByTestId('private-warning')).toContainText('Não encontrei IP');
  await dlg.getByRole('radio', { name: /Rápida/ }).click();

  await dlg.getByRole('button', { name: 'Enviar ao Claude' }).click();
  await expect(dlg.getByTestId('analysis-step')).toContainText('gravada no histórico do aparelho', { timeout: 20_000 });
  await expect(dlg.getByText('1 se aplica(m), 0 provável(is), de 2 candidata(s). Clique numa linha para ver o motivo.')).toBeVisible();
  // A CVE vem do NVD com cisaExploitAdd: selo KEV na linha.
  await expect(dlg.getByTestId('kev-badge')).toHaveCount(1);
  await dlg.getByRole('cell', { name: 'CVE-2024-0001' }).click();
  await expect(dlg.getByText('O serviço de compartilhamento está aberto (porta 445).')).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/analisar-3-resultado.png` });
  await dlg.getByRole('button', { name: 'Fechar' }).click();

  // A análise entra no histórico do aparelho e no consumo.
  await page.locator('[data-ip="192.168.50.12"]').dblclick();
  await expect(page.getByText('Análise de vulnerabilidade: 1 se aplica(m), 0 provável(is), de 2 CVE(s) candidata(s)')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Analisar com Claude...' })).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/analisar-4-historico.png` });

  // Desliga de novo para não afetar os outros testes.
  expect((await page.request.put('/api/ai/settings', { data: { enabled: false } })).ok()).toBeTruthy();
  expect((await page.request.delete('/api/ai/key', { data: {} })).ok()).toBeTruthy();
});
