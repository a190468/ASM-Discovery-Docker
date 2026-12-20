import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';

test('mostra o veredito, os cinco indicadores, o que fazer e a ajuda', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Indicadores', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Indicadores da rede', level: 2 })).toBeVisible();
  // Banco de demonstração: três semanas anteriores com 15, 13 e 11 pontos; nesta semana os achados do devseed dão 9.
  await expect(page.getByTestId('verdict')).toContainText('A segurança melhorou desde a semana passada');
  // No e2e não há agente conectado: o painel só lê.
  await expect(page.getByTestId('indicators-sub')).toContainText('última semana com dados');
  await expect(page.getByTestId('kpi-points')).toContainText('9');
  await expect(page.getByTestId('kpi-points')).toContainText('↓ 2');
  await expect(page.getByTestId('kpi-high')).toHaveAttribute('data-status', '3');
  await expect(page.getByTestId('kpi-coverage')).toContainText('4 de 6');
  await expect(page.getByTestId('todo')).toContainText('Cobertura abaixo de 90%');

  const helpButton = page.getByTestId('indicators-help-button');
  if ((await helpButton.getAttribute('aria-pressed')) !== 'true') await helpButton.click();
  await expect(page.getByTestId('indicators-help')).toContainText('alto vale 3, médio 2 e baixo 1');

  await page.getByTestId('kpi-high').click();
  await expect(page.getByRole('heading', { name: 'Riscos da rede', level: 2 })).toBeVisible();
});
