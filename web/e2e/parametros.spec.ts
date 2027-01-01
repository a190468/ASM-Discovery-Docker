import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS; // pasta para prints (opcional)

// Ajustes > Parâmetros: o dono muda o tempo de inatividade e o intervalo da
// varredura; o interruptor da barra passa a mostrar o novo intervalo.
test('parâmetros: tempo de inatividade e intervalo da varredura', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('auto-scan')).toHaveAccessibleName('Repetir a cada 10 min');

  await page.getByRole('button', { name: 'Ajustes: parâmetros, fonte e análise com Claude' }).click();
  await expect(page.getByRole('heading', { name: 'Parâmetros', level: 2 })).toBeVisible();
  const idle = page.getByLabel('Tempo de inatividade da página');
  const scan = page.getByLabel('Intervalo da próxima varredura');
  await expect(idle).toHaveValue('30');
  await expect(scan).toHaveValue('10');
  if (shots) await page.screenshot({ path: `${shots}/parametros.png` });

  await idle.fill('15');
  await scan.fill('30');
  await page.getByRole('button', { name: 'Salvar' }).click();
  await expect(page.getByText('Parâmetros salvos.')).toBeVisible();
  await page.getByRole('button', { name: 'Fechar' }).click();
  await expect(page.getByTestId('auto-scan')).toHaveAccessibleName('Repetir a cada 30 min');

  // Volta ao padrão para não afetar os outros testes.
  await page.getByRole('button', { name: 'Ajustes: parâmetros, fonte e análise com Claude' }).click();
  await page.getByLabel('Tempo de inatividade da página').fill('30');
  await page.getByLabel('Intervalo da próxima varredura').fill('10');
  await page.getByRole('button', { name: 'Salvar' }).click();
  await expect(page.getByText('Parâmetros salvos.')).toBeVisible();
});

// Aviso de inatividade: com o relógio da página adiantado, aparece um minuto
// antes do fim e "Continuar conectado" mantém a sessão.
test('aviso antes de sair por inatividade', async ({ page }) => {
  await page.clock.install();
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('auto-scan')).toBeVisible();
  // A contagem só começa quando os parâmetros chegam do servidor (idle.ts grava
  // asm.activity). Adiantar o relógio antes disso perderia o tempo adiantado.
  await expect.poll(() => page.evaluate(() => localStorage.getItem('asm.activity'))).not.toBeNull();
  await page.clock.runFor(29 * 60_000 + 5_000);
  await expect(page.getByTestId('idle-warning')).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/aviso-inatividade.png` });
  await page.getByRole('button', { name: 'Continuar conectado' }).click();
  await expect(page.getByTestId('idle-warning')).toBeHidden();
  await page.clock.runFor(31 * 60_000);
  await expect(page.getByTestId('login-notice')).toContainText('Você saiu automaticamente depois de 30 min sem uso da página.');
  if (shots) await page.screenshot({ path: `${shots}/saiu-por-inatividade.png` });
});
