import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS; // pasta para prints (opcional)

test('guia do técnico: pula uma etapa com motivo, confirma senhas e conclui com pendência', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: 'Guia do técnico', exact: true }).click();
  const guide = page.getByTestId('guide');
  await expect(guide).toBeVisible();
  await expect(page.getByTestId('guide-live')).toBeVisible();
  // Etapa 1 travada: a linha diz o que falta e o "?" explica como seguir.
  await expect(page.getByTestId('guide-next-hint')).toContainText('Para liberar o Próximo, falta:');
  await page.getByTestId('guide-next-help-button').click();
  await expect(page.getByTestId('guide-next-help')).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/guia-etapa.png` });

  // Etapa 2 (identificar): na demo há aparelhos sem nome, então pula com motivo.
  await page.getByTestId('guide-step-2').click();
  await expect(guide).toHaveAttribute('data-step', '2');
  await page.getByRole('button', { name: 'Pular…' }).click();
  const skip = page.getByRole('dialog');
  await skip.getByRole('textbox').fill('Cliente não sabe os donos agora');
  await skip.getByRole('button', { name: 'Pular', exact: true }).click();
  await expect(page.getByTestId('guide-skip')).toContainText('Cliente não sabe os donos agora');
  await expect(page.getByTestId('guide-step-2')).toHaveAttribute('data-state', 'skipped');

  // Rede OK: critérios com botão; senhas confirmadas à mão.
  await page.getByTestId('guide-step-6').click();
  await expect(page.getByTestId('guide-criteria')).toBeVisible();
  const senhas = page.getByTestId('guide-crit-passwords');
  await expect(senhas).toHaveAttribute('data-state', 'confirm');
  await senhas.getByRole('button').click();
  const mark = page.getByRole('dialog');
  await mark.getByRole('textbox').fill('Roteador e câmera com senha nova');
  await mark.getByRole('button', { name: 'Confirmar' }).click();
  await expect(senhas).toHaveAttribute('data-state', 'ok');
  if (shots) await page.screenshot({ path: `${shots}/guia-rede-ok.png` });

  await page.getByRole('button', { name: 'Concluir verificação' }).click();
  const done = page.getByRole('dialog');
  await done.getByLabel('Cliente / local').fill('Padaria Sol');
  await expect(done.getByRole('button', { name: 'Concluir assim' })).toBeDisabled();
  if (shots) await page.screenshot({ path: `${shots}/guia-concluir.png` });
  // Motivo longo (perto do limite de 300) para o teste de 1 página.
  await done
    .locator('textarea')
    .fill(
      'DHCP fica para a próxima visita. ' +
        'Pending: Compare with DHCP: 95% or more; Every device has a name and an owner; No high or medium finding open; ' +
        'No port seen from the internet; Default passwords changed; Devices approved with the customer.',
    );
  await done.getByRole('button', { name: 'Concluir assim' }).click();

  await expect(page.getByTestId('guide-done')).toContainText('Verificação concluída');
  await expect(page.getByLabel('Verificação do Guia do técnico')).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/guia-concluida.png` });

  // Relatório A4: pré-visualização da foto da conclusão.
  await page.getByTestId('guide-report-button').click();
  const report = page.frameLocator('[data-testid="guide-report-frame"]');
  await expect(report.getByText('Relatório de verificação da rede interna')).toBeVisible();
  await expect(report.getByText('Padaria Sol')).toBeVisible();
  await expect(report.getByText(/DHCP fica para a próxima visita/)).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/guia-relatorio.png` });
  await page.getByRole('dialog').getByRole('button', { name: 'EN', exact: true }).click();
  await expect(report.getByText('Internal network check report')).toBeVisible();

  // Cabe em 1 página A4, nos dois idiomas.
  for (const lang of ['pt', 'en']) {
    const res = await page.request.get(`/api/networks/net_default/guide/runs/latest/report?lang=${lang}`);
    expect(res.ok()).toBeTruthy();
    const doc = await page.context().newPage();
    await doc.setContent(await res.text());
    // Com cabeçalho e rodapé do navegador ligados, como no Safari/Chrome padrão.
    const pdf = await doc.pdf({ format: 'A4', printBackground: true, preferCSSPageSize: true, displayHeaderFooter: true });
    const pages = (pdf.toString('latin1').match(/\/Type\s*\/Page[^s]/g) ?? []).length;
    expect(pages, `relatório ${lang} em ${pages} páginas`).toBe(1);
    if (shots && lang === 'pt') {
      await doc.setViewportSize({ width: 900, height: 1250 });
      await doc.screenshot({ path: `${shots}/relatorio-a4.png`, fullPage: true });
    }
    await doc.close();
  }
});

// Etapa 5 com dados reais: liga/desliga, análises dos últimos 30 dias e os atalhos.
test('guia do técnico: etapa 5 mostra a análise com Claude e abre os Ajustes', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  await page.getByRole('button', { name: /^Guia do técnico/ }).click();
  await page.getByTestId('guide-step-5').click();
  await expect(page.getByTestId('guide')).toHaveAttribute('data-step', '5');
  await expect(page.getByTestId('guide-step-5')).toHaveAttribute('data-state', 'ok');
  const live = page.getByTestId('guide-live');
  await expect(live.getByText(/^Análise com Claude (ligada|desligada \(opcional\))$/)).toBeVisible();
  await expect(live.getByText(/^\d+ análises? nos últimos 30 dias$/)).toBeVisible();
  await expect(page.getByText('Opcional, com custo na sua conta Anthropic')).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/guia-etapa5.png` });
  await page.getByRole('button', { name: 'Abrir Ajustes' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
});
