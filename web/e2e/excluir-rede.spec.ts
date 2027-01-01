import { readFileSync } from 'node:fs';
import { gunzipSync, gzipSync } from 'node:zlib';
import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS_DIR;

/** Acrescenta ao arquivo exportado uma segunda faixa, com um aparelho: a rede de casa que veio junto. */
function withHomeRange(file: Buffer): Buffer {
  const lines = gunzipSync(file).toString('utf8').trim().split('\n');
  const out: string[] = [];
  let cols: string[] = [];
  let table = '';
  let added = 0;
  const home = { router: 'rtr_' + 'a'.repeat(24), device: 'dev_' + 'a'.repeat(24) };
  for (const line of lines) {
    const row = JSON.parse(line);
    if (Array.isArray(row)) {
      out.push(line);
      if (added < 2 && table === (added === 0 ? 'routers' : 'devices')) {
        const set = (k: string, v: unknown) => (row[cols.indexOf(k)] = v);
        if (table === 'routers') {
          set('id', home.router);
          set('router_key', 'aa:aa:aa:00:00:01');
          set('gateway_mac', 'aa:aa:aa:00:00:01');
          set('gateway_ip', '192.168.68.1');
          set('subnet_cidr', '192.168.68.0/24');
          set('nickname', null);
        } else {
          set('id', home.device);
          set('router_id', home.router);
          set('current_ip', '192.168.68.20');
          set('merged_into', null);
        }
        out.push(JSON.stringify(row));
        added++;
      }
    } else if (row.end) {
      out.push(JSON.stringify({ ...row, rows: row.rows + added }));
    } else {
      if (row.table) ({ table, cols } = row);
      out.push(line);
    }
  }
  return gzipSync(out.join('\n') + '\n');
}

test('redes: escolhe as faixas ao importar, remove uma faixa e exclui a cópia sem mudar a rede principal', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await expect(page.getByTestId('device-row').first()).toBeVisible();
  const before = await page.getByTestId('device-row').count();

  await page.getByRole('button', { name: /^Rede: / }).click();
  await page.getByRole('menuitem', { name: 'Gerenciar redes…' }).click();
  const sites = page.getByRole('dialog', { name: 'Redes' });
  const more = async (item: string) => {
    await sites.getByRole('button', { name: 'Mais', exact: true }).click();
    await sites.getByRole('menuitem', { name: item }).click();
  };

  // A rede da instalação não sai.
  await more('Excluir rede…');
  const del = page.getByRole('dialog', { name: 'Excluir rede' });
  await expect(del).toContainText('Esta é a rede principal');
  await del.getByRole('button', { name: 'Entendi' }).click();

  await more('Exportar…');
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Baixar arquivo' }).click()]);
  const file = { name: 'tata.asmrede', mimeType: 'application/octet-stream', buffer: withHomeRange(readFileSync((await download.path())!)) };
  const imp = page.getByRole('dialog', { name: 'Importar rede' });
  const importAs = async (name: string, skipHome: boolean) => {
    await sites.getByRole('button', { name: 'Importar…' }).click();
    await imp.getByLabel('Arquivo da rede').setInputFiles(file);
    await expect(imp.getByRole('checkbox')).toHaveCount(2);
    if (skipHome) await imp.getByLabel(/192\.168\.68\.0/).uncheck();
    await imp.getByLabel('Nome da rede (opcional)').fill(name);
    if (shots && skipHome) await page.screenshot({ path: `${shots}/2-importar-faixas.png` });
    await imp.getByRole('button', { name: 'Importar', exact: true }).click();
    await imp.getByRole('button', { name: 'Importar mesmo assim' }).click();
    await expect(sites.getByRole('heading', { name })).toBeVisible();
  };
  const range = sites.getByText('192.168.68.0/24', { exact: true });

  // Escolhendo na entrada, a faixa de casa não vem.
  await importAs('Só a viagem', true);
  await expect(sites.getByRole('button', { name: 'Remover esta faixa…' })).toHaveCount(1);
  await expect(range).toHaveCount(0);
  await more('Excluir rede…');
  await del.getByLabel(/Para confirmar, digite o nome da rede/).fill('Só a viagem');
  await del.getByRole('button', { name: 'Excluir para sempre' }).click();
  await expect(sites.getByRole('option', { name: /Só a viagem/ })).toHaveCount(0);

  // Veio tudo: dá para remover só a faixa de casa.
  await importAs('Rede Tata', false);
  await expect(range).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/1-redes.png` });
  await sites.getByRole('button', { name: 'Mais', exact: true }).click();
  if (shots) await page.screenshot({ path: `${shots}/4-menu-mais.png` });
  await page.keyboard.press('Escape');
  await expect(sites).toBeVisible();
  await sites
    .getByTestId('range')
    .filter({ hasText: '192.168.68.0/24' })
    .getByRole('button', { name: 'Remover esta faixa…' })
    .click();
  const rem = page.getByRole('dialog', { name: 'Remover esta faixa' });
  await expect(rem).toContainText('1 aparelho');
  if (shots) await page.screenshot({ path: `${shots}/3-remover-faixa.png` });
  await rem.getByRole('button', { name: 'Remover para sempre' }).click();
  await expect(sites.getByRole('status')).toContainText('Faixa removida: 192.168.68.0/24');
  await expect(range).toHaveCount(0);
  await expect(sites.getByTestId('range')).toHaveCount(1);

  await more('Excluir rede…');
  await expect(del).toContainText('Não dá para desfazer');
  const go = del.getByRole('button', { name: 'Excluir para sempre' });
  await expect(go).toBeDisabled();
  await del.getByLabel(/Para confirmar, digite o nome da rede/).fill('Rede Tata');
  await go.click();
  await expect(sites.getByRole('status')).toContainText('Rede excluída: Rede Tata');
  await expect(sites.getByRole('option', { name: /Rede Tata/ })).toHaveCount(0);
  await sites.getByRole('button', { name: 'Fechar' }).click();
  await expect(page.getByTestId('device-row')).toHaveCount(before);
});
