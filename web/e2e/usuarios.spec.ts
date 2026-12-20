import { expect, test, type Page } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS; // pasta para prints (opcional)

async function login(page: Page, u: string, p: string) {
  await page.goto('/');
  await page.getByLabel('Usuário').fill(u);
  await page.getByLabel('Senha', { exact: true }).fill(p);
  await page.getByRole('button', { name: 'Entrar' }).click();
}

test('dono adiciona usuário, que troca a senha no primeiro acesso', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 960 });
  await login(page, user, password);

  await page.getByRole('button', { name: 'Usuários e acesso' }).click();
  await expect(page.getByTestId(`user-${user}`)).toContainText('Dono do servidor');
  if (shots) await page.screenshot({ path: `${shots}/usuarios-lista.png` });

  await page.getByRole('button', { name: '+ Adicionar usuário' }).click();
  const dlg = page.getByRole('dialog', { name: 'Adicionar usuário' });
  await dlg.getByLabel('Nome de usuário').fill('marcos');
  await dlg.getByLabel('Senha inicial').fill('senha-inicial-1');
  if (shots) await page.screenshot({ path: `${shots}/usuarios-adicionar.png` });
  await dlg.getByRole('button', { name: 'Adicionar' }).click();
  await expect(page.getByRole('status')).toContainText('marcos adicionado');
  const row = page.getByTestId('user-marcos');
  await expect(row).toContainText('Técnico');
  await expect(row).toContainText('Troca a senha ao entrar');
  if (shots) await page.screenshot({ path: `${shots}/usuarios-adicionado.png` });

  await page.getByRole('button', { name: 'Encerrar a sessão' }).click();
  await login(page, 'marcos', 'senha-inicial-1');
  await expect(page.getByRole('heading', { name: 'Crie sua senha' })).toBeVisible();
  // Até trocar, o resto da API fica fechado.
  expect((await page.request.get('/api/networks/net_default/devices')).status()).toBe(403);
  if (shots) await page.screenshot({ path: `${shots}/usuarios-trocar-senha.png` });
  await page.getByLabel('Senha provisória').fill('senha-inicial-1');
  await page.getByLabel('Senha nova', { exact: true }).fill('marcos-senha-nova');
  await page.getByLabel('Repita a senha nova').fill('marcos-senha-nova');
  await page.getByRole('button', { name: 'Salvar e entrar' }).click();

  // Técnico entra na lista de aparelhos e não vê a seção Administração.
  await expect(page.getByRole('region', { name: 'Rede', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Usuários e acesso' })).toHaveCount(0);
  expect((await page.request.get('/api/users')).status()).toBe(403);
});
