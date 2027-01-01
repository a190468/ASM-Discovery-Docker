import { expect, test } from '@playwright/test';

const user = process.env.E2E_USER ?? 'admin';
const password = process.env.E2E_PASSWORD ?? 'senha-e2e-123';
const shots = process.env.E2E_SHOTS;

test.use({ deviceScaleFactor: shots ? 2 : 1 });

test('rede nova pede autorização antes de varrer e a resposta fica nos registros', async ({ page }) => {
  // O servidor do E2E não tem agente: as respostas dizem que ele achou uma rede nova.
  const net = {
    key: '66:77:88:99:aa:bb',
    status: 'pending',
    subnet: '192.168.50.0/24',
    gateway_ip: '192.168.50.1',
    gateway_mac: '66:77:88:99:aa:bb',
    vendor: 'TP-Link',
    interface: 'eth0',
    ai_allowed: null as boolean | null,
    created_at: '2027-01-01T12:00:00.000Z',
    here: true,
    ask_place: true,
    known_in: [{ id: 'net_tata', name: 'Rede Tata' }],
  };
  let sent: Record<string, unknown> = {};
  let list: Record<string, unknown>[] = [net];
  await page.route('**/api/networks/*/scan-auth', async (route) => {
    if (route.request().method() === 'PUT') {
      const a = route.request().postDataJSON() as Record<string, unknown>;
      sent = a;
      list = [{ ...net, ...a, status: 'authorized', decided_by: 'admin', decided_at: '2027-01-01T12:05:00.000Z' }];
    }
    await route.fulfill({ json: { networks: list, elsewhere: list[0]!.status === 'pending' } });
  });
  await page.route('**/api/networks/*/agents', (route) =>
    route.fulfill({
      json: { agents: [{ id: 'agt_1', hostname: 'raspberry', status: 'online', connected: true, buffered: 0, waiting_auth: list[0]!.status === 'pending' }] },
    }),
  );
  await page.goto('/');
  await page.getByLabel('Usuário').fill(user);
  await page.getByLabel('Senha').fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();

  const ask = page.getByRole('dialog', { name: 'Você tem autorização para varrer esta rede?' });
  await expect(ask).toContainText('192.168.50.0/24');
  await expect(page.getByTestId('agent-card-title')).toHaveText('Aguardando autorização');
  await ask.getByRole('button', { name: 'Responder depois' }).click();
  await expect(page.getByText('Rede nova esperando autorização')).toBeVisible();
  await expect(page.getByText('a rede que está na tela não é varrida')).toBeVisible();
  if (shots) await page.screenshot({ path: `${shots}/faixa.png` });
  await page.getByRole('button', { name: 'Responder…' }).click();
  await expect(ask.getByLabel('Parece ser: Rede Tata')).not.toBeChecked();
  await ask.getByLabel('É uma rede que eu já tenho').check();
  await expect(ask.getByLabel('O roteador foi trocado por este')).toBeEnabled();
  await ask.getByLabel('O roteador foi trocado por este').check();
  if (shots) await page.screenshot({ path: `${shots}/pergunta-trocado.png` });
  await ask.getByLabel('É outro lugar. Criar uma rede separada').check();
  await ask.getByLabel('Nome da rede').fill('Escritório da Maria');
  await ask.getByLabel('A empresa autorizou por escrito').check();
  await ask.getByLabel('Nome e cargo de quem autorizou').fill('Maria Souza, diretora');
  await ask.getByLabel('Onde está o documento (opcional)').fill('e-mail de 03/01/2027');
  await ask.getByLabel('Não, ou não sei. Bloquear a IA nesta rede').check();
  await ask.getByLabel('Declaro que tenho autorização para varrer esta rede').check();
  if (shots) await page.screenshot({ path: `${shots}/pergunta.png` });
  await ask.getByRole('button', { name: 'Autorizar e varrer' }).click();
  await expect(ask).toBeHidden();
  expect(sent.place).toEqual({ new_name: 'Escritório da Maria' });
  await expect(page.getByText('Rede nova esperando autorização')).toBeHidden();

  await page.getByRole('button', { name: 'Autorizar varredura' }).click();
  const records = page.getByRole('dialog', { name: 'Autorização da varredura' });
  await expect(records).toContainText('Maria Souza, diretora · e-mail de 03/01/2027');
  await expect(records).toContainText('Envio de dados à Anthropic: bloqueado');
  if (shots) await page.screenshot({ path: `${shots}/registros.png` });
});
