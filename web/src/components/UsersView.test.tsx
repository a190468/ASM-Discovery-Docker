import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type Me, type UsersResponse } from '../api';
import { LangProvider } from '../i18n/i18n';
import { ChangePassword } from './ChangePassword';
import { UsersView } from './UsersView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const users: UsersResponse = {
  min_password: 12,
  networks: [
    { id: 'net_default', name: 'Rede padrão' },
    { id: 'net_loja', name: 'Loja' },
  ],
  users: [
    { id: 'usr_dono', username: 'admin', is_owner: true, disabled: false, must_change_password: false, created_at: '', roles: { net_default: 'admin' } },
    {
      id: 'usr_carla',
      username: 'carla',
      is_owner: false,
      disabled: false,
      must_change_password: false,
      created_at: '',
      last_login_at: '2026-12-19T18:05:00Z',
      roles: { net_default: 'technician', net_loja: 'viewer' },
    },
    { id: 'usr_novo', username: 'marcos', is_owner: false, disabled: false, must_change_password: true, created_at: '', roles: { net_loja: 'admin' } },
  ],
};

function bodyOf(fetchFn: ReturnType<typeof vi.fn>, method: string, path: string): unknown {
  const c = fetchFn.mock.calls.find(([u, i]) => String(u) === path && (i as RequestInit | undefined)?.method === method);
  return c ? JSON.parse(String((c[1] as RequestInit).body)) : undefined;
}

function setup(override?: (url: string, init?: RequestInit) => Response | undefined) {
  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const r = override?.(url, init);
    if (r) return r;
    if (url === '/api/users' && (!init || init.method === 'GET')) return json(users);
    if (url === '/api/users' && init?.method === 'POST') return json({ ...users.users[2], username: 'ana' }, 201);
    return new Response(null, { status: 204 });
  });
  render(
    <LangProvider initial="pt">
      <UsersView api={makeApi(fetchFn as unknown as typeof fetch)} myId="usr_dono" />
    </LangProvider>,
  );
  return fetchFn;
}

describe('UsersView', () => {
  it('lista papéis por rede, situação e esconde Editar do dono', async () => {
    setup();
    const carla = await screen.findByTestId('user-carla');
    expect(within(carla).getByText('Técnico')).toBeTruthy();
    expect(within(carla).getByText('Só consulta')).toBeTruthy();
    expect(within(carla).getByText('Loja')).toBeTruthy();
    expect(within(screen.getByTestId('user-marcos')).getByText(/Troca a senha ao entrar/)).toBeTruthy();
    const dono = screen.getByTestId('user-admin');
    expect(within(dono).getByText('Dono do servidor')).toBeTruthy();
    expect(within(dono).getByText('(você)')).toBeTruthy();
    expect(within(dono).queryByText('Editar')).toBeNull();
  });

  it('adiciona usuário com senha inicial e papel em cada rede', async () => {
    const fetchFn = setup();
    fireEvent.click(await screen.findByRole('button', { name: '+ Adicionar usuário' }));
    const dlg = screen.getByRole('dialog', { name: 'Adicionar usuário' });
    const add = within(dlg).getByRole('button', { name: 'Adicionar' }) as HTMLButtonElement;
    fireEvent.change(within(dlg).getByLabelText('Nome de usuário'), { target: { value: 'ana' } });
    fireEvent.change(within(dlg).getByLabelText('Senha inicial'), { target: { value: 'curta' } });
    expect(add.disabled).toBe(true);
    fireEvent.change(within(dlg).getByLabelText('Senha inicial'), { target: { value: 'senha-boa-123' } });
    // Com duas redes, cada uma tem "Sem acesso"; a segunda começa sem acesso.
    const loja = within(dlg).getByRole('group', { name: /Loja/ });
    fireEvent.click(within(loja).getByLabelText(/Só consulta/));
    fireEvent.click(add);
    await screen.findByText(/ana adicionado/);
    expect(bodyOf(fetchFn, 'POST', '/api/users')).toEqual({
      username: 'ana',
      password: 'senha-boa-123',
      roles: { net_default: 'technician', net_loja: 'viewer' },
    });
  });

  it('mostra o erro de nome repetido', async () => {
    setup((url, init) => (url === '/api/users' && init?.method === 'POST' ? json({ error: 'user_exists' }, 409) : undefined));
    fireEvent.click(await screen.findByRole('button', { name: '+ Adicionar usuário' }));
    const dlg = screen.getByRole('dialog');
    fireEvent.change(within(dlg).getByLabelText('Nome de usuário'), { target: { value: 'carla' } });
    fireEvent.change(within(dlg).getByLabelText('Senha inicial'), { target: { value: 'senha-boa-123' } });
    fireEvent.click(within(dlg).getByRole('button', { name: 'Adicionar' }));
    expect((await within(dlg).findByRole('alert')).textContent).toContain('Já existe um usuário com esse nome.');
  });

  it('edita papéis, desativa e redefine a senha', async () => {
    const fetchFn = setup();
    fireEvent.click(await screen.findByRole('button', { name: 'Editar carla' }));
    let dlg = screen.getByRole('dialog', { name: 'Editar carla' });
    fireEvent.click(within(within(dlg).getByRole('group', { name: /Loja/ })).getByLabelText(/Sem acesso/));
    fireEvent.click(within(dlg).getByRole('button', { name: 'Salvar papéis' }));
    await screen.findByText(/Papéis de carla salvos/);
    expect(bodyOf(fetchFn, 'PUT', '/api/users/usr_carla/roles')).toEqual({ roles: { net_default: 'technician' } });

    fireEvent.click(screen.getByRole('button', { name: 'Editar carla' }));
    dlg = screen.getByRole('dialog', { name: 'Editar carla' });
    fireEvent.click(within(dlg).getByRole('button', { name: 'Desativar' }));
    await screen.findByText(/carla desativado/);
    expect(bodyOf(fetchFn, 'PUT', '/api/users/usr_carla/disabled')).toEqual({ disabled: true });

    fireEvent.click(screen.getByRole('button', { name: 'Editar carla' }));
    dlg = screen.getByRole('dialog', { name: 'Editar carla' });
    fireEvent.click(within(dlg).getByRole('button', { name: 'Redefinir senha…' }));
    fireEvent.change(within(dlg).getByLabelText('Senha nova'), { target: { value: 'outra-senha-9' } });
    fireEvent.click(within(dlg).getByRole('button', { name: 'Redefinir senha' }));
    await screen.findByText(/Senha de carla redefinida/);
    expect(bodyOf(fetchFn, 'POST', '/api/users/usr_carla/password')).toEqual({ password: 'outra-senha-9' });
  });
});

describe('ChangePassword', () => {
  const me: Me = { user: { id: 'usr_novo', username: 'marcos', is_owner: false, must_change_password: true }, networks: [] };

  it('confere as duas senhas e troca', async () => {
    const fetchFn = vi.fn(async () => json({ ...me, user: { ...me.user, must_change_password: false } }));
    const onDone = vi.fn();
    render(
      <LangProvider initial="pt">
        <ChangePassword api={makeApi(fetchFn as unknown as typeof fetch)} me={me} onDone={onDone} onLogout={() => undefined} />
      </LangProvider>,
    );
    fireEvent.change(screen.getByLabelText('Senha provisória'), { target: { value: 'senha-inicial-1' } });
    fireEvent.change(screen.getByLabelText('Senha nova'), { target: { value: 'senha-nova-123' } });
    fireEvent.change(screen.getByLabelText('Repita a senha nova'), { target: { value: 'senha-nova-124' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar e entrar' }));
    expect(screen.getByRole('alert').textContent).toContain('não são iguais');
    expect(fetchFn).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('Repita a senha nova'), { target: { value: 'senha-nova-123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar e entrar' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(bodyOf(fetchFn, 'POST', '/api/me/password')).toEqual({ current: 'senha-inicial-1', new: 'senha-nova-123' });
  });
});
