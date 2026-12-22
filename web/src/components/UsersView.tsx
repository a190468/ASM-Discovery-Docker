import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ApiError, type Api, type Role, type UserInfo, type UsersResponse } from '../api';
import { useLang } from '../i18n/i18n';
import { networkLabel } from '../model';
import { btn, btnPrimary, Modal } from './Dialogs';

/**
 * Usuários e acesso: tela do dono do servidor para adicionar pessoas, dar um
 * papel em cada rede, desativar e redefinir senha. Quem é adicionado (ou tem
 * a senha redefinida) troca a senha no primeiro acesso.
 */

const roleOrder: Role[] = ['admin', 'technician', 'viewer'];

const roleName: Record<Role, string> = { admin: 'Administrador', technician: 'Técnico', viewer: 'Só consulta' };

const roleHelp: Record<Role, string> = {
  admin: 'Faz tudo nesta rede: varrer, aprovar aparelhos, renomear a rede.',
  technician: 'Varre, sonda portas, edita aparelhos e usa o Guia. Não aprova a lista.',
  viewer: 'Só vê aparelhos, indicadores e histórico. Não muda nada.',
};

const roleTone: Record<Role | 'owner', string> = {
  owner: 'bg-[#EEF0FF] text-[#5059D6]',
  admin: 'bg-[#E8F1FF] text-[#1468E8]',
  technician: 'bg-[#E3F7E8] text-[#1F8A3B]',
  viewer: 'bg-[#F0F0F3] text-[#6E6E73]',
};

const input =
  'h-[30px] w-full rounded-md border border-[#D2D2D7] bg-white px-2.5 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25';

type Networks = UsersResponse['networks'];
type Dialog = { kind: 'add' } | { kind: 'edit'; user: UserInfo };

export function UsersView({ api, myId }: { api: Api; myId: string }) {
  const { t, lang } = useLang();
  const [data, setData] = useState<UsersResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await api.users());
      setError(null);
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, t]);
  useEffect(() => {
    void load();
  }, [load]);

  const nets = data?.networks ?? [];
  const netName = (id: string) => {
    const n = nets.find((x) => x.id === id);
    return n ? networkLabel(n, lang) : id;
  };
  const when = (iso?: string) =>
    iso
      ? new Date(iso).toLocaleString(lang === 'pt' ? 'pt-BR' : 'en', {
          day: '2-digit',
          month: '2-digit',
          year: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
        })
      : t('nunca');
  const cols = 'grid grid-cols-[minmax(160px,2fr)_minmax(130px,1.3fr)_minmax(130px,1.3fr)_minmax(110px,1.1fr)_minmax(150px,1.2fr)_56px] items-center gap-3';

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start gap-4">
        <p className="flex-1 text-[13px] text-[#6E6E73]">
          {t('Quem pode entrar no ASM e o que cada pessoa pode fazer em cada rede. Só o dono do servidor vê esta tela.')}
        </p>
        <button type="button" className={btnPrimary} onClick={() => setDialog({ kind: 'add' })} disabled={!data}>
          {t('+ Adicionar usuário')}
        </button>
      </div>
      {error && (
        <p role="alert" className="rounded-lg bg-[#FFE5E3] px-3 py-2 text-[13px] text-[#D70015]">
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="rounded-lg bg-[#E3F7E8] px-3 py-2 text-[13px] text-[#1F8A3B]">
          {notice}
        </p>
      )}
      {data && (
        <div className="overflow-x-auto rounded-[10px] border border-[#E5E5EA] bg-white">
          <div className={`${cols} px-4 py-2 text-[10.5px] font-bold tracking-wide text-[#8A8A8E] uppercase`} role="row">
            <span>{t('Usuário')}</span>
            <span>{t('Papel')}</span>
            <span>{t('Rede')}</span>
            <span>{t('Último acesso')}</span>
            <span>{t('Situação')}</span>
            <span />
          </div>
          <ul aria-label={t('Usuários')}>
            {data.users.map((u) => {
              const bindings = nets.filter((n) => u.roles[n.id]);
              const dim = u.disabled ? 'opacity-50' : '';
              return (
                <li key={u.id} className={`${cols} border-t border-[#F0F0F3] px-4 py-2.5 text-[13px]`} data-testid={`user-${u.username}`}>
                  <span className={`flex min-w-0 items-center gap-2 ${dim}`}>
                    <span
                      aria-hidden
                      className={`flex h-[26px] w-[26px] shrink-0 items-center justify-center rounded-full text-[12px] font-bold text-white ${
                        u.is_owner ? 'bg-[#5059D6]' : 'bg-[#8E8E93]'
                      }`}
                    >
                      {u.username.slice(0, 1).toUpperCase()}
                    </span>
                    <span className="truncate font-semibold">{u.username}</span>
                    {u.id === myId && <span className="text-[12px] text-[#86868B]">{t('(você)')}</span>}
                  </span>
                  <span className={`flex flex-col items-start gap-1 ${dim}`}>
                    {u.is_owner ? (
                      <Pill tone="owner">{t('Dono do servidor')}</Pill>
                    ) : bindings.length === 0 ? (
                      <span className="text-[#86868B]">{t('Sem acesso')}</span>
                    ) : (
                      bindings.map((n) => (
                        <Pill key={n.id} tone={u.roles[n.id]!}>
                          {t(roleName[u.roles[n.id]!])}
                        </Pill>
                      ))
                    )}
                  </span>
                  <span className={`flex flex-col gap-1 ${dim}`}>
                    {u.is_owner ? (
                      <span>{t('Todas as redes')}</span>
                    ) : (
                      bindings.map((n) => (
                        <span key={n.id} className="truncate leading-[18px]">
                          {netName(n.id)}
                        </span>
                      ))
                    )}
                  </span>
                  <span className="text-[12.5px] text-[#6E6E73]">{when(u.last_login_at)}</span>
                  <span className="text-[12px]">
                    {u.disabled ? (
                      <span className="text-[#86868B]">○ {t('Desativado')}</span>
                    ) : u.must_change_password ? (
                      <span className="text-[#C46A00]">● {t('Troca a senha ao entrar')}</span>
                    ) : (
                      <span className="text-[#1F8A3B]">● {t('Ativo')}</span>
                    )}
                  </span>
                  <span className="text-right">
                    {!u.is_owner && (
                      <button
                        type="button"
                        className="text-[12.5px] text-[#1E7BFF] hover:underline"
                        aria-label={`${t('Editar')} ${u.username}`}
                        onClick={() => setDialog({ kind: 'edit', user: u })}
                      >
                        {t('Editar')}
                      </button>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
      <div className="rounded-[10px] border border-[#D6E4FF] bg-[#F8FAFF] px-4 py-3 text-[12.5px] leading-relaxed text-[#1D1D1F]">
        <b>{t('O que é cada papel?')}</b> <b>{t('Administrador')}</b>
        {t(' faz tudo na rede, inclusive aprovar a lista de aparelhos. ')}
        <b>{t('Técnico')}</b>
        {t(' varre, sonda e edita, mas não aprova. ')}
        <b>{t('Só consulta')}</b>
        {t(' só olha. Desativar bloqueia o login na hora e mantém o histórico do que a pessoa fez.')}
      </div>
      {dialog?.kind === 'add' && data && (
        <AddUserDialog
          api={api}
          networks={nets}
          minPassword={data.min_password}
          onClose={() => setDialog(null)}
          onDone={(name) => {
            setDialog(null);
            setNotice(`${t('Usuário ')}${name}${t(' adicionado. Passe o nome e a senha inicial para a pessoa; ela troca a senha no primeiro acesso.')}`);
            void load();
          }}
        />
      )}
      {dialog?.kind === 'edit' && data && (
        <EditUserDialog
          api={api}
          user={dialog.user}
          networks={nets}
          minPassword={data.min_password}
          onClose={() => setDialog(null)}
          onDone={(msg) => {
            setDialog(null);
            setNotice(msg);
            void load();
          }}
        />
      )}
    </div>
  );
}

function Pill({ tone, children }: { tone: Role | 'owner'; children: string }) {
  return <span className={`inline-flex h-5 items-center rounded-full px-2 text-[11px] font-semibold ${roleTone[tone]}`}>{children}</span>;
}

/** Mensagem para o código de erro da API de usuários. */
function useUserError() {
  const { t } = useLang();
  return (err: unknown, minPassword: number): string => {
    const code = err instanceof ApiError ? err.code : '';
    switch (code) {
      case 'user_exists':
        return t('Já existe um usuário com esse nome.');
      case 'bad_username':
        return t('Use de 3 a 64 letras sem acento, números, ponto, hífen, @ ou _ (sem espaços).');
      case 'weak_password':
        return `${t('A senha precisa ter pelo menos ')}${minPassword}${t(' caracteres.')}`;
      case 'long_password':
        return t('A senha é longa demais.');
      case 'no_roles':
        return t('Escolha o papel em pelo menos uma rede.');
      case 'owner_protected':
        return t('O dono do servidor só muda pela linha de comando.');
      case 'not_found':
        return t('Esse usuário não existe mais. Feche e abra a tela de novo.');
      default:
        return t('Não consegui falar com o servidor.');
    }
  };
}

/** Papel em cada rede: com uma rede, três opções; com várias, uma linha por rede com "Sem acesso". */
function RolePicker({
  networks,
  roles,
  onChange,
}: {
  networks: Networks;
  roles: Record<string, Role>;
  onChange: (r: Record<string, Role>) => void;
}) {
  const { t, lang } = useLang();
  const many = networks.length > 1;
  const set = (net: string, r: Role | null) => {
    const next = { ...roles };
    if (r) next[net] = r;
    else delete next[net];
    onChange(next);
  };
  return (
    <div className="flex flex-col gap-3">
      {networks.map((n) => (
        <fieldset key={n.id}>
          <legend className="mb-1.5 text-[12px] font-semibold text-[#1D1D1F]">
            {networkLabel(n, lang)}
            {t(': o que pode fazer?')}
          </legend>
          <div className="rounded-[10px] border border-[#E5E5EA] bg-white p-1">
            {[...roleOrder, ...(many ? [null] : [])].map((r) => {
              const on = (roles[n.id] ?? null) === r;
              return (
                <label
                  key={r ?? 'none'}
                  className={`flex cursor-pointer items-start gap-2.5 rounded-lg px-2.5 py-1.5 text-[12.5px] ${on ? 'bg-[rgba(30,123,255,0.10)]' : 'hover:bg-[#F2F2F7]'}`}
                >
                  <input type="radio" name={`role-${n.id}`} checked={on} onChange={() => set(n.id, r)} className="mt-[3px] accent-[#1E7BFF]" />
                  <span>
                    <b className="font-semibold">{r ? t(roleName[r]) : t('Sem acesso')}</b>
                    <span className="block text-[11.5px] text-[#6E6E73]">
                      {r ? t(roleHelp[r]) : t('Não vê esta rede.')}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>
      ))}
    </div>
  );
}

function PasswordField({
  id,
  label,
  value,
  onChange,
  help,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  help: string;
}) {
  const { t } = useLang();
  const [show, setShow] = useState(false);
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-[12px] font-semibold text-[#1D1D1F]">
        {label}
      </label>
      <div className="relative">
        <input
          id={id}
          type={show ? 'text' : 'password'}
          autoComplete="new-password"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className={`${input} pr-16`}
        />
        <button
          type="button"
          onClick={() => setShow((s) => !s)}
          className="absolute top-1/2 right-2 -translate-y-1/2 text-[12px] text-[#1E7BFF] hover:underline"
        >
          {show ? t('Esconder') : t('Mostrar')}
        </button>
      </div>
      <p className="mt-1 text-[11.5px] leading-snug text-[#6E6E73]">{help}</p>
    </div>
  );
}

function DialogHeader({ title, sub }: { title: string; sub: string }) {
  return (
    <div className="flex items-center gap-4">
      <span aria-hidden className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF] text-[20px]">
        👤
      </span>
      <div className="min-w-0">
        <h2 className="text-[15px] font-bold text-[#1D1D1F]">{title}</h2>
        <p className="text-[12px] text-[#6E6E73]">{sub}</p>
      </div>
    </div>
  );
}

function AddUserDialog({
  api,
  networks,
  minPassword,
  onClose,
  onDone,
}: {
  api: Api;
  networks: Networks;
  minPassword: number;
  onClose: () => void;
  onDone: (username: string) => void;
}) {
  const { t } = useLang();
  const errText = useUserError();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [roles, setRoles] = useState<Record<string, Role>>(() => (networks[0] ? { [networks[0].id]: 'technician' } : {}));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ready = username.trim().length >= 3 && [...password].length >= minPassword && Object.keys(roles).length > 0;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const u = await api.createUser(username.trim(), password, roles);
      onDone(u.username);
    } catch (err) {
      setError(errText(err, minPassword));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal label={t('Adicionar usuário')} onClose={onClose} width={520}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <DialogHeader title={t('Adicionar usuário')} sub={t('A pessoa entra com este nome e a senha que você definir agora.')} />
        <div>
          <label htmlFor="new-username" className="mb-1 block text-[12px] font-semibold text-[#1D1D1F]">
            {t('Nome de usuário')}
          </label>
          <input
            id="new-username"
            autoComplete="off"
            autoFocus
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className={input}
          />
          <p className="mt-1 text-[11.5px] text-[#6E6E73]">{t('Sem espaços. É o que a pessoa digita na tela de entrada.')}</p>
        </div>
        <PasswordField
          id="new-password"
          label={t('Senha inicial')}
          value={password}
          onChange={setPassword}
          help={`${t('Mínimo de ')}${minPassword}${t(' caracteres. Entregue pessoalmente. No primeiro acesso o ASM pede para a pessoa trocar.')}`}
        />
        <RolePicker networks={networks} roles={roles} onChange={setRoles} />
        {error && (
          <p role="alert" className="rounded-lg bg-[#FFE5E3] px-3 py-2 text-[12.5px] text-[#D70015]">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className={btn} onClick={onClose}>
            {t('Cancelar')}
          </button>
          <button type="submit" className={btnPrimary} disabled={!ready || busy}>
            {busy ? t('Adicionando…') : t('Adicionar')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function EditUserDialog({
  api,
  user,
  networks,
  minPassword,
  onClose,
  onDone,
}: {
  api: Api;
  user: UserInfo;
  networks: Networks;
  minPassword: number;
  onClose: () => void;
  onDone: (msg: string) => void;
}) {
  const { t } = useLang();
  const errText = useUserError();
  const [roles, setRoles] = useState<Record<string, Role>>(() =>
    Object.fromEntries(Object.entries(user.roles).filter(([id]) => networks.some((n) => n.id === id))),
  );
  const [resetting, setResetting] = useState(false);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const changed =
    Object.keys(roles).length !== Object.keys(user.roles).length || Object.entries(roles).some(([id, r]) => user.roles[id] !== r);

  async function run(f: () => Promise<void>, msg: string) {
    setBusy(true);
    setError(null);
    try {
      await f();
      onDone(msg);
    } catch (err) {
      setError(errText(err, minPassword));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal label={`${t('Editar')} ${user.username}`} onClose={onClose} width={520}>
      <div className="flex flex-col gap-4">
        <DialogHeader
          title={`${t('Editar')} ${user.username}`}
          sub={user.disabled ? t('Desativado: não consegue entrar.') : t('As mudanças valem na hora, inclusive para quem já está usando.')}
        />
        <RolePicker networks={networks} roles={roles} onChange={setRoles} />
        <div className="rounded-[10px] border border-[#E5E5EA] bg-white p-3">
          {resetting ? (
            <div className="flex flex-col gap-2">
              <PasswordField
                id="reset-password"
                label={t('Senha nova')}
                value={password}
                onChange={setPassword}
                help={`${t('Mínimo de ')}${minPassword}${t(' caracteres. A pessoa sai na hora, entra com esta senha e troca por outra.')}`}
              />
              <div className="flex justify-end gap-2">
                <button type="button" className={btn} onClick={() => setResetting(false)}>
                  {t('Cancelar')}
                </button>
                <button
                  type="button"
                  className={btnPrimary}
                  disabled={busy || [...password].length < minPassword}
                  onClick={() =>
                    void run(() => api.resetUserPassword(user.id, password), `${t('Senha de ')}${user.username}${t(' redefinida.')}`)
                  }
                >
                  {t('Redefinir senha')}
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex-1 text-[12px] text-[#6E6E73]">{t('Esqueceu a senha ou saiu da equipe?')}</span>
              <button type="button" className={btn} onClick={() => setResetting(true)}>
                {t('Redefinir senha…')}
              </button>
              <button
                type="button"
                disabled={busy}
                className={user.disabled ? btn : `${btn} text-[#D70015]`}
                onClick={() =>
                  void run(
                    () => api.setUserDisabled(user.id, !user.disabled),
                    user.disabled ? `${user.username}${t(' reativado.')}` : `${user.username}${t(' desativado. A sessão dele caiu na hora.')}`,
                  )
                }
              >
                {user.disabled ? t('Reativar') : t('Desativar')}
              </button>
            </div>
          )}
        </div>
        {error && (
          <p role="alert" className="rounded-lg bg-[#FFE5E3] px-3 py-2 text-[12.5px] text-[#D70015]">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className={btn} onClick={onClose}>
            {t('Fechar')}
          </button>
          <button
            type="button"
            className={btnPrimary}
            disabled={!changed || busy || Object.keys(roles).length === 0}
            onClick={() => void run(() => api.setUserRoles(user.id, roles), `${t('Papéis de ')}${user.username}${t(' salvos.')}`)}
          >
            {t('Salvar papéis')}
          </button>
        </div>
      </div>
    </Modal>
  );
}
