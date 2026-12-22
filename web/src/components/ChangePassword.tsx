import { useState, type FormEvent } from 'react';
import { ApiError, type Api, type Me } from '../api';
import { useLang } from '../i18n/i18n';
import { LangToggle } from './LangToggle';

// Igual ao authz.MinPasswordLen do servidor.
const MIN = 12;

const field =
  'mb-4 w-full rounded-lg border border-[#D2D2D7] px-3 py-2 text-[14px] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25';

/**
 * Troca de senha obrigatória: aparece depois do login de quem o dono do
 * servidor criou ou teve a senha redefinida. Até trocar, o servidor recusa o
 * resto da API (password_change_required).
 */
export function ChangePassword({ api, me, onDone, onLogout }: { api: Api; me: Me; onDone: (me: Me) => void; onLogout: () => void }) {
  const { t } = useLang();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if ([...next].length < MIN) {
      setError(`${t('A senha precisa ter pelo menos ')}${MIN}${t(' caracteres.')}`);
      return;
    }
    if (next !== again) {
      setError(t('As duas senhas novas não são iguais.'));
      return;
    }
    setBusy(true);
    try {
      onDone(await api.changePassword(current, next));
    } catch (err) {
      const code = err instanceof ApiError ? err.code : '';
      setError(
        code === 'wrong_password'
          ? t('A senha atual não confere.')
          : code === 'same_password'
            ? t('A senha nova precisa ser diferente da atual.')
            : code === 'weak_password'
              ? `${t('A senha precisa ter pelo menos ')}${MIN}${t(' caracteres.')}`
              : code === 'long_password'
                ? t('A senha é longa demais.')
                : t('Não consegui falar com o servidor.'),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#F5F5F7] p-6">
      <form onSubmit={submit} className="w-full max-w-sm rounded-xl border border-[#E5E5EA] bg-white p-7 shadow-sm" aria-labelledby="pw-title">
        <div className="mb-5 flex items-start justify-between gap-4">
          <div>
            <h1 id="pw-title" className="text-xl font-semibold text-[#1D1D1F]">
              {t('Crie sua senha')}
            </h1>
            <p className="mt-1 text-[13px] text-[#6E6E73]">
              {t('Olá, ')}
              <b>{me.user.username}</b>
              {t('. Você entrou com uma senha provisória. Troque por uma que só você saiba antes de continuar.')}
            </p>
          </div>
          <LangToggle />
        </div>
        <label className="mb-1 block text-[13px] font-medium text-[#1D1D1F]" htmlFor="pw-current">
          {t('Senha provisória')}
        </label>
        <input
          id="pw-current"
          type="password"
          autoComplete="current-password"
          autoFocus
          required
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          className={field}
        />
        <label className="mb-1 block text-[13px] font-medium text-[#1D1D1F]" htmlFor="pw-new">
          {t('Senha nova')}
        </label>
        <input
          id="pw-new"
          type="password"
          autoComplete="new-password"
          required
          value={next}
          onChange={(e) => setNext(e.target.value)}
          className={field}
        />
        <label className="mb-1 block text-[13px] font-medium text-[#1D1D1F]" htmlFor="pw-again">
          {t('Repita a senha nova')}
        </label>
        <input
          id="pw-again"
          type="password"
          autoComplete="new-password"
          required
          value={again}
          onChange={(e) => setAgain(e.target.value)}
          className={field}
        />
        <p className="-mt-2 mb-4 text-[12px] text-[#6E6E73]">
          {t('Pelo menos ')}
          {MIN}
          {t(' caracteres. Uma frase com 3 ou 4 palavras é fácil de lembrar e difícil de adivinhar.')}
        </p>
        {error && (
          <p role="alert" className="mb-4 rounded-lg bg-[#FFE5E3] px-3 py-2 text-[13px] text-[#D70015]">
            {error}
          </p>
        )}
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded-lg bg-[#1468E8] py-2 text-[14px] font-semibold text-white hover:bg-[#0F5BCC] disabled:opacity-60"
        >
          {busy ? t('Salvando…') : t('Salvar e entrar')}
        </button>
        <button type="button" onClick={onLogout} className="mt-3 w-full text-[12.5px] text-[#6E6E73] hover:underline">
          {t('Sair')}
        </button>
      </form>
    </main>
  );
}
