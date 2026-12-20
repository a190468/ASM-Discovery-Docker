import { useState, type FormEvent } from 'react';
import { ApiError, type Api, type Me } from '../api';
import { useLang } from '../i18n/i18n';
import { LangToggle } from './LangToggle';

/** Tela de login local (usuário e senha; sessão em cookie HttpOnly). */
export function Login({ api, onLogin, notice }: { api: Api; onLogin: (me: Me) => void; notice?: string }) {
  const { t, lang } = useLang();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onLogin(await api.login(username.trim(), password));
    } catch (err) {
      setPassword('');
      if (err instanceof ApiError && err.code === 'invalid_credentials') {
        setError(t('Usuário ou senha incorretos.'));
      } else if (err instanceof ApiError && err.code === 'locked') {
        const until = typeof err.body.until === 'string' ? new Date(err.body.until) : null;
        setError(t('Muitas tentativas. Tente de novo depois de ') + (until ? until.toLocaleTimeString(lang === 'pt' ? 'pt-BR' : 'en') : '…'));
      } else {
        setError(t('Não consegui falar com o servidor.'));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#F5F5F7] p-6">
      <form
        onSubmit={submit}
        className="w-full max-w-sm rounded-xl border border-[#E5E5EA] bg-white p-7 shadow-sm"
        aria-labelledby="login-title"
      >
        <div className="mb-6 flex items-start justify-between gap-4">
          <div>
            <h1 id="login-title" className="text-xl font-semibold text-[#1D1D1F]">
              ASM - Discovery
            </h1>
            <p className="mt-1 text-[13px] text-[#6E6E73]">{t('Descubra e acompanhe os aparelhos da sua rede')}</p>
          </div>
          <LangToggle />
        </div>
        <label className="mb-1 block text-[13px] font-medium text-[#1D1D1F]" htmlFor="username">
          {t('Usuário')}
        </label>
        <input
          id="username"
          name="username"
          autoComplete="username"
          autoFocus
          required
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          className="mb-4 w-full rounded-lg border border-[#D2D2D7] px-3 py-2 text-[14px] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
        />
        <label className="mb-1 block text-[13px] font-medium text-[#1D1D1F]" htmlFor="password">
          {t('Senha')}
        </label>
        <input
          id="password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="mb-5 w-full rounded-lg border border-[#D2D2D7] px-3 py-2 text-[14px] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
        />
        {notice && !error && (
          <p role="status" className="mb-4 rounded-lg bg-[#FFF4E5] px-3 py-2 text-[13px] leading-[18px] text-[#8A4B00]" data-testid="login-notice">
            {notice}
          </p>
        )}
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
          {busy ? t('Entrando…') : t('Entrar')}
        </button>
      </form>
    </main>
  );
}

/** Banco sem administrador: orienta o primeiro acesso pela linha de comando. */
export function SetupNeeded() {
  const { t } = useLang();
  return (
    <main className="flex min-h-screen items-center justify-center bg-[#F5F5F7] p-6">
      <section className="w-full max-w-lg rounded-xl border border-[#E5E5EA] bg-white p-7 shadow-sm">
        <div className="mb-4 flex items-start justify-between gap-4">
          <h1 className="text-xl font-semibold text-[#1D1D1F]">{t('Primeiro acesso')}</h1>
          <LangToggle />
        </div>
        <p className="mb-3 text-[14px] text-[#1D1D1F]">{t('Ainda não há administrador. No host do servidor, rode:')}</p>
        <pre className="mb-3 overflow-x-auto rounded-lg bg-[#1D1D1F] px-4 py-3 font-mono text-[13px] text-[#F2F2F7]">
          scripts/primeiro-acesso.sh
        </pre>
        <p className="text-[13px] text-[#6E6E73]">{t('Depois recarregue esta página.')}</p>
      </section>
    </main>
  );
}
