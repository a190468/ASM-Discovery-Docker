import { useEffect, useState } from 'react';
import { ApiError, type AIKeyTest, type AISettings, type Api } from '../api';
import icAjustes from '../assets/topbar/ajustes.png';
import { useLang, type Lang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';
import { SettingsTabs, type SettingsTab } from './ParamsDialog';

/** Formata dólares no idioma da tela. Abaixo de 1 centavo mostra mais casas. */
export function usd(v: number, lang: Lang, digits = 2): string {
  return 'US$ ' + v.toLocaleString(lang === 'pt' ? 'pt-BR' : 'en', { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

/** Texto do resultado do teste da chave (ApiUsageWindow.OnKeyResult). */
export function keyTestText(r: AIKeyTest, t: (s: string) => string): { text: string; ok: boolean } {
  switch (r.state) {
    case 'ok':
      return { text: t('Válida (testada agora)'), ok: true };
    case 'invalid':
      return { text: `${t('Recusada pela API (HTTP ')}${r.status ?? ''})`, ok: false };
    case 'no_key':
      return { text: t('Nenhuma chave guardada.'), ok: false };
  }
  return { text: r.status ? `${t('Não deu para testar (HTTP ')}${r.status})` : t('Sem conexão para testar'), ok: false };
}

/**
 * Ajustes da análise com Claude (SettingsWindow da v0.8.5), na engrenagem da
 * barra de cima. O original guardava a chave no Keychain do Mac; aqui ela fica
 * cifrada no banco do servidor e só o dono do servidor muda.
 */
export function AISettingsDialog({
  api,
  onClose,
  onChanged,
  onTab,
}: {
  api: Api;
  onClose: () => void;
  onChanged: (s: AISettings) => void;
  /** Com onTab, mostra as abas da janela Ajustes (Parâmetros | Fonte e tamanho | Análise com Claude). */
  onTab?: (t: SettingsTab) => void;
}) {
  const { t, lang } = useLang();
  const [st, setSt] = useState<AISettings | null>(null);
  const [loadErr, setLoadErr] = useState(false);
  const [key, setKey] = useState('');
  const [confirmPrefix, setConfirmPrefix] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [test, setTest] = useState<AIKeyTest | null>(null);

  useEffect(() => {
    api
      .aiSettings()
      .then(setSt)
      .catch(() => setLoadErr(true));
  }, [api]);

  async function apply(go: () => Promise<AISettings>) {
    setBusy(true);
    setErr('');
    try {
      const s = await go();
      setSt(s);
      onChanged(s);
      return true;
    } catch (e) {
      if (e instanceof ApiError && e.code === 'bad_key') setErr(t('Essa chave não parece válida: cole a chave inteira, sem espaços.'));
      else if (e instanceof ApiError && e.code === 'no_vault') setErr(t('O servidor está sem chave mestra para guardar a chave. Veja o aviso acima.'));
      else if (e instanceof ApiError && e.status === 403) setErr(t('Só o dono do servidor muda estes ajustes.'));
      else setErr(t('Não consegui falar com o servidor.'));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function saveKey() {
    const k = key.trim();
    if (!k) {
      setErr(t('Cole a chave no campo antes de guardar.'));
      return;
    }
    if (!k.startsWith('sk-ant-') && !confirmPrefix) {
      setConfirmPrefix(true);
      return;
    }
    if (await apply(() => api.setAIKey(k))) {
      setKey('');
      setConfirmPrefix(false);
      setTest(null);
    }
  }

  async function runTest() {
    setBusy(true);
    setTest(null);
    try {
      setTest(await api.testAIKey());
    } catch {
      setTest({ state: 'error' });
    } finally {
      setBusy(false);
    }
  }

  const can = !!st?.can_manage;
  const hasKey = !!st && st.key_source !== 'none';
  const testRes = test ? keyTestText(test, t) : null;
  const info: [string, string][] = [
    [
      t('Como funciona'),
      t(
        'Na lista ou no Histórico, Analisar aparelho busca no NVD (o catálogo público de falhas conhecidas, as CVEs) o que existe para o fabricante e o modelo do aparelho. Antes de enviar, o ASM mostra exatamente o texto que vai para o Claude, e você pode editar. Nada sai sem o seu clique.',
      ),
    ],
    [t('O que vai'), t('Tipo, fabricante, modelo, software anunciado, serviços e portas abertas, e a lista de CVEs.')],
    [t('O que nunca vai'), t('MAC, IP, nomes dos aparelhos, nome da rede Wi-Fi e o que você digitou.')],
    [
      t('Chave e custo'),
      t(
        'A chave é da sua conta na Anthropic (crie em console.anthropic.com). Ela fica cifrada no servidor do ASM e nunca volta para a tela. Cada análise sai na sua conta, em geral de US$ 0,05 a 0,30; o Scan ativo, de US$ 0,20 a 1,50.',
      ),
    ],
  ];

  return (
    <Modal label={t('Análise de vulnerabilidade com Claude')} onClose={() => !busy && onClose()} width={600}>
      {onTab && <SettingsTabs tab="ai" onTab={onTab} />}
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF]">
          <img src={icAjustes} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Análise de vulnerabilidade com Claude')}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('Desligada por padrão. A chave da API fica com você.')}</p>
        </div>
      </div>

      {loadErr && <p className="mt-3 text-[12px] text-[#D70015]">{t('Não consegui falar com o servidor.')}</p>}

      {st && (
        <div className="mt-4 rounded-lg border border-[#E5E5EA] bg-white px-3 py-3" data-testid="ai-settings-card">
          <button
            type="button"
            role="switch"
            aria-checked={st.enabled}
            disabled={!can || busy}
            onClick={() => void apply(() => api.setAIEnabled(!st.enabled))}
            className="flex w-full items-center gap-2.5 text-left disabled:cursor-default"
          >
            <span
              aria-hidden
              className={`relative h-5 w-[34px] shrink-0 rounded-full transition-colors ${st.enabled ? 'bg-[#30D158]' : 'bg-[#D1D1D6]'} ${
                can ? '' : 'opacity-60'
              }`}
            >
              <span
                className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-[0_0.5px_1.5px_rgba(0,0,0,0.25)] transition-[left] ${
                  st.enabled ? 'left-4' : 'left-0.5'
                }`}
              />
            </span>
            <span className="text-[13px] font-semibold text-[#1D1D1F]">{t('Ligar a análise com Claude')}</span>
          </button>
          <p className="mt-1 text-[12px] leading-[18px] text-[#6E6E73]">
            {st.enabled
              ? t('Ligada: os técnicos podem usar Analisar aparelho e Scan ativo, sempre revisando antes o que vai ser enviado.')
              : t('Desligada: nenhum dado da rede vai para a Anthropic.')}
          </p>

          <div className="mt-3 border-t border-[#EDEDF0] pt-3">
            <div className="flex items-center gap-2 text-[13px]">
              <span className="font-semibold text-[#1D1D1F]">{t('Chave da API')}</span>
              <span aria-hidden className={`h-2 w-2 rounded-full ${hasKey ? 'bg-[#30D158]' : 'bg-[#C7C7CC]'}`} />
              <span className="text-[#424245]" data-testid="ai-key-status">
                {st.key_source === 'db' && `${t('Guardada no servidor, cifrada')}${st.key_masked ? `: ${st.key_masked}` : ''}`}
                {st.key_source === 'env' && `${t('Definida no servidor (ANTHROPIC_API_KEY)')}${st.key_masked ? `: ${st.key_masked}` : ''}`}
                {st.key_source === 'none' && t('Nenhuma chave guardada.')}
              </span>
            </div>
            {st.key_error && (
              <p className="mt-1.5 rounded-lg bg-[#FFF4E5] px-3 py-2 text-[12px] text-[#8A4B00]">
                {t('A chave guardada não abre com a chave mestra atual do servidor (ela foi trocada). Cole a chave da API de novo.')}
              </p>
            )}
            {can && !st.can_store && (
              <p className="mt-1.5 rounded-lg bg-[#FFF4E5] px-3 py-2 text-[12px] leading-[18px] text-[#8A4B00]" data-testid="ai-no-vault">
                {t('O servidor está sem chave mestra, então não dá para guardar a chave por aqui. Defina ASM_MASTER_KEY_FILE (ou ASM_MASTER_KEY, com 32 caracteres ou mais) no servidor e reinicie, ou ponha a chave em ANTHROPIC_API_KEY no arquivo .env.')}
                {st.vault_error ? ` (${st.vault_error})` : ''}
              </p>
            )}
            {can && st.can_store && (
              <div className="mt-2 flex items-center gap-2">
                <input
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  aria-label={t('Chave da API')}
                  placeholder="sk-ant-…"
                  value={key}
                  onChange={(e) => {
                    setKey(e.target.value);
                    setConfirmPrefix(false);
                  }}
                  className="h-7 min-w-0 flex-1 rounded-md border border-[#D2D2D7] bg-white px-2 font-mono text-[12.5px] outline-none focus:border-[#1E7BFF]"
                />
                <button type="button" className={btnPrimary} disabled={busy} onClick={() => void saveKey()}>
                  {confirmPrefix ? t('Guardar assim mesmo') : t('Guardar chave')}
                </button>
                {st.key_source === 'db' && (
                  <button type="button" className={btn} disabled={busy} onClick={() => void apply(api.deleteAIKey)}>
                    {t('Apagar chave')}
                  </button>
                )}
              </div>
            )}
            {confirmPrefix && (
              <p className="mt-1.5 text-[12px] text-[#8A4B00]">{t('Essa chave não começa com sk-ant-. Guardar assim mesmo?')}</p>
            )}
            {can && st.vault_source === 'generated' && (
              <p className="mt-1.5 text-[11.5px] leading-4 text-[#86868B]">
                {t('A chave mestra que cifra esta chave foi criada pelo servidor na pasta de dados. Para guardá-la separada dos backups do banco, use ASM_MASTER_KEY_FILE.')}
              </p>
            )}
            {!can && <p className="mt-1.5 text-[12px] text-[#6E6E73]">{t('Só o dono do servidor muda estes ajustes.')}</p>}
            <div className="mt-2 flex items-center gap-2">
              <button type="button" className={btn} disabled={busy || !hasKey} onClick={() => void runTest()}>
                {t('Testar chave')}
              </button>
              {testRes && (
                <span role="status" className={`text-[12.5px] ${testRes.ok ? 'text-[#1F8A3B]' : 'text-[#D70015]'}`} data-testid="ai-key-test">
                  {testRes.text}
                </span>
              )}
            </div>
          </div>
        </div>
      )}

      {st && (
        <div className="mt-4 grid grid-cols-2 gap-2">
          {info.map(([h, b]) => (
            <div key={h} className="rounded-lg border border-[#E5E5EA] bg-white px-3 py-2.5">
              <div className="text-[12.5px] font-semibold text-[#1D1D1F]">{h}</div>
              <p className="mt-0.5 text-[12px] leading-[17px] text-[#424245]">{b}</p>
            </div>
          ))}
        </div>
      )}

      {st && (
        <div className="mt-4 text-[12px] text-[#424245]" data-testid="ai-levels">
          <div className="mb-1 font-semibold text-[#1D1D1F]">{t('Níveis da análise e preço de cada modelo')}</div>
          <table className="w-full">
            <tbody>
              {st.levels.map((l) => {
                const p = st.prices.find((x) => x.model === l.model);
                return (
                  <tr key={l.id} className="border-t border-[#EDEDF0]">
                    <td className="py-1 pr-2 font-semibold text-[#1D1D1F]">{l.title[lang]}</td>
                    <td className="py-1 pr-2">{l.summary[lang]}</td>
                    <td className="py-1 text-right whitespace-nowrap">
                      {p ? `${usd(p.in, lang)} / ${usd(p.out, lang)}` : ''}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <p className="mt-1 text-[11.5px] leading-4 text-[#86868B]">
            {t('Preço em dólar por milhão de tokens enviados / recebidos. Token é um pedaço de texto de 3 a 4 letras; uma análise usa poucos milhares. Tabela de ')}
            {lang === 'pt' ? st.prices_date.split('-').reverse().join('/') : st.prices_date}.
          </p>
        </div>
      )}

      {err && (
        <p role="alert" className="mt-3 text-[12.5px] text-[#D70015]">
          {err}
        </p>
      )}
      <div className="mt-5 flex justify-end">
        <button type="button" className={btn} disabled={busy} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}
