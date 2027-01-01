import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type AISettings, type AnalysisSession } from '../api';
import { LangProvider } from '../i18n/i18n';
import { AnalysisDialog, costText, cvesIn, privateWarning } from './AnalysisDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const level = (id: 'rapida' | 'padrao' | 'profunda', model: string, cves: number, fallback: boolean, pt: string) => ({
  id,
  model,
  max_cves: cves,
  desc_len: 300,
  effort: 'low',
  max_tokens: 8000,
  out_guess: 3000,
  fallback,
  title: { pt, en: pt },
  summary: { pt: `resumo ${pt}`, en: `summary ${pt}` },
});

const settings: AISettings = {
  enabled: true,
  key_source: 'db',
  can_store: true,
  can_manage: false,
  levels: [
    level('rapida', 'claude-haiku-5-5', 10, false, 'Rápida'),
    level('padrao', 'claude-sonnet-5-5', 20, true, 'Padrão'),
    level('profunda', 'claude-opus-5-5', 30, true, 'Profunda'),
  ],
  scan_model: 'claude-opus-5-5',
  prices_date: '2026-12-19',
  prices: [
    { model: 'claude-haiku-5-5', in: 0.1, out: 0.5 },
    { model: 'claude-sonnet-5-5', in: 2, out: 10 },
    { model: 'claude-opus-5-5', in: 4, out: 20 },
  ],
};

const session: AnalysisSession = {
  id: 's1',
  state: 'nvd',
  network_id: 'net_default',
  device_id: 'd1',
  device_name: 'Câmera da sala',
  lang: 'pt',
  queries: ['hikvision ds-2cd'],
  query_index: 0,
  waiting: false,
  notes: [],
  dossier: ['Tipo detectado: Câmera', 'Fabricante (pelo prefixo do MAC ou anúncios na rede): Hikvision'],
  candidates: 0,
  level: 'padrao',
  fixed_bytes: 4000,
  known: ['Câmera da sala'],
  system_prompt: 'Você ajuda um técnico.',
  schema: '{"type":"object"}',
};

const ready: AnalysisSession = {
  ...session,
  state: 'ready',
  candidates: 2,
  notes: ['Busca "hikvision ds-2cd": 2 resultado(s) no NVD.'],
  texts: {
    rapida: 'Aparelho\nCVE-2023-1111 | CVSS 9.8',
    padrao: 'Aparelho\nCVE-2023-1111 | CVSS 9.8\nCVE-2022-2222 | CVSS 5.0',
    profunda: 'Aparelho\nCVE-2023-1111 | CVSS 9.8\nCVE-2022-2222 | CVSS 5.0',
  },
};

type Call = { url: string; method: string; body?: string };

function fetcher(routes: (c: Call) => Response | undefined) {
  const calls: Call[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const c = { url: String(input), method: init?.method ?? 'GET', body: init?.body as string | undefined };
    calls.push(c);
    return routes(c) ?? new Response(null, { status: 404 });
  });
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

describe('ajudantes da revisão', () => {
  it('acha dado privado, conta CVEs e escreve o custo como o original', () => {
    expect(privateWarning('nada aqui', ['Câmera da sala'], true)).toBe('');
    expect(privateWarning('Nome: câmera da sala', ['Câmera da sala'], true)).toContain('"Câmera da sala"');
    expect(privateWarning('ip 192.168.0.10', [], true)).toContain('IP da rede local (192.168.0.10)');
    expect(privateWarning('mac AA:BB:CC:DD:EE:FF', [], false)).toContain('looks like a MAC (AA:BB:CC:DD:EE:FF)');
    expect(privateWarning('ip 8.8.8.8', ['abc'], true)).toBe('');
    expect(cvesIn('CVE-2023-1111 e cve-2023-1111 e CVE-2020-12345')).toBe(2);
    expect(costText(0.004, true)).toBe('menos de US$ 0,01');
    expect(costText(0.1234, true)).toBe('US$ 0,12');
  });
});

describe('AnalysisDialog', () => {
  it('com a IA desligada, oferece abrir os Ajustes e não busca nada', async () => {
    const onOpen = vi.fn();
    const { calls, api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings')) return json({ ...settings, enabled: false });
      if (c.url.endsWith('/analysis')) return json({ error: 'ai_off' }, 409);
    });
    render(
      <LangProvider initial="pt">
        <AnalysisDialog api={api} deviceId="d1" deviceName="Câmera" onClose={() => undefined} onOpenSettings={onOpen} />
      </LangProvider>,
    );
    expect(await screen.findByText(/A análise com Claude está desligada/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Abrir Ajustes' }));
    expect(onOpen).toHaveBeenCalled();
    expect(calls.filter((c) => c.url.includes('/send'))).toHaveLength(0);
  });

  it('busca no NVD, revisa, edita e envia exatamente o texto aprovado', async () => {
    let state: AnalysisSession = session;
    const onSaved = vi.fn();
    const { calls, api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings')) return json(settings);
      if (c.url.endsWith('/api/devices/d1/analysis') && c.method === 'POST') return json(state);
      if (c.url.endsWith('/api/ai/analyses/s1') && c.method === 'GET') return json(state);
      if (c.url.endsWith('/api/ai/analyses/s1/send')) {
        const b = JSON.parse(c.body ?? '{}');
        state = { ...ready, state: 'sending', last_text: b.text, sent_level: b.level };
        return json(state, 202);
      }
      if (c.url.endsWith('/api/ai/analyses/s1') && c.method === 'DELETE') return new Response(null, { status: 204 });
    });
    const { unmount } = render(
      <LangProvider initial="pt">
        <AnalysisDialog api={api} deviceId="d1" deviceName="Câmera da sala" onClose={() => undefined} onSaved={onSaved} />
      </LangProvider>,
    );
    expect(await screen.findByText(/Buscando CVEs candidatas no NVD \(1 de 1\): "hikvision ds-2cd"/)).toBeInTheDocument();
    expect(screen.getByTestId('analysis-body').textContent).toContain('Tipo detectado: Câmera');
    expect(screen.getByRole('button', { name: 'Revisar e enviar...' })).toBeDisabled();

    state = ready;
    await waitFor(() => expect(screen.getByText(/2 CVE\(s\) candidata\(s\) encontrada\(s\)/)).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.getByText(/nível Padrão\)/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Revisar e enviar...' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Revisar e enviar...' }));

    const box = screen.getByLabelText(/MENSAGEM PARA O CLAUDE/) as HTMLTextAreaElement;
    expect(box.value).toBe(ready.texts!.padrao);
    expect(screen.getByTestId('private-warning').textContent).toContain('Não encontrei IP, MAC nem nomes');
    expect(screen.getByTestId('review-meta').textContent).toMatch(/2 CVE\(s\)/);
    expect(screen.getByRole('radio', { name: /Padrão/ })).toHaveAttribute('aria-checked', 'true');

    // Editar: marca EDITADA e avisa do nome do aparelho no texto.
    fireEvent.change(box, { target: { value: ready.texts!.padrao + '\nNome: Câmera da sala' } });
    expect(screen.getByText(/EDITADA/)).toBeInTheDocument();
    expect(screen.getByTestId('private-warning').textContent).toContain('"Câmera da sala"');

    // Trocar de nível com texto editado pergunta antes; Manter meu texto troca só o modelo.
    fireEvent.click(screen.getByRole('radio', { name: /Rápida/ }));
    const dlg = screen.getByRole('alertdialog');
    expect(dlg.textContent).toContain('O nível Rápida envia até 10 CVEs');
    fireEvent.click(within(dlg).getByRole('button', { name: 'Manter meu texto' }));
    expect(screen.getByRole('radio', { name: /Rápida/ })).toHaveAttribute('aria-checked', 'true');
    expect(box.value).toContain('Nome: Câmera da sala');

    // Instruções fixas mostram modelo, destino e system prompt.
    fireEvent.click(screen.getByRole('button', { name: /Instruções fixas do app/ }));
    expect(screen.getByText(/Modelo: claude-haiku-5-5/).textContent).toContain('sem modelo reserva');

    fireEvent.click(screen.getByRole('button', { name: 'Enviar ao Claude' }));
    await screen.findByText(/Aguardando o Claude/);
    const sent = calls.find((c) => c.url.endsWith('/send'));
    expect(JSON.parse(sent!.body!)).toEqual({ level: 'rapida', text: ready.texts!.padrao + '\nNome: Câmera da sala' });

    state = {
      ...state,
      state: 'done',
      result: {
        summary: 'A câmera tem falha grave conhecida.',
        findings: [
          {
            cve_id: 'CVE-2023-1111',
            applies: 'provavel',
            reason: 'O modelo bate.',
            plain_explanation: 'Quem está na rede controla a câmera.',
            recommendation: 'Atualize o firmware.',
            cvss: 9.8,
            severity: 'CRITICAL',
          },
        ],
        general_recommendations: ['Feche o Telnet.'],
        not_verified: ['Versão do firmware.'],
        dropped: ['CVE-2020-9999'],
        level: 'rapida',
        served_model: 'claude-haiku-5-5',
        cost_usd: 0.0021,
        yes: 0,
        likely: 1,
        sent: 2,
        analysis_id: 7,
        saved: true,
      },
    };
    await waitFor(() => expect(screen.getByText(/gravada no histórico do aparelho/)).toBeInTheDocument(), { timeout: 3000 });
    // O aviso sai num efeito, que pode rodar logo depois de o texto aparecer.
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    const body = screen.getByTestId('analysis-body').textContent ?? '';
    expect(body).toContain('Feche o Telnet.');
    expect(body).toContain('Descartadas por não estarem na lista enviada: CVE-2020-9999');
    expect(body).toContain('Custo desta análise: US$ 0,002');
    expect(screen.getByText('9.8 crítica')).toBeInTheDocument();
    expect(screen.getByText(/0 se aplica\(m\), 1 provável\(is\), de 2 candidata\(s\)/)).toBeInTheDocument();
    fireEvent.click(screen.getByText('CVE-2023-1111'));
    expect(screen.getByText('O modelo bate.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Ver CVE no site do NVD/ })).toHaveAttribute('href', 'https://nvd.nist.gov/vuln/detail/CVE-2023-1111');
    expect(screen.queryByRole('button', { name: 'Revisar e enviar...' })).toBeNull();

    // Fechar a janela encerra a sessão no servidor.
    act(() => unmount());
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.url.endsWith('/api/ai/analyses/s1'))).toBe(true));
  });

  it('mostra a falha do envio e deixa reenviar com o último texto', async () => {
    const failed: AnalysisSession = { ...ready, error: 'o Claude recusou esta análise.', last_text: 'meu texto CVE-2023-1111', sent_level: 'profunda' };
    const { api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings')) return json(settings);
      if (c.url.endsWith('/analysis')) return json(failed);
    });
    render(
      <LangProvider initial="en">
        <AnalysisDialog api={api} deviceId="d1" deviceName="Camera" onClose={() => undefined} />
      </LangProvider>,
    );
    expect(await screen.findByText(/o Claude recusou esta análise/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Review and send...' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Review and send...' }));
    expect((screen.getByRole('textbox') as HTMLTextAreaElement).value).toBe('meu texto CVE-2023-1111');
    expect(screen.getByRole('radio', { name: /Profunda/ })).toHaveAttribute('aria-checked', 'true');
  });

  it('aparelho sem modelo (listas nulas do servidor) não derruba a tela', async () => {
    const bare = { ...session, queries: null, notes: null, known: null } as unknown as AnalysisSession;
    const { api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings')) return json(settings);
      if (c.url.endsWith('/analysis')) return json(bare);
      if (c.url.endsWith('/api/ai/analyses/s1')) return json({ ...ready, queries: null, candidates: 0, notes: ['Sem modelo nem software identificado: não houve busca no NVD.'] });
    });
    render(
      <LangProvider initial="en">
        <AnalysisDialog api={api} deviceId="d1" deviceName="Router" onClose={() => undefined} />
      </LangProvider>,
    );
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId('analysis-step').textContent).toContain('Sem modelo nem software'), { timeout: 3000 });
  });
});

