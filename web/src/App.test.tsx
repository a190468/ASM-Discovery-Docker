import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('App', () => {
  it('mostra servidor online quando /healthz responde 200', async () => {
    const fetchFn = vi.fn().mockResolvedValue(
      jsonResponse({ status: 'ok', version: 'v0.1.0', commit: 'abc123', time: '2026-12-17T12:00:00Z' }),
    );
    render(<App fetchFn={fetchFn} />);

    expect(await screen.findByText('Servidor online')).toBeInTheDocument();
    expect(screen.getByText(/v0\.1\.0, abc123/)).toBeInTheDocument();
    expect(fetchFn).toHaveBeenCalledWith('/healthz', expect.anything());
  });

  it('mostra erro quando /healthz falha', async () => {
    const fetchFn = vi.fn().mockResolvedValue(jsonResponse({}, 503));
    render(<App fetchFn={fetchFn} />);

    expect(await screen.findByRole('alert')).toHaveTextContent('healthz devolveu 503');
  });
});
