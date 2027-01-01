import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { LangProvider } from '../i18n/i18n';
import { FontDialog } from './FontDialog';

describe('FontDialog', () => {
  const show = (onSave = vi.fn(async () => true), onTab = vi.fn()) => {
    render(
      <LangProvider initial="pt">
        <FontDialog font="" size="" onSave={onSave} onClose={vi.fn()} onTab={onTab} />
      </LangProvider>,
    );
    return { onSave, onTab };
  };

  it('cada opção de fonte tem nome acessível vindo do texto do rótulo', () => {
    show();
    const radios = screen.getAllByRole('radio');
    expect(radios.length).toBeGreaterThan(3);
    for (const r of radios) expect(r).toHaveAccessibleName(/\S/);
  });

  it('é uma aba de Ajustes e leva às outras', () => {
    const { onTab } = show();
    expect(screen.getByRole('tab', { name: 'Fonte e tamanho' })).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(screen.getByRole('tab', { name: 'Parâmetros' }));
    expect(onTab).toHaveBeenCalledWith('params');
  });

  it('confirma quando salvou e some com a confirmação na próxima mudança', async () => {
    const { onSave } = show();
    fireEvent.click(screen.getByRole('radio', { name: 'Grande' }));
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Fonte e tamanho salvos.');
    expect(onSave).toHaveBeenCalledWith('', 'g');
    fireEvent.click(screen.getByRole('radio', { name: 'Pequeno' }));
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('avisa quando o servidor não gravou e deixa tentar de novo', async () => {
    show(vi.fn(async () => false));
    fireEvent.click(screen.getByRole('radio', { name: 'Grande' }));
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Não consegui falar com o servidor.');
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByRole('button', { name: 'Salvar' })).toBeEnabled();
  });
});
