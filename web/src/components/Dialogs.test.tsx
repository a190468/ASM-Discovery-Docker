import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { LangProvider } from '../i18n/i18n';
import { FontDialog, Modal } from './Dialogs';

describe('Modal', () => {
  it('fecha com Esc e com clique fora, mas não com clique dentro', () => {
    const onClose = vi.fn();
    render(
      <Modal label="Teste" onClose={onClose}>
        <p>conteúdo</p>
      </Modal>,
    );
    const dialog = screen.getByRole('dialog', { name: 'Teste' });
    fireEvent.mouseDown(screen.getByText('conteúdo'));
    fireEvent.mouseDown(dialog);
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);

    const backdrop = dialog.parentElement!;
    expect(backdrop).toHaveAttribute('role', 'presentation');
    fireEvent.mouseDown(backdrop);
    expect(onClose).toHaveBeenCalledTimes(2);
  });
});

describe('FontDialog', () => {
  it('cada opção de fonte tem nome acessível vindo do texto do rótulo', () => {
    render(
      <LangProvider>
        <FontDialog font="" size="" onSave={vi.fn()} onClose={vi.fn()} />
      </LangProvider>,
    );
    const radios = screen.getAllByRole('radio');
    expect(radios.length).toBeGreaterThan(3);
    for (const r of radios) expect(r).toHaveAccessibleName(/\S/);
  });
});
