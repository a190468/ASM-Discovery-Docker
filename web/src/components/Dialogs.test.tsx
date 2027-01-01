import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Modal } from './Dialogs';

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
