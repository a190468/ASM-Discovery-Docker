import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Device } from '../api';
import { LangProvider } from '../i18n/i18n';
import { device } from '../test/fixtures';
import { DeviceList } from './DeviceList';

function setup(favorite: boolean, canEdit = true) {
  const d: Device = device({ id: 'd1', ip: '192.168.0.40', name: 'Echo', type: 'Dispositivo IoT', favorite });
  const fns = { onSelect: vi.fn(), onOpen: vi.fn(), onFavorite: vi.fn() };
  render(
    <LangProvider>
      <DeviceList devices={[d]} selected={null} emptyText="" {...fns} onFavorite={canEdit ? fns.onFavorite : undefined} />
    </LangProvider>,
  );
  return fns;
}

beforeEach(() => localStorage.clear());

describe('estrela de favorito', () => {
  it('clicar marca sem selecionar nem abrir o aparelho', () => {
    const { onSelect, onOpen, onFavorite } = setup(false);
    const star = screen.getByRole('button', { name: 'Favorito: Echo' });
    expect(star).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(star);
    fireEvent.doubleClick(star);
    fireEvent.keyDown(star, { key: 'Enter' });
    expect(onFavorite).toHaveBeenCalledExactlyOnceWith('d1', true);
    expect(onSelect).not.toHaveBeenCalled();
    expect(onOpen).not.toHaveBeenCalled();
  });

  it('clicar num favorito desmarca', () => {
    const { onFavorite } = setup(true);
    const star = screen.getByRole('button', { name: 'Favorito: Echo' });
    expect(star).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(star);
    expect(onFavorite).toHaveBeenCalledExactlyOnceWith('d1', false);
  });

  it('explica ao passar o mouse que não é a criticidade', () => {
    setup(false);
    expect(screen.getByRole('button', { name: 'Favorito: Echo' }).title).toMatch(/Marcar como favorito.*criticidade/);
  });

  it('quem só consulta vê a estrela, mas não clica', () => {
    setup(true, false);
    expect(screen.queryByRole('button', { name: 'Favorito: Echo' })).toBeNull();
    expect(screen.getByLabelText('Favorito')).toHaveTextContent('★');
  });
});
