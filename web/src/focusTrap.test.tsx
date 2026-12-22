import { fireEvent, render, screen } from '@testing-library/react';
import { StrictMode, useState } from 'react';
import { describe, expect, it } from 'vitest';
import { Modal } from './components/Dialogs';

function Page({ auto = false }: { auto?: boolean }) {
  const [a, setA] = useState(false);
  const [b, setB] = useState(false);
  return (
    <>
      <button onClick={() => setA(true)}>abrir</button>
      <button>atrás</button>
      {a && (
        <Modal label="A" onClose={() => !b && setA(false)}>
          <input aria-label="primeiro" />
          <button disabled>desligado</button>
          <button onClick={() => setB(true)}>abrir B</button>
          {auto && <input aria-label="auto" autoFocus />}
          <button>último</button>
          {b && (
            <Modal label="B" onClose={() => setB(false)}>
              <button>só B</button>
            </Modal>
          )}
        </Modal>
      )}
    </>
  );
}
const btn = (name: string) => screen.getByRole('button', { name });
const press = (name: string) => {
  btn(name).focus();
  fireEvent.click(btn(name));
};
const tab = (shiftKey = false) => fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Tab', shiftKey });
const esc = () => fireEvent.keyDown(window, { key: 'Escape' });

describe('foco nas janelas', () => {
  it('entra ao abrir, dá a volta com Tab e volta ao botão ao fechar', () => {
    render(<Page />);
    press('abrir');
    expect(screen.getByRole('dialog', { name: 'A' })).toHaveFocus();
    tab(true);
    expect(btn('último')).toHaveFocus();
    tab();
    expect(screen.getByLabelText('primeiro')).toHaveFocus();
    esc();
    expect(btn('abrir')).toHaveFocus();
  });

  it('não deixa o foco parar na página de trás', () => {
    render(<Page />);
    press('abrir');
    btn('atrás').focus();
    expect(screen.getByLabelText('primeiro')).toHaveFocus();
  });

  it('respeita o autoFocus, também no StrictMode, e devolve o foco', () => {
    render(
      <StrictMode>
        <Page auto />
      </StrictMode>,
    );
    press('abrir');
    expect(screen.getByLabelText('auto')).toHaveFocus();
    esc();
    expect(btn('abrir')).toHaveFocus();
  });

  it('com uma janela sobre a outra, só a de cima prende', () => {
    render(<Page />);
    press('abrir');
    press('abrir B');
    expect(screen.getByRole('dialog', { name: 'B' })).toHaveFocus();
    btn('último').focus();
    expect(btn('só B')).toHaveFocus();
    tab();
    expect(btn('só B')).toHaveFocus();
    esc();
    expect(btn('abrir B')).toHaveFocus();
    btn('último').focus();
    tab();
    expect(screen.getByLabelText('primeiro')).toHaveFocus();
  });
});
