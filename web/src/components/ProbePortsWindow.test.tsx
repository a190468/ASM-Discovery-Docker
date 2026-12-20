import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { LangProvider } from '../i18n/i18n';
import { portsOf, ProbePortsWindow } from './ProbePortsWindow';

function open(initial: 'quick' | 'standard' | 'deep' = 'quick', lang: 'pt' | 'en' = 'pt') {
  render(
    <LangProvider initial={lang}>
      <ProbePortsWindow initial={initial} onClose={() => undefined} />
    </LangProvider>,
  );
  return screen.getByRole('dialog', { name: lang === 'pt' ? 'Portas de cada modo' : 'Ports of each mode' });
}

describe('ProbePortsWindow', () => {
  it('cada modo lista as portas dele e as dos anteriores', () => {
    expect(portsOf('quick').filter((p) => p.proto === 'tcp')).toHaveLength(94);
    expect(portsOf('quick').filter((p) => p.proto === 'udp')).toHaveLength(10);
    expect(portsOf('standard').filter((p) => p.proto === 'tcp')).toHaveLength(247);
    expect(portsOf('standard').filter((p) => p.proto === 'udp')).toHaveLength(14);
    const dlg = open('standard');
    expect(within(dlg).getByRole('tab', { name: 'Padrão' }).getAttribute('aria-selected')).toBe('true');
    expect(within(dlg).getByTestId('ports-count').textContent).toBe('247 TCP · 14 UDP');
    fireEvent.click(within(dlg).getByRole('tab', { name: 'Rápido' }));
    expect(within(dlg).getByTestId('ports-count').textContent).toBe('94 TCP · 10 UDP');
  });

  it('busca por tipo de aparelho e por número, e explica a faixa do Profundo', () => {
    const dlg = open('quick');
    const search = within(dlg).getByRole('searchbox');
    fireEvent.change(search, { target: { value: 'câmera' } });
    expect(within(dlg).getByText('vídeo (RTSP, câmeras)')).toBeTruthy();
    fireEvent.change(search, { target: { value: '4370' } });
    expect(within(dlg).getByText('Nenhuma porta deste modo bate com a busca.')).toBeTruthy();
    fireEvent.click(within(dlg).getByRole('tab', { name: 'Padrão' }));
    expect(within(dlg).getByText(/ponto eletrônico/)).toBeTruthy();
    fireEvent.change(search, { target: { value: '700' } });
    fireEvent.click(within(dlg).getByRole('tab', { name: 'Profundo' }));
    expect(within(dlg).getByText(/A porta 700\/tcp não tem descrição, mas entra no Profundo/)).toBeTruthy();
  });

  it('em inglês mostra o nome do serviço', () => {
    const dlg = open('quick', 'en');
    fireEvent.change(within(dlg).getByRole('searchbox'), { target: { value: '22' } });
    expect(within(dlg).getByText('ssh')).toBeTruthy();
    expect(within(dlg).getAllByText('Remote access').length).toBeGreaterThan(0);
  });
});
