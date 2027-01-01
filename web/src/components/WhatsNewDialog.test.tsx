import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { LangProvider } from '../i18n/i18n';
import { RELEASES } from '../whatsNew';
import { WhatsNewDialog } from './WhatsNewDialog';

describe('WhatsNewDialog', () => {
  it('abre na versão atual, troca de versão pela lista e fecha', () => {
    const onClose = vi.fn();
    render(
      <LangProvider>
        <WhatsNewDialog onClose={onClose} />
      </LangProvider>,
    );
    const versions = within(screen.getByRole('navigation', { name: 'Versões' })).getAllByRole('button');
    expect(versions).toHaveLength(RELEASES.length);
    expect(versions[0]).toHaveTextContent(`Versão ${RELEASES[0]!.version}`);
    expect(versions[0]).toHaveTextContent('Versão atual');
    expect(versions[0]).toHaveAttribute('aria-current', 'true');
    const detail = () => screen.getByTestId('whatsnew-detail');
    expect(detail()).toHaveTextContent(RELEASES[0]!.items[0]!.title.pt);

    fireEvent.click(versions[1]!);
    expect(versions[1]).toHaveAttribute('aria-current', 'true');
    expect(versions[0]).not.toHaveAttribute('aria-current');
    expect(detail()).toHaveTextContent(RELEASES[1]!.summary.pt);
    expect(detail()).toHaveTextContent(RELEASES[1]!.items[0]!.text.pt);
    // O dia não muda com o fuso de quem olha.
    expect(detail()).toHaveTextContent(String(Number(RELEASES[1]!.date.slice(8))));

    fireEvent.click(screen.getByRole('button', { name: 'Fechar' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('as versões vão da mais nova para a mais antiga, uma por dia', () => {
    const dates = RELEASES.map((r) => r.date);
    expect(dates).toEqual([...new Set(dates)].sort().reverse());
    for (const r of RELEASES) expect(r.items.length).toBeGreaterThan(0);
  });
});
