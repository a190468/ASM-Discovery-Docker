import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Api, Priorities, PriorityItem } from '../api';
import { topByDevice } from '../priorities';
import { device } from '../test/fixtures';
import { DeviceList } from './DeviceList';
import { PrioritiesView } from './PrioritiesView';

const item = (p: Partial<PriorityItem>): PriorityItem => ({
  position: 1,
  device_id: 'd1',
  device_name: 'Servidor de arquivos',
  device_ip: '192.168.0.20',
  device_state: 'online',
  cve: 'CVE-2024-3400',
  class: 'act',
  source: 'analysis',
  confirmed: true,
  exploitation: 'active',
  exploitation_basis: 'kev',
  kev_added: '2024-04-12',
  automatable: true,
  total_impact: true,
  impact_basis: 'cisa',
  importance: 'high',
  importance_assumed: false,
  stop: 'high',
  leak: '',
  stop_note: 'as vendas',
  leak_note: '',
  exposed: false,
  epss: 0.943,
  epss_percentile: 0.999,
  cvss: 10,
  cvss_source: 'CNA',
  ...p,
});

const data = (p: Partial<Priorities>): Priorities => ({
  items: [item({})],
  rule_version: '1',
  facts_at: '2027-01-01T10:00:00Z',
  running: false,
  errors: [],
  analyzed: 1,
  devices: 4,
  other_findings: 0,
  due: { cves: [], record_host: 'raw.githubusercontent.com', epss: false, epss_host: 'epss.empiricalsecurity.com', kev_hosts: [] },
  ...p,
});

function show(d: Priorities, refreshPriorities = vi.fn().mockResolvedValue(undefined)) {
  const onDevice = vi.fn();
  const onReload = vi.fn();
  render(
    <PrioritiesView
      api={{ refreshPriorities } as unknown as Api}
      networkId="n1"
      data={d}
      failed={false}
      canRefresh
      onReload={onReload}
      onDevice={onDevice}
      onOpenRisks={vi.fn()}
    />,
  );
  return { refreshPriorities, onDevice, onReload };
}

describe('PrioritiesView', () => {
  it('explica o item em palavras simples e mostra de onde veio cada resposta', () => {
    const { onDevice } = show(data({}));
    const row = screen.getByTestId('priority-item');
    expect(row).toHaveTextContent('já está sendo usada em ataques');
    expect(row).toHaveTextContent('as vendas');
    fireEvent.click(within(row).getAllByRole('button')[0]!);
    const detail = screen.getByTestId('priority-detail');
    expect(detail).toHaveTextContent('desde 12/04/2024');
    expect(detail).toHaveTextContent('94,3%');
    expect(detail).toHaveTextContent('Vale a pior');
    fireEvent.click(within(detail).getByRole('button', { name: 'Abrir aparelho' }));
    expect(onDevice).toHaveBeenCalledWith('d1');
  });

  it('sem resposta de importância, avisa e diz para onde o item subiria', () => {
    show(data({ items: [item({ class: 'attend', importance: 'medium', importance_assumed: true, stop: '', class_if_high: 'act' })] }));
    expect(screen.getByText(/1 aparelho desta fila está sem a resposta/)).toBeInTheDocument();
    fireEvent.click(within(screen.getByTestId('priority-item')).getAllByRole('button')[0]!);
    expect(screen.getByTestId('priority-detail')).toHaveTextContent('o item sobe para "Corrigir agora"');
  });

  it('diz quando a regra subiu o item acima da tabela da CISA', () => {
    show(data({ items: [item({ class: 'attend', cisa_class: 'track' })] }));
    fireEvent.click(within(screen.getByTestId('priority-item')).getAllByRole('button')[0]!);
    expect(screen.getByTestId('priority-detail')).toHaveTextContent('Pela tabela da CISA seria "Manutenção normal". Subimos porque');
  });

  it('só busca na internet depois da confirmação', async () => {
    const due = { ...data({}).due, cves: ['CVE-2024-3400'], epss: true };
    const { refreshPriorities, onReload } = show(data({ due }));
    fireEvent.click(screen.getByRole('button', { name: 'Atualizar dados das falhas' }));
    expect(refreshPriorities).not.toHaveBeenCalled();
    const dlg = screen.getByTestId('priorities-confirm');
    expect(dlg).toHaveTextContent('raw.githubusercontent.com');
    expect(dlg).toHaveTextContent('CVE-2024-3400');
    expect(dlg).toHaveTextContent('epss.empiricalsecurity.com');
    fireEvent.click(within(dlg).getByRole('button', { name: 'Buscar' }));
    await waitFor(() => expect(onReload).toHaveBeenCalled());
    expect(refreshPriorities).toHaveBeenCalledWith('n1');
  });

  it('fila vazia não promete que a rede está segura', () => {
    show(data({ items: [] }));
    expect(screen.getByText(/não quer dizer que a rede está segura/)).toBeInTheDocument();
    expect(screen.getByTestId('priorities-coverage')).toHaveTextContent('Aparelhos analisados: 1 de 4');
  });
});

describe('etiqueta na lista', () => {
  const list = (items: PriorityItem[]) =>
    render(
      <DeviceList
        devices={[device({ id: 'd1', name: 'Servidor' })]}
        selected={null}
        onSelect={vi.fn()}
        onOpen={vi.fn()}
        emptyText=""
        priorities={topByDevice(data({ items }))}
      />,
    );

  it('usa o pior item do aparelho', () => {
    list([item({ class: 'act' }), item({ class: 'attend', cve: 'CVE-2024-1' })]);
    expect(screen.getByText('Corrigir agora')).toBeInTheDocument();
    expect(screen.queryByText('Corrigir em breve')).toBeNull();
  });

  it('não marca o que pode esperar', () => {
    list([item({ class: 'track_star' })]);
    expect(screen.queryByText('Acompanhar de perto')).toBeNull();
  });
});
