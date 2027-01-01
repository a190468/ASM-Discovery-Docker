import { useState } from 'react';
import { ApiError, type Device, type DeviceEdit } from '../api';
import { criticalityClass, criticalityLabel, criticalityOrder, criticalityQuestions } from '../criticality';
import { useLang } from '../i18n/i18n';
import { displayName, groupOf, isOnline, rttLabel, vendorText } from '../model';
import { Modal, btn, btnPrimary } from './Dialogs';
import { icons } from './DeviceList';

/** Ícone do aparelho pelo grupo da lista (mesmo desenho da lista). */
export function DeviceIcon({ d, size = 22 }: { d: Device; size?: number }) {
  return (
    <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[12px] border border-[#E5E5EA] bg-white text-[#5856D6]">
      <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
        <path d={icons[groupOf(d)]} />
      </svg>
    </span>
  );
}

/** Situação do aparelho em palavras simples, com cor da etiqueta. */
function stateBadge(d: Device): { text: string; cls: string; help: string } {
  if (d.state === 'unknown')
    return {
      text: 'Sem informação',
      cls: 'bg-[#F2F2F7] text-[#6E6E73]',
      help: 'O agente que vigia esta rede está desligado, então não dá para saber se o aparelho está ligado.',
    };
  if (isOnline(d))
    return { text: 'Online agora', cls: 'bg-[#E8F8EC] text-[#1E8E3E]', help: 'Respondeu na última varredura da rede.' };
  return {
    text: 'Fora da rede',
    cls: 'bg-[#F2F2F7] text-[#6E6E73]',
    help: 'Não respondeu nas últimas varreduras. Pode estar desligado, dormindo (celulares fazem isso) ou longe do Wi-Fi.',
  };
}

function Field({ label, value, help, muted }: { label: string; value: string; help?: string; muted?: boolean }) {
  return (
    <div className="min-w-0">
      <div className="text-[11.5px] text-[#86868B]" title={help}>
        {label}
        {help && <span className="ml-1 cursor-help text-[#AEAEB2]" aria-label={help}>ⓘ</span>}
      </div>
      <div className={`mt-0.5 truncate text-[13.5px] ${muted ? 'text-[#AEAEB2]' : 'text-[#1D1D1F]'}`}>{value}</div>
    </div>
  );
}

/** Ficha do aparelho no topo do histórico (opção A escolhida pelo André). */
export function DeviceSummary({ d, devices = [], canEdit, onEdit }: { d: Device; devices?: Device[]; canEdit: boolean; onEdit: () => void }) {
  const { t, lang } = useLang();
  const fmt = new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', { dateStyle: 'short', timeStyle: 'short' });
  const when = (s: string) => (s ? fmt.format(new Date(s)) : '—');
  const name = displayName(d, lang);
  const st = stateBadge(d);
  const none = t('não informado');
  const typeText = d.type && d.type !== 'Desconhecido' ? t(d.type) : t('Desconhecido');
  const nameOrigin = d.custom_name
    ? d.detected_name
      ? t('nome dado por você (a varredura achou: ') + d.detected_name + ')'
      : t('nome dado por você (a varredura não achou nome)')
    : name.placeholder
      ? t('sem nome: clique em Editar para dar um nome e reconhecer o aparelho depois')
      : t('nome encontrado pela varredura');
  const ports = d.ports.filter((p) => !p.miss1);
  const siblings = devices.filter((o) => d.same_mac?.includes(o.id));
  const lastSeen = isOnline(d) && d.rtt_ms != null ? `${t('agora')} · ${t('resposta')} ${rttLabel(d.rtt_ms)}` : when(d.last_seen_at);
  return (
    <div className="mt-4 rounded-xl border border-[#ECECF0] p-4" data-testid="device-summary">
      <div className="flex flex-wrap items-center gap-3">
        <DeviceIcon d={d} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <b className={`text-[17px] ${name.placeholder ? 'font-semibold italic text-[#86868B]' : ''}`}>{name.text}</b>
            <span className={`rounded-full px-2 py-px text-[11.5px] font-semibold ${st.cls}`} title={t(st.help)}>
              ● {t(st.text)}
            </span>
            {d.private_mac && (
              <span
                className="cursor-help rounded-full bg-[#FFF4E0] px-2 py-px text-[11.5px] font-semibold text-[#B25E00]"
                title={t('O aparelho inventa um endereço MAC diferente para cada rede, por privacidade. Por isso o fabricante não aparece sozinho: dê um nome para reconhecê-lo.')}
              >
                {t('MAC privado')}
              </span>
            )}
          </div>
          <div className="mt-0.5 text-[12px] text-[#86868B]">
            {typeText} · {vendorText(d, lang)} · {nameOrigin}
          </div>
        </div>
        {canEdit && (
          <button type="button" onClick={onEdit} className="flex h-8 items-center gap-1.5 rounded-lg bg-[#1E7BFF] px-3 text-[13px] font-semibold text-white hover:bg-[#1468E8]">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
              <path d="M4 20h4L19 9l-4-4L4 16v4zM14 6l4 4" />
            </svg>
            {t('Editar informações')}
          </button>
        )}
      </div>
      <div className="mt-4 grid grid-cols-2 gap-x-5 gap-y-3.5 md:grid-cols-4">
        <Field label={t('Endereço IP')} value={d.ip || '—'} help={t('Endereço do aparelho dentro desta rede. Pode mudar quando o roteador renova o DHCP.')} />
        <Field label={t('Endereço MAC')} value={d.mac || '—'} help={t('Identificação da placa de rede. É o que o app usa para reconhecer o aparelho entre uma varredura e outra.')} />
        <Field label={t('Cômodo')} value={d.room || none} muted={!d.room} />
        <Field label={t('Responsável')} value={d.owner || none} muted={!d.owner} />
        <Field label={t('Visto pela 1ª vez')} value={when(d.first_seen_at)} />
        <Field label={t('Visto por último')} value={lastSeen} />
        <Field
          label={t('Portas abertas')}
          value={ports.length ? `${ports.length} (${ports.map((p) => p.port).join(', ')})` : t('nenhuma')}
          help={t('Serviços que o aparelho deixa acessíveis na rede. Veja em Sondar portas o que cada uma significa.')}
        />
        <Field label={t('Compra')} value={d.purchase ? d.purchase.replace(/^(\d{4})-(\d{2})$/, '$2/$1') : none} muted={!d.purchase} help={t('Mês e ano da compra. Aparelhos antigos costumam parar de receber atualizações de segurança.')} />
      </div>
      <div className="mt-3.5 border-t border-[#F0F0F3] pt-3 text-[13px]" data-testid="criticality">
        <div className="text-[11.5px] text-[#86868B]">
          {t('Criticidade')}
          {canEdit && criticalityQuestions.some((q) => !d[q.level]) && <span>: {t('use Editar informações para responder.')}</span>}
        </div>
        {criticalityQuestions.map((q) => (
          <div key={q.level} className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1">
            <span>{t(q.short)}</span>
            <span className={`rounded-full px-2 py-px text-[11.5px] font-semibold ${criticalityClass(d[q.level])}`} title={t(q.help[d[q.level] ?? ''])}>
              {t(criticalityLabel(d[q.level]))}
            </span>
            {d[q.note] && <span className="min-w-0 break-words text-[#6E6E73]">{d[q.note]}</span>}
          </div>
        ))}
      </div>
      {!!d.cards?.length && (
        <div className="mt-4 rounded-lg bg-[#F2F6FF] px-3 py-2.5 text-[12.5px] text-[#3A3A3C]" data-testid="cards">
          <p>
            <b>{t('Outras placas de rede: ')}</b>
            {d.cards.map((c) => `${c.ip} (${c.mac})${c.present ? '' : t(', sem resposta agora')}`).join('; ')}
          </p>
          <p className="mt-1">
            {t('É uma máquina só, ligada à rede por mais de um caminho, como cabo e Wi-Fi. As portas e os riscos de todas as placas aparecem somados aqui.')}
          </p>
          <p className="mt-1">
            <b>{t('O que fazer: ')}</b>
            {t('se a máquina não precisa das duas ligações, deixe só o cabo e desligue o Wi-Fi dela. É um caminho a menos para proteger.')}
          </p>
        </div>
      )}
      {siblings.length > 0 && (
        <div className="mt-4 rounded-lg bg-[#F2F6FF] px-3 py-2.5 text-[12.5px] text-[#3A3A3C]" data-testid="same-mac">
          <p>
            <b>{t('Mesmo MAC que: ')}</b>
            {siblings.map((o) => `${displayName(o, lang).text} (${o.ip || '—'})`).join(', ')}
          </p>
          <p className="mt-1">
            {t('O endereço MAC identifica a placa de rede. Quando vários IPs têm o mesmo MAC, quase sempre é um computador com máquinas virtuais, ou uma máquina com mais de um endereço. O app mostra cada IP separado para nenhum ficar sem checagem.')}
          </p>
          <p className="mt-1">
            <b>{t('O que fazer: ')}</b>
            {t('confirme com o cliente o que é cada um e dê um nome em Editar informações. Se ninguém reconhecer um deles, trate como aparelho desconhecido.')}
          </p>
        </div>
      )}
      {d.notes && (
        <div className="mt-3 whitespace-pre-wrap border-t border-[#F0F0F3] pt-2 text-[12px] text-[#6E6E73]">
          <span className="font-medium">{t('Notas')}:</span> {d.notes}
        </div>
      )}
    </div>
  );
}

const errText: Record<string, string> = {
  bad_purchase: 'Compra: use mês e ano, como 2024-05 ou 05/2024.',
  bad_name: 'Nome: até 200 caracteres, em uma linha só.',
  bad_type: 'Tipo: até 200 caracteres, em uma linha só.',
  bad_room: 'Cômodo: até 200 caracteres, em uma linha só.',
  bad_owner: 'Responsável: até 200 caracteres, em uma linha só.',
  bad_impact: 'O que para: até 200 caracteres, em uma linha só.',
  bad_leak_data: 'Que dados: até 200 caracteres, em uma linha só.',
  bad_notes: 'Notas: até 2.000 caracteres.',
  forbidden: 'Seu papel nesta rede não permite editar aparelhos.',
};

const input =
  'h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-2.5 text-[13px] text-[#1D1D1F] placeholder:text-[#AEAEB2] focus:border-[#1E7BFF] focus:outline-none focus:ring-2 focus:ring-[#1E7BFF]/25';

/** Janela "Editar aparelho" (EditDeviceWindow do original). */
export function DeviceEditDialog({
  d,
  onSave,
  onClose,
}: {
  d: Device;
  onSave: (body: DeviceEdit) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [f, setF] = useState<DeviceEdit>({
    name: d.custom_name ?? '',
    type: d.custom_type ?? '',
    room: d.room,
    owner: d.owner,
    purchase: d.purchase ?? '',
    notes: d.notes ?? '',
    criticality: d.criticality ?? '',
    impact: d.impact ?? '',
    leak: d.leak ?? '',
    leak_data: d.leak_data ?? '',
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const set = (k: keyof DeviceEdit) => (e: { target: { value: string } }) => setF((o) => ({ ...o, [k]: e.target.value }));
  const detectedType = d.detected_type && d.detected_type !== 'Desconhecido' ? t(d.detected_type) : t('Desconhecido');

  async function save() {
    setBusy(true);
    setError('');
    try {
      await onSave(f);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : '';
      setError(t(errText[code] ?? 'Não foi possível salvar. Tente de novo.'));
      setBusy(false);
    }
  }

  const rows: { k: keyof DeviceEdit; label: string; ph: string; hint?: string }[] = [
    { k: 'name', label: t('Nome'), ph: d.detected_name ? t('detectado: ') + d.detected_name : t('sem nome detectado'), hint: t('Como o aparelho aparece na lista. Ex.: Celular da Nina, TV da sala.') },
    { k: 'type', label: t('Tipo'), ph: t('detectado: ') + detectedType, hint: t('Muda o grupo e o ícone na lista. Ex.: Celular, Computador, TV, Impressora, Câmera.') },
    { k: 'room', label: t('Cômodo'), ph: t('ex.: sala, quarto, escritório') },
    { k: 'owner', label: t('Responsável'), ph: t('ex.: Nina'), hint: t('Quem usa ou cuida do aparelho.') },
    { k: 'purchase', label: t('Compra'), ph: t('ex.: 2024-05'), hint: t('Mês e ano. Ajuda a lembrar de aparelhos antigos, que param de receber atualização.') },
  ];
  return (
    <Modal label={t('Editar aparelho')} onClose={onClose} width={560}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <div className="flex items-center gap-4">
          <DeviceIcon d={d} />
          <div className="min-w-0">
            <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Editar aparelho')}</h2>
            <p className="text-[12px] text-[#6E6E73]">
              IP {d.ip || '—'} · MAC {d.mac || '—'}
              {d.private_mac ? ` · ${t('MAC privado')}` : ''}
            </p>
          </div>
        </div>
        <div className="mt-4 rounded-[10px] border border-[#CFE2FF] bg-[#F0F6FF] px-3 py-2.5 text-[12px] leading-relaxed text-[#1D3A6B]">
          {t('Estas informações servem para você reconhecer o aparelho na lista e nos relatórios.')}{' '}
          <b>{t('Deixe um campo vazio')}</b> {t('para voltar a mostrar o que a varredura detectou (o texto cinza dentro do campo).')}
        </div>
        <div className="mt-3 rounded-[10px] border border-[#E5E5EA] bg-white px-4 py-1">
          {rows.map((r, i) => (
            <div key={r.k} className={`grid grid-cols-[110px_1fr] items-start gap-x-3 py-2 ${i > 0 ? 'border-t border-[#F0F0F3]' : ''}`}>
              <label htmlFor={`ed-${r.k}`} className="pt-1.5 text-[13px] font-medium text-[#1D1D1F]">
                {r.label}
              </label>
              <div>
                <input id={`ed-${r.k}`} className={input} value={f[r.k]} placeholder={r.ph} onChange={set(r.k)} maxLength={200} autoFocus={i === 0} />
                {r.hint && <p className="mt-1 text-[11.5px] text-[#86868B]">{r.hint}</p>}
              </div>
            </div>
          ))}
        </div>
        <div className="mt-3 rounded-[10px] border border-[#E5E5EA] bg-white px-4 py-3">
          <p className="text-[13px] font-medium text-[#1D1D1F]">{t('Criticidade')}</p>
          <p className="mt-0.5 text-[11.5px] text-[#86868B]">{t('As respostas mostram quais aparelhos cuidar primeiro. Na dúvida, pergunte a quem usa.')}</p>
          {criticalityQuestions.map((q, i) => (
            <fieldset key={q.level} className={`mt-3 ${i > 0 ? 'border-t border-[#F0F0F3] pt-3' : ''}`}>
              <legend className={`text-[13px] font-medium text-[#1D1D1F] ${i > 0 ? 'float-left mb-2 w-full' : 'mb-2'}`}>
                {i + 1}. {t(q.question)}
              </legend>
              <div className="clear-both flex flex-col gap-1.5">
                {criticalityOrder.map((l) => (
                  <label
                    key={l}
                    className={`flex cursor-pointer gap-2.5 rounded-lg border px-3 py-1.5 ${
                      f[q.level] === l ? 'border-[#1E7BFF] bg-[rgba(30,123,255,0.06)]' : 'border-[#E5E5EA]'
                    }`}
                  >
                    <input
                      type="radio"
                      name={`ed-${q.level}`}
                      className="mt-0.5"
                      checked={f[q.level] === l}
                      onChange={() => setF((o) => ({ ...o, [q.level]: l }))}
                    />
                    <span>
                      <span className="block text-[12.5px] font-semibold text-[#1D1D1F]">{t(criticalityLabel(l))}</span>
                      <span className="block text-[11.5px] text-[#6E6E73]">{t(q.help[l])}</span>
                    </span>
                  </label>
                ))}
              </div>
              {f[q.level] && (
                <div className="mt-2.5 grid grid-cols-[90px_1fr] items-center gap-x-3">
                  <label htmlFor={`ed-${q.note}`} className="text-[13px] font-medium text-[#1D1D1F]">
                    {t(q.noteLabel)}
                  </label>
                  <input id={`ed-${q.note}`} className={input} value={f[q.note]} placeholder={t(q.notePlaceholder)} onChange={set(q.note)} maxLength={200} />
                  {q.note === 'leak_data' && (
                    <p className="col-start-2 mt-1 text-[11.5px] text-[#86868B]">
                      {t('Escreva só que tipo de dado é. Não escreva senhas nem os próprios dados.')}
                    </p>
                  )}
                </div>
              )}
            </fieldset>
          ))}
        </div>
        <div className="mt-3 rounded-[10px] border border-[#E5E5EA] bg-white px-4 py-3">
          <label htmlFor="ed-notes" className="text-[13px] font-medium text-[#1D1D1F]">
            {t('Notas')}
          </label>
          <textarea
            id="ed-notes"
            rows={3}
            maxLength={2000}
            value={f.notes}
            onChange={set('notes')}
            placeholder={t('ex.: trocou de aparelho em dez/2026, fica ligado só à noite')}
            className="mt-1.5 w-full rounded-md border border-[#D2D2D7] bg-white px-2.5 py-1.5 text-[13px] placeholder:text-[#AEAEB2] focus:border-[#1E7BFF] focus:outline-none focus:ring-2 focus:ring-[#1E7BFF]/25"
          />
        </div>
        {error && (
          <p role="alert" className="mt-3 text-[12.5px] text-[#D70015]">
            {error}
          </p>
        )}
        <div className="mt-4 flex items-center gap-2">
          <span className="text-[11.5px] text-[#86868B]">{t('A alteração fica registrada na auditoria.')}</span>
          <span className="flex-1" />
          <button type="button" className={btn} onClick={onClose}>
            {t('Cancelar')}
          </button>
          <button type="submit" className={btnPrimary} disabled={busy}>
            {t('Salvar')}
          </button>
        </div>
      </form>
    </Modal>
  );
}
