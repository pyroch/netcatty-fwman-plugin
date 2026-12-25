import { useTranslation } from './i18n';
import { useMemo, useState } from 'react';
import { PluginPopover } from '@netcatty/plugin-sdk/host-react';
import { actions, protocols, type DockerPort, type Draft, type Host, type Rule } from '../types';
import type { Plan } from '../transaction';
import { nftPolicy, ruleExpression } from '../rules';
import { DataTable, Notice, Pager, RawText, hostName } from './parts';

export type Result = { host: Host; plan?: Plan; error?: string; deadline?: number; result?: string; warnings?: string[] };

function RuleMessages({ warnings = [], notes = [] }: { warnings?: string[]; notes?: string[] }) {
  const { t } = useTranslation();
  const [page, setPage] = useState(0);
  const size = 8;
  const messages = [
    ...warnings.map((text) => ({ tone: 'warning' as const, text })),
    ...notes.map((text) => ({ tone: 'info' as const, text })),
  ];
  const current = Math.min(page, Math.max(0, Math.ceil(messages.length / size) - 1));
  return <>
    {messages.length > size && <p>{t('Сообщений · {count}', { count: messages.length })}</p>}
    {messages.slice(current * size, (current + 1) * size).map(({ tone, text }) => <Notice key={text} tone={tone}>{text}</Notice>)}
    <Pager count={messages.length} page={current} setPage={setPage} size={size} />
  </>;
}

function RulePreview({ plan }: { plan: Plan }) {
  const { t } = useTranslation();
  const [showPolicy, setShowPolicy] = useState(false);
  return <>
    <RawText text={changes(plan).join('\n')} />
    <button className="link" aria-expanded={showPolicy} onClick={() => setShowPolicy(!showPolicy)}>
      {t('{before} → {after} правил FWMan · вся таблица до и после', { before: plan.before.length, after: plan.after.length })}
    </button>
    {showPolicy && <div className="compare-grid">
      <div><h3>{t('До')}</h3><RawText text={nftPolicy(plan.before)} /></div>
      <div><h3>{t('После')}</h3><RawText text={nftPolicy(plan.after)} /></div>
    </div>}
  </>;
}

function changes(plan: Plan) {
  const describe = (rules: Plan['before']) => {
    const positions = { input: 0, output: 0, forward: 0 };
    return new Map(rules.map((rule) => [rule.id, (rule.docker ? 'Docker' : rule.direction + ' #' + (++positions[rule.direction])) +
      ' · ' + ruleExpression(rule)]));
  };
  const before = describe(plan.before);
  const after = describe(plan.after);
  return [
    ...[...before].flatMap(([id, line]) => after.get(id) === line ? [] : ['− ' + line]),
    ...[...after].flatMap(([id, line]) => before.get(id) === line ? [] : ['+ ' + line]),
  ];
}

export function RuleAddMenu({ anchor, sources, busy, onClose, onCreate, onAddDocker, onCopy }: {
  anchor: string; sources: { host: Host; ruleCount?: number }[]; busy: boolean;
  onClose: () => void; onCreate: () => void; onAddDocker?: () => void; onCopy: (source: Host) => void;
}) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const pageSize = 8;
  const search = query.trim().toLowerCase();
  const filtered = search ? sources.filter(({ host }) =>
    hostName(host).toLowerCase().includes(search) || host.metadata.hostname.toLowerCase().includes(search)) : sources;
  const currentPage = Math.min(page, Math.max(0, Math.ceil(filtered.length / pageSize) - 1));
  return <PluginPopover anchor={anchor} open width={310} maxHeight={420} onClose={onClose}>
    <div className="rule-add-menu" aria-label={t('Добавление правил')}>
      <button type="button" disabled={busy} onClick={onCreate}>{t('Создать правило')}</button>
      {onAddDocker && <button type="button" disabled={busy} onClick={onAddDocker}>{t('Ограничить порт Docker')}</button>}
      <h3>{t('Скопировать правила с сервера')}</h3>
      {(query || sources.length > pageSize) && <input type="search" aria-label={t('Поиск сервера-источника')}
        placeholder={t('Имя или адрес сервера')} value={query} disabled={busy}
        onChange={(event) => { setQuery(event.currentTarget.value); setPage(0); }} />}
      {filtered.length ? <div className="rule-add-sources" key={search + ':' + currentPage}>
        {filtered.slice(currentPage * pageSize, (currentPage + 1) * pageSize).map(({ host, ruleCount }) =>
          <button type="button" key={host.token} disabled={busy} onClick={() => onCopy(host)}>
            <span>
              <strong>{hostName(host)}</strong>
              {hostName(host) !== host.metadata.hostname && <small>{host.metadata.hostname}</small>}
            </span>
            {ruleCount !== undefined && <small>{t('Правил · {count}', { count: ruleCount })}</small>}
          </button>
        )}
      </div> : <p>{search ? t('Серверы не найдены.') : t('Нет доступных серверов-источников.')}</p>}
      <Pager count={filtered.length} page={currentPage} setPage={setPage} size={pageSize} />
    </div>
  </PluginPopover>;
}

export function CopyRuleSelection({ source, targets, rules, selected, busy, onSelect, onPreview, onCancel }: {
  source: Host; targets: Host[]; rules: Rule[]; selected: ReadonlySet<string>; busy: boolean;
  onSelect: (ids: string[], checked: boolean) => void; onPreview: () => void; onCancel: () => void;
}) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const size = 15;
  const rows = useMemo(() => rules.map((rule, index) => ({
    rule, number: index + 1, chain: rule.docker ? 'Docker' : rule.direction, expression: ruleExpression(rule),
  })), [rules]);
  const search = query.trim().toLowerCase();
  const port = /^\d+$/.test(search) ? Number(search) : undefined;
  const filtered = !search ? rows : rows.filter(({ rule, chain, expression }) => port !== undefined
    ? rule.ports.some(([low, high]) => port >= low && port <= high)
    : (chain + ' ' + expression).toLowerCase().includes(search));
  const current = Math.min(page, Math.max(0, Math.ceil(filtered.length / size) - 1));
  const checked = filtered.filter(({ rule }) => selected.has(rule.id)).length;
  const allChecked = filtered.length > 0 && checked === filtered.length;
  const selectAll = <input type="checkbox" className="fleet-checkbox" aria-label={t('Выбрать все найденные правила')}
    checked={allChecked} aria-checked={checked && !allChecked ? 'mixed' : allChecked} disabled={busy || !filtered.length}
    onChange={(event) => onSelect(filtered.map(({ rule }) => rule.id), event.currentTarget.checked)} />;
  return <section className="card">
    <header className="section-head">
      <div>
        <h2>{t('Выберите правила для копирования')}</h2>
        <p>{t('Источник · {source}', { source: hostName(source) })}</p>
        <p>{t('Получатели · {targets}', { targets: targets.map(hostName).join(', ') })}</p>
      </div>
      <div className="actions">
        <button className="primary" disabled={busy || !selected.size} onClick={onPreview}>{t('Предпросмотр копирования')}</button>
        <button disabled={busy} onClick={onCancel}>{t('Отмена')}</button>
      </div>
    </header>
    <div className="filters">
      <input type="search" aria-label={t('Поиск правил для копирования')} placeholder={t('Поиск по порту, IP или действию')}
        value={query} disabled={busy} onChange={(event) => { setQuery(event.currentTarget.value); setPage(0); }} />
      <span role="status">{t('Выбрано {selected} из {total}', { selected: selected.size, total: rules.length })}</span>
    </div>
    <DataTable className="copy-rules-table" headers={[selectAll, t('Цепочка'), t('Правило')]}>
      {filtered.slice(current * size, (current + 1) * size).map(({ rule, number, chain, expression }) =>
        <tr key={rule.id}>
          <td><input type="checkbox" className="fleet-checkbox" aria-label={t('Перенести правило {number}', { number })}
            checked={selected.has(rule.id)} disabled={busy}
            onChange={(event) => onSelect([rule.id], event.currentTarget.checked)} /></td>
          <td>{chain}</td>
          <td><code>{expression}</code></td>
        </tr>)}
      {!filtered.length && <tr><td colSpan={3}>{t('Правила не найдены.')}</td></tr>}
    </DataTable>
    <Pager count={filtered.length} page={current} setPage={setPage} size={size} />
  </section>;
}

export function RuleEditor({ initial, initialDropOthers, hosts, interfaces, busy, published, multiSource, onCancel, onPreview }: {
  initial: Draft; hosts: Host[]; interfaces: string[]; busy: boolean;
  initialDropOthers: boolean; published?: DockerPort[]; multiSource: boolean;
  onCancel: () => void; onPreview: (draft: Draft, allowlist?: { dropOthers: boolean }) => void;
}) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState(initial);
  const [dropOthers, setDropOthers] = useState(initialDropOthers);
  const change = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft((current) => ({ ...current, [key]: value }));
  const field = (label: string, key: 'ports' | 'source' | 'destination' | 'comment' | 'position', hint?: string) =>
    <label>{label}<input value={draft[key]} placeholder={hint} onChange={(event) => change(key, event.currentTarget.value)} /></label>;
  const sourcesField = <label>{t('Разрешённые IP / CIDR')}
    <textarea rows={2} value={draft.source} placeholder="203.0.113.7, 203.0.113.8"
      aria-describedby="fwman-sources-hint" onChange={(event) => change('source', event.currentTarget.value)} />
    <small id="fwman-sources-hint">{t('Укажите адреса по одному на строку или через запятую.')}</small>
  </label>;
  const iface = (label: string, key: 'input' | 'output') => <label>{label}
    <select value={draft[key]} onChange={(event) => change(key, event.currentTarget.value)}>
      <option value="">{published ? t('Выберите интерфейс') : t('Любой')}</option>
      {[...new Set([...interfaces, draft[key]])].filter((name) => name && (!published || name !== 'lo'))
        .map((name) => <option key={name}>{name}</option>)}
    </select>
  </label>;
  if (published) return <section className="card">
    <h2>{t('Ограничение порта Docker')}</h2>
    <p>{hosts.map(hostName).join(', ')}</p>
    <p>{t('Остальные источники будут заблокированы на выбранном интерфейсе для всех семейств, в которых опубликован порт.')}</p>
    <div className="form-grid">
      <label>{t('Опубликованный порт')} <select value={draft.ports ? draft.protocol + '/' + draft.ports : ''}
        onChange={(event) => {
          const [protocol, ports] = event.currentTarget.value.split('/');
          setDraft((current) => ({ ...current, protocol: protocol === 'udp' ? 'udp' : 'tcp', ports: ports ?? '' }));
        }}>
        <option value="">{t('Выберите опубликованный порт')}</option>
        {published.map(({ port, protocol, addresses }) => <option key={protocol + '/' + port} value={protocol + '/' + port}>
          {port + '/' + protocol + ' — ' + addresses.join(', ')}
        </option>)}
      </select></label>
      {sourcesField}
      {iface(t('Входящий интерфейс'), 'input')}
    </div>
    <div className="actions">
      <button className="primary" disabled={busy || !draft.ports || !draft.input || !draft.source.trim()}
        onClick={() => onPreview(draft)}>{t('Проверить изменения')}</button>
      <button disabled={busy} onClick={onCancel}>{t('Отмена')}</button>
    </div>
  </section>;
  const eligible = multiSource && draft.direction === 'input' && draft.action === 'accept' &&
    (draft.protocol === 'tcp' || draft.protocol === 'udp');
  const restricted = eligible && dropOthers;
  return <section className="card">
    <h2>{t('Правило nftables')}</h2>
    <p>{hosts.map(hostName).join(', ')}</p>
    <div className="form-grid">
      <label>{t('Направление')} <select value={draft.direction} onChange={(event) => {
        const direction = event.currentTarget.value as Draft['direction'];
        setDropOthers(false);
        setDraft((prev) => ({ ...prev, direction, input: direction === 'output' ? '' : prev.input,
          output: direction === 'input' ? '' : prev.output, position: '' }));
      }}><option value="input">{t('Входящий')}</option><option value="output">{t('Исходящий')}</option><option value="forward">{t('Транзит')}</option></select></label>
      <label>{t('Действие')} <select value={draft.action} onChange={(event) => {
        setDropOthers(false);
        change('action', event.currentTarget.value as Draft['action']);
      }}>
        {actions.map((action) => <option key={action} value={action}>{action[0].toUpperCase() + action.slice(1)}</option>)}
      </select></label>
      <label>{t('Протокол')} <select value={draft.protocol} onChange={(event) => {
        const protocol = event.currentTarget.value as Draft['protocol'];
        if (protocol !== 'tcp' && protocol !== 'udp') setDropOthers(false);
        setDraft((prev) => ({ ...prev, protocol, ports: protocol === 'tcp' || protocol === 'udp' ? prev.ports : '' }));
      }}>{protocols.map((protocol) => <option key={protocol} value={protocol}>{protocol === 'any' ? t('Любой') : protocol.toUpperCase()}</option>)}</select></label>
      {(draft.protocol === 'tcp' || draft.protocol === 'udp') && field(t('Порты назначения'), 'ports', '443, 8000-8010')}
      {eligible ? sourcesField : field(t('Источник IP / CIDR'), 'source', t('Например, 192.0.2.0/24'))}
      {field(t('Назначение IP / CIDR'), 'destination', t('Например, 2001:db8::/32'))}
      {draft.direction !== 'output' && iface(t('Входящий интерфейс'), 'input')}
      {draft.direction !== 'input' && iface(t('Исходящий интерфейс'), 'output')}
      {field(t('Комментарий'), 'comment')}
      {!restricted && field(t('Позиция в цепочке'), 'position', t('В конец'))}
    </div>
    {eligible && <div>
      <label className="check"><input type="checkbox" checked={dropOthers}
        aria-describedby={restricted ? 'fwman-drop-hint' : undefined}
        onChange={(event) => setDropOthers(event.currentTarget.checked)} /> {t('DROP для остальных')}</label>
      {restricted && <small id="fwman-drop-hint">{t('Укажите порты и разрешённые адреса. Правила будут добавлены в начало входящей цепочки FWMan.')}</small>}
    </div>}
    <div className="actions">
      <button className="primary" disabled={busy || (restricted && (!draft.ports.trim() || !draft.source.trim()))}
        onClick={() => onPreview(draft, eligible && draft.source.trim() ? { dropOthers } : undefined)}>{t('Проверить изменения')}</button>
      <button disabled={busy} onClick={onCancel}>{t('Отмена')}</button>
    </div>
  </section>;
}

export function ChangePanel({ results, busy, copySource, apply, confirm, cancel, close }: {
  results: Result[]; busy: boolean; apply?: () => void; confirm: (targets: Result[]) => void;
  copySource: string; cancel: (targets: Result[]) => void; close: () => void;
}) {
  const { t, message, language } = useTranslation();
  const pending = results.filter(({ deadline, result }) => deadline && !result);
  const reset = results.some(({ plan }) => plan?.reset);
  const previewTitle = reset ? 'Предпросмотр сброса' : copySource ? 'Предпросмотр копирования' : 'Предпросмотр изменений';
  return <section className="card">
    <header className="section-head">
      <div><h2>{apply ? t(previewTitle) : t('Результаты применения')}</h2>
        {copySource && <p>{t('Источник · {source}', { source: copySource })}</p>}
        <p>{apply ? (reset ? t('Сначала FWMan временно удалит свои правила. Подтверждение сброса удалит сохранённую конфигурацию и службу загрузки.') :
          t('Сначала запускается пробное применение. Если загрузка правил ещё не настроена, FWMan настроит её при первом сохранении.')) :
          t('До подтверждения работает серверный таймер. По истечении срока сервер вернёт прежние правила.')}</p>
      </div>
      <div className="actions">
        {apply && <button className="primary" disabled={busy || !results.some(({ plan }) => plan)} onClick={apply}>
          {reset ? t('Начать пробный сброс') : t('Применить временно')}</button>}
        {pending.length > 1 && <>
          <button className="primary" disabled={busy} onClick={() => confirm(pending)}>
            {reset ? t('Подтвердить сброс на всех') : t('Сохранить все пробные изменения')}
          </button>
          <button disabled={busy} onClick={() => cancel(pending)}>{t('Откатить все')}</button>
        </>}
        <button disabled={busy || pending.length > 0} onClick={close}>{t(apply ? 'Изменить выбор' : 'Закрыть')}</button>
      </div>
    </header>
    {results.map((item) => {
      const { host, plan, error, deadline, result, warnings } = item;
      return <div className="change-row" key={host.token}>
        <strong>{hostName(host)}</strong>
        {error && <Notice tone="error">{error}</Notice>}
        {result && (error ? <p>{message(result)}</p> : <Notice tone={plan ? 'success' : 'info'}>{result}</Notice>)}
        {warnings && <RuleMessages warnings={warnings} />}
        {!apply && plan && !deadline && !result && <p role="status">{t('Пробное применение…')}</p>}
        {plan && <div key={plan.id}>
          <RuleMessages warnings={plan.warnings} notes={plan.notes} />
          {apply && <RulePreview plan={plan} />}
        </div>}
        {deadline && !result && <div className="actions">
          <span>{t('Подтвердите до {time}', { time: new Date(deadline).toLocaleTimeString(language) })}</span>
          <button className="primary" disabled={busy} onClick={() => confirm([item])}>
            {plan?.reset ? t('Подтвердить сброс') : t('Сохранить')}</button>
          <button disabled={busy} onClick={() => cancel([item])}>{t('Откатить')}</button>
        </div>}
      </div>;
    })}
  </section>;
}
