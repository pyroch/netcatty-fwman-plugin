import { Button, Popover, Stack } from '@netcatty/plugin-sdk/semantic-gpui';
import { Actions, Checkbox, Field, Input, LinkButton, Panel, ResponsiveGrid, ScrollPane, SectionHeader, Select, Text, Textarea } from './controls';
import { useTranslation } from './i18n';
import { useMemo, useState } from 'react';
import { actions, protocols, type DockerPort, type Draft, type Host, type Rule } from '../types';
import type { Plan } from '../transaction';
import { nftPolicy, ruleExpression } from '../rules';
import { Cell, DataTable, Notice, Pager, RawText, TableRow, clockTime, hostName } from './parts';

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
    {messages.length > size && <Text tone="muted" breakWord>{t('Сообщений · {count}', { count: messages.length })}</Text>}
    {messages.slice(current * size, (current + 1) * size).map(({ tone, text }) => <Notice key={text} tone={tone}>{text}</Notice>)}
    <Pager count={messages.length} page={current} setPage={setPage} size={size} />
  </>;
}

function RulePreview({ plan }: { plan: Plan }) {
  const { t } = useTranslation();
  const [showPolicy, setShowPolicy] = useState(false);
  return <>
    <RawText text={changes(plan).join('\n')} />
    <LinkButton expanded={showPolicy} onClick={() => setShowPolicy(!showPolicy)}>
      {t('{before} → {after} правил FWMan · вся таблица до и после', { before: plan.before.length, after: plan.after.length })}
    </LinkButton>
    {showPolicy && <ResponsiveGrid>
      <Stack direction="col" layout={{ minWidth: 0 }}><Text variant="h3" layout={{ role: 'heading', headingLevel: 3 }}>{t('До')}</Text><RawText text={nftPolicy(plan.before)} /></Stack>
      <Stack direction="col" layout={{ minWidth: 0 }}><Text variant="h3" layout={{ role: 'heading', headingLevel: 3 }}>{t('После')}</Text><RawText text={nftPolicy(plan.after)} /></Stack>
    </ResponsiveGrid>}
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
  return <Popover anchor={anchor} open width={310} maxHeight={420} onClose={onClose}>
    <Stack direction="col" gap={8} layout={{ p: 8, ariaLabel: t('Добавление правил') }}>
      <Button variant="outline" disabled={busy} onClick={onCreate}>{t('Создать правило')}</Button>
      {onAddDocker && <Button variant="outline" disabled={busy} onClick={onAddDocker}>{t('Ограничить порт Docker')}</Button>}
      <Text variant="h3" layout={{ role: "heading", headingLevel: 3 }}>{t('Скопировать правила с сервера')}</Text>
      {(query || sources.length > pageSize) && <Input type="search" placeholder={t('Имя или адрес сервера')} value={query} disabled={busy} onChange={(value) => { setQuery(value); setPage(0); }} layout={{ minWidth: 105, ariaLabel: t('Поиск сервера-источника') }} />}
      {filtered.length ? <ScrollPane axis="y" layout={{ maxHeight: 240 }}>
        <Stack direction="col" gap={2}>
        {filtered.slice(currentPage * pageSize, (currentPage + 1) * pageSize).map(({ host, ruleCount }) => {
          const name = hostName(host);
          return <Button variant="plain" key={host.token} disabled={busy} onClick={() => onCopy(host)}
            layout={{ width: '100%', px: 8, py: 6, minWidth: 0, opacity: busy ? 0.48 : 1,
              tabIndex: 0, ariaLabel: name }}>
            <Stack direction="row" justify="between" align="center" gap={12} layout={{ minWidth: 0 }}>
              <Stack direction="col" layout={{ flex: 1, minWidth: 0 }}>
                <Text weight="semibold">{name}</Text>
                {name !== host.metadata.hostname && <Text variant="caption" tone="muted">{host.metadata.hostname}</Text>}
              </Stack>
              {ruleCount !== undefined && <Text variant="caption" tone="muted" noWrap>
                {t('Правил · {count}', { count: ruleCount })}
              </Text>}
            </Stack>
          </Button>;
        })}
        </Stack>
      </ScrollPane> : <Text tone="muted">{search ? t('Серверы не найдены.') : t('Нет доступных серверов-источников.')}</Text>}
      <Pager count={filtered.length} page={currentPage} setPage={setPage} size={pageSize} />
    </Stack>
  </Popover>;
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
  const selectAll = <Checkbox checked={allChecked} mixed={checked > 0 && !allChecked} disabled={busy || !filtered.length}
    onChange={(checked) => onSelect(filtered.map(({ rule }) => rule.id), checked)} layout={{ ariaLabel: t('Выбрать все найденные правила') }} />;
  return <Panel>
    <SectionHeader>
      <Stack direction="col" gap={8}>
        <Text variant="h2" layout={{ role: "heading", headingLevel: 2 }}>{t('Выберите правила для копирования')}</Text>
        <Text tone="muted" breakWord>{t('Источник · {source}', { source: hostName(source) })}</Text>
        <Text tone="muted" breakWord>{t('Получатели · {targets}', { targets: targets.map(hostName).join(', ') })}</Text>
      </Stack>
      <Actions>
        <Button variant="primary" disabled={busy || !selected.size} onClick={onPreview}>{t('Предпросмотр копирования')}</Button>
        <Button variant="outline" disabled={busy} onClick={onCancel}>{t('Отмена')}</Button>
      </Actions>
    </SectionHeader>
    <Actions>
      <Input type="search" placeholder={t('Поиск по порту, IP или действию')} value={query} disabled={busy}
        onChange={(value) => { setQuery(value); setPage(0); }} layout={{ width: 230, ariaLabel: t('Поиск правил для копирования') }} />
      <Text layout={{ role: "status" }}>{t('Выбрано {selected} из {total}', { selected: selected.size, total: rules.length })}</Text>
    </Actions>
    <DataTable columns={[{ width: 35 }, 3, 10]} headers={[selectAll, t('Цепочка'), t('Правило')]}>
      {filtered.slice(current * size, (current + 1) * size).map(({ rule, number, chain, expression }) =>
        <TableRow key={rule.id}>
          <Cell><Checkbox checked={selected.has(rule.id)} disabled={busy} onChange={(checked) => onSelect([rule.id], checked)} layout={{ ariaLabel: t('Перенести правило {number}', { number }) }} /></Cell>
          <Cell>{chain}</Cell>
          <Cell><Text variant="mono" preWrap breakWord selectable>{expression}</Text></Cell>
        </TableRow>)}
      {!filtered.length && <TableRow><Cell>{t('Правила не найдены.')}</Cell></TableRow>}
    </DataTable>
    <Pager count={filtered.length} page={current} setPage={setPage} size={size} />
  </Panel>;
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
    <Field label={label}><Input value={draft[key]} placeholder={hint} onChange={(value) => change(key, value)} layout={{ ariaLabel: label }} /></Field>;
  const sourcesLabel = t('Разрешённые IP / CIDR');
  const sourcesField = <Field label={sourcesLabel}>
    <Textarea rows={3} value={draft.source} placeholder="203.0.113.7, 203.0.113.8" onChange={(value) => change('source', value)}
      layout={{ ariaLabel: sourcesLabel, height: 74, radiusPx: 6, border: 'all', surface: 'background',
        px: 8, py: 6, clip: true, tabIndex: 0 }} />
    <Text variant="caption" tone="muted">{t('Укажите адреса по одному на строку или через запятую.')}</Text>
  </Field>;
  const iface = (label: string, key: 'input' | 'output') => <Field label={label}>
    <Select value={draft[key]} onChange={(value) => change(key, value)} layout={{ ariaLabel: label }} options={[
      { value: '', label: published ? t('Выберите интерфейс') : t('Любой') },
      ...[...new Set([...interfaces, draft[key]])].filter((name) => name && (!published || name !== 'lo'))
        .map((name) => ({ value: name, label: name })),
    ]} />
  </Field>;
  if (published) return <Panel>
    <Text variant="h2" layout={{ role: "heading", headingLevel: 2 }}>{t('Ограничение порта Docker')}</Text>
    <Text tone="muted" breakWord>{hosts.map(hostName).join(', ')}</Text>
    <Text tone="muted" breakWord>{t('Остальные источники будут заблокированы на выбранном интерфейсе для всех семейств, в которых опубликован порт.')}</Text>
    <ResponsiveGrid>
      <Field label={t('Опубликованный порт')}><Select value={draft.ports ? draft.protocol + '/' + draft.ports : ''}
        layout={{ ariaLabel: t('Опубликованный порт') }} onChange={(value) => {
          const [protocol, ports] = value.split('/');
          setDraft((current) => ({ ...current, protocol: protocol === 'udp' ? 'udp' : 'tcp', ports: ports ?? '' }));
        }} options={[
          { value: '', label: t('Выберите опубликованный порт') },
          ...published.map(({ port, protocol, addresses }) => ({
            value: protocol + '/' + port, label: port + '/' + protocol + ' — ' + addresses.join(', '),
          })),
        ]} /></Field>
      {sourcesField}
      {iface(t('Входящий интерфейс'), 'input')}
    </ResponsiveGrid>
    <Actions>
      <Button variant="primary" disabled={busy || !draft.ports || !draft.input || !draft.source.trim()} onClick={() => onPreview(draft)}>{t('Проверить изменения')}</Button>
      <Button variant="outline" disabled={busy} onClick={onCancel}>{t('Отмена')}</Button>
    </Actions>
  </Panel>;
  const eligible = multiSource && draft.direction === 'input' && draft.action === 'accept' &&
    (draft.protocol === 'tcp' || draft.protocol === 'udp');
  const restricted = eligible && dropOthers;
  return <Panel>
    <Text variant="h2" layout={{ role: "heading", headingLevel: 2 }}>{t('Правило nftables')}</Text>
    <Text tone="muted" breakWord>{hosts.map(hostName).join(', ')}</Text>
    <ResponsiveGrid>
      <Field label={t('Направление')}><Select value={draft.direction} layout={{ ariaLabel: t('Направление') }} onChange={(value) => {
        const direction = value as Draft['direction'];
        setDropOthers(false);
        setDraft((prev) => ({ ...prev, direction, input: direction === 'output' ? '' : prev.input,
          output: direction === 'input' ? '' : prev.output, position: '' }));
      }} options={[
        { value: 'input', label: t('Входящий') }, { value: 'output', label: t('Исходящий') }, { value: 'forward', label: t('Транзит') },
      ]} /></Field>
      <Field label={t('Действие')}><Select value={draft.action} layout={{ ariaLabel: t('Действие') }} onChange={(value) => {
        setDropOthers(false);
        change('action', value as Draft['action']);
      }} options={actions.map((value) => ({ value, label: value[0].toUpperCase() + value.slice(1) }))} /></Field>
      <Field label={t('Протокол')}><Select value={draft.protocol} layout={{ ariaLabel: t('Протокол') }} onChange={(value) => {
        const protocol = value as Draft['protocol'];
        if (protocol !== 'tcp' && protocol !== 'udp') setDropOthers(false);
        setDraft((prev) => ({ ...prev, protocol, ports: protocol === 'tcp' || protocol === 'udp' ? prev.ports : '' }));
      }} options={protocols.map((value) => ({ value, label: value === 'any' ? t('Любой') : value.toUpperCase() }))} /></Field>
      {(draft.protocol === 'tcp' || draft.protocol === 'udp') && field(t('Порты назначения'), 'ports', '443, 8000-8010')}
      {eligible ? sourcesField : field(t('Источник IP / CIDR'), 'source', t('Например, 192.0.2.0/24'))}
      {field(t('Назначение IP / CIDR'), 'destination', t('Например, 2001:db8::/32'))}
      {draft.direction !== 'output' && iface(t('Входящий интерфейс'), 'input')}
      {draft.direction !== 'input' && iface(t('Исходящий интерфейс'), 'output')}
      {field(t('Комментарий'), 'comment')}
      {!restricted && field(t('Позиция в цепочке'), 'position', t('В конец'))}
    </ResponsiveGrid>
    {eligible && <Stack direction="col" gap={8}>
      <Checkbox checked={dropOthers} onChange={setDropOthers} label={t('DROP для остальных')} />
      {restricted && <Text variant="caption" tone="muted">{t('Укажите порты и разрешённые адреса. Правила будут добавлены в начало входящей цепочки FWMan.')}</Text>}
    </Stack>}
    <Actions>
      <Button variant="primary" disabled={busy || (restricted && (!draft.ports.trim() || !draft.source.trim()))} onClick={() => onPreview(draft, eligible && draft.source.trim() ? { dropOthers } : undefined)}>{t('Проверить изменения')}</Button>
      <Button variant="outline" disabled={busy} onClick={onCancel}>{t('Отмена')}</Button>
    </Actions>
  </Panel>;
}

export function ChangePanel({ results, busy, copySource, apply, confirm, cancel, close }: {
  results: Result[]; busy: boolean; apply?: () => void; confirm: (targets: Result[]) => void;
  copySource: string; cancel: (targets: Result[]) => void; close: () => void;
}) {
  const { t, message, language } = useTranslation();
  const pending = results.filter(({ deadline, result }) => deadline && !result);
  const reset = results.some(({ plan }) => plan?.reset);
  const previewTitle = reset ? 'Предпросмотр сброса' : copySource ? 'Предпросмотр копирования' : 'Предпросмотр изменений';
  return <Panel>
    <SectionHeader>
      <Stack direction="col" gap={8}><Text variant="h2" layout={{ role: "heading", headingLevel: 2 }}>{apply ? t(previewTitle) : t('Результаты применения')}</Text>
        {copySource && <Text tone="muted" breakWord>{t('Источник · {source}', { source: copySource })}</Text>}
        <Text tone="muted" breakWord>{apply ? (reset ? t('Сначала FWMan временно удалит свои правила. Подтверждение сброса удалит сохранённую конфигурацию и службу загрузки.') :
          t('Сначала запускается пробное применение. Если загрузка правил ещё не настроена, FWMan настроит её при первом сохранении.')) :
          t('До подтверждения работает серверный таймер. По истечении срока сервер вернёт прежние правила.')}</Text>
      </Stack>
      <Actions>
        {apply && <Button variant="primary" disabled={busy || !results.some(({ plan }) => plan)} onClick={apply}>
          {reset ? t('Начать пробный сброс') : t('Применить временно')}</Button>}
        {pending.length > 1 && <>
          <Button variant="primary" disabled={busy} onClick={() => confirm(pending)}>
            {reset ? t('Подтвердить сброс на всех') : t('Сохранить все пробные изменения')}
          </Button>
          <Button variant="outline" disabled={busy} onClick={() => cancel(pending)}>{t('Откатить все')}</Button>
        </>}
        <Button variant="outline" disabled={busy || pending.length > 0} onClick={close}>{t(apply ? 'Изменить выбор' : 'Закрыть')}</Button>
      </Actions>
    </SectionHeader>
    {results.map((item) => {
      const { host, plan, error, deadline, result, warnings } = item;
      return <Stack direction="col" gap={8} key={host.token} layout={{ border: "top", pt: 8 }}>
        <Text weight="semibold">{hostName(host)}</Text>
        {error && <Notice tone="error">{error}</Notice>}
        {result && (error ? <Text tone="muted" breakWord>{message(result)}</Text> : <Notice tone={plan ? 'success' : 'info'}>{result}</Notice>)}
        {warnings && <RuleMessages warnings={warnings} />}
        {!apply && plan && !deadline && !result && <Text tone="muted" breakWord layout={{ role: "status" }}>{t('Пробное применение…')}</Text>}
        {plan && <Stack direction="col" gap={8} key={plan.id}>
          <RuleMessages warnings={plan.warnings} notes={plan.notes} />
          {apply && <RulePreview plan={plan} />}
        </Stack>}
        {deadline && !result && <Actions>
          <Text>{t('Подтвердите до {time}', { time: clockTime(new Date(deadline), language) })}</Text>
          <Button variant="primary" disabled={busy} onClick={() => confirm([item])}>
            {plan?.reset ? t('Подтвердить сброс') : t('Сохранить')}</Button>
          <Button variant="outline" disabled={busy} onClick={() => cancel([item])}>{t('Откатить')}</Button>
        </Actions>}
      </Stack>;
    })}
  </Panel>;
}
