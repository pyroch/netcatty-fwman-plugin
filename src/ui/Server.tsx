import { Box, Button, Stack } from '@netcatty/plugin-sdk/semantic-gpui';
import { Actions, Checkbox, Input, LinkButton, ResponsiveGrid, SectionHeader, Select, TabButton, Text } from './controls';
import { useTranslation } from './i18n';
import { useMemo, useState, type ComponentProps, type ReactNode } from 'react';
import type { Backup, Backend, Firewall, Host, Rule, Snapshot } from '../types';
import { BackendStatus, Cell, DataTable, FwmanServiceState, Notice, Pager, RawText, TableRow, hostName, time } from './parts';
import { RuleAddMenu } from './ChangePanel';
import { writeAvailability } from '../adapters';
import { matchesPort } from '../rules';

const tabs = ['Обзор', 'Правила', 'Слушающие порты', 'Исходная конфигурация', 'Резервные копии'] as const;
type Tab = typeof tabs[number];

function OverviewCard({ label, children }: { label: string; children: ReactNode }) {
  return <Box border="all" radius="md" layout={{ minWidth: 0, p: 12, radiusPx: 8 }}>
    <Stack direction="col" gap={3} layout={{ minWidth: 0 }}>
      <Text tone="muted">{label}</Text>
      {typeof children === 'string' ? <Text layout={{ width: '100%' }} selectable>{children}</Text> : children}
    </Stack>
  </Box>;
}

export function Server({ host, snapshot, failure, busy, backups, refresh, refreshing, remove, reset, addDocker, edit, drop, backup,
  restore, deleteBackup, copy, addMenu, toggleAdd, selectedHostCount }: {
  host: Host; snapshot?: Snapshot; failure?: string; busy: boolean; backups: Backup[];
  refresh: () => void; refreshing: boolean; remove: () => void; edit: (rule: Rule, position: string) => void;
  reset: () => void;
  addDocker: () => void;
  drop: (rules: Rule[], batch: boolean) => void; backup: () => void; restore: (backup: Backup) => void;
  deleteBackup: (backup: Backup) => void;
  copy: (text: string) => void;
  addMenu?: Pick<ComponentProps<typeof RuleAddMenu>, 'sources' | 'onClose' | 'onCreate' | 'onCopy'>;
  toggleAdd: () => void;
  selectedHostCount: number;
}) {
  const { t, message, language } = useTranslation();
  const [tab, setTab] = useState<Tab>('Обзор');
  const [backend, setBackend] = useState<Backend | ''>('');
  const firewalls = snapshot?.firewalls ?? [];
  const selected = firewalls.find((fw) => fw.backend === backend) ??
    (firewalls.length === 1 ? firewalls[0] : undefined);
  const visibleFirewalls = selected ? [selected] : firewalls;
  const showBackendFilter = firewalls.length > 1 && tab !== 'Слушающие порты' && tab !== 'Резервные копии';
  let writeError = '';
  if (snapshot) {
    try { writeAvailability(snapshot); }
    catch (error) { writeError = (error as Error).message; }
  }
  const canWriteNftables = Boolean(snapshot && !failure && !writeError);
  const showRuleSelection = canWriteNftables && visibleFirewalls.some((fw) => fw.backend === 'nftables' && fw.managed?.length);
  return <Stack direction="col" gap={10}>
    <SectionHeader>
      <Stack direction="col" gap={4} layout={{ minWidth: 0 }}>
        <Text variant="h2" layout={{ role: 'heading', headingLevel: 2 }}>{hostName(host)}</Text>
        <Text tone="muted">{host.metadata.hostname + ' · ' + (snapshot?.os || host.metadata.os || t('ОС не определена'))}</Text>
      </Stack>
      <Actions>
        <Button variant="primary" anchorId="fwman-server-add-actions" disabled={busy} onClick={toggleAdd} layout={{ ariaExpanded: Boolean(addMenu) }}>{t('Добавить правило')}</Button>
        <Button variant="outline" disabled={busy || refreshing} onClick={refresh}>{t(refreshing ? 'Проверка сервера…' : 'Проверить сервер')}</Button>
        <Button variant="destructive" disabled={busy || !snapshot || Boolean(failure || writeError)} onClick={reset}>{t('Сбросить правила FWMan')}</Button>
        <Button variant="destructive" disabled={busy} onClick={remove}>{t('Убрать из FWMan')}</Button>
      </Actions>
    </SectionHeader>
    {addMenu && <RuleAddMenu {...addMenu} anchor="fwman-server-add-actions" busy={busy}
      onAddDocker={canWriteNftables && snapshot?.docker?.ports.length ? addDocker : undefined} />}
    {failure && <Notice tone="error">{failure}</Notice>}
    <Stack direction="row" align="center" wrap gap={6} layout={{ role: "navigation", ariaLabel: t('Сведения о сервере') }}>
      {tabs.map((name) => <TabButton active={tab === name} key={name} onClick={() => setTab(name)}>{t(name)}</TabButton>)}
    </Stack>
    {showBackendFilter && <Actions>
      <Select value={backend} layout={{ ariaLabel: 'Backend', minWidth: 140 }} onChange={(value) => setBackend(value as Backend | '')}
        options={[{ value: '', label: t('Все backend') }, ...firewalls.map(({ backend }) => ({ value: backend, label: backend }))]} />
      {firewalls.filter((fw) => fw.status !== 'inactive' && fw.iptablesActivity !== 'nft-only').length > 1 &&
        <Notice tone="warning">{t('Обнаружено несколько активных или непроверенных механизмов. Их правила могут пересекаться.')}</Notice>}
    </Actions>}
    {tab === 'Обзор' && <>
      {snapshot ? <>
        <ResponsiveGrid>
          <OverviewCard label={t('Синхронизация')}>{time(snapshot.at, language)}</OverviewCard>
          <OverviewCard label={t('Интерфейсы')}>{snapshot.interfaces.join(', ') || '—'}</OverviewCard>
          <OverviewCard label={t('IP-адреса')}>{snapshot.addresses.join(', ') || '—'}</OverviewCard>
          <OverviewCard label="Backend">{firewalls.length ? <Stack direction="row" wrap gap={5}>
            {firewalls.map((fw) => <BackendStatus key={fw.backend} firewall={fw} />)}
          </Stack> : t('Не обнаружен')}</OverviewCard>
          <OverviewCard label={t('Служба FWMan')}>
            <Stack direction="row" align="center" layout={{ minHeight: 19 }}>
              <FwmanServiceState installed={failure ? undefined : snapshot.fwmanServiceInstalled} />
            </Stack>
          </OverviewCard>
        </ResponsiveGrid>
        {writeError && <Notice tone="warning">{writeError}</Notice>}
        {snapshot.issues.map(({ message: issue, tone }, i) => <Notice key={i} tone={tone}>{issue}</Notice>)}
        {snapshot.dockerError && <Notice tone="error">{t('Публикации Docker · {detail}', { detail: message(snapshot.dockerError) })}</Notice>}
        {firewalls.map((fw) => fw.error &&
          <Notice key={fw.backend} tone="error">{fw.backend} · {message(fw.error)}</Notice>)}
        {visibleFirewalls.map((fw) => <Stack direction="col" gap={8} key={fw.backend}>
          <Text variant="h3" layout={{ role: "heading", headingLevel: 3 }}>{t('Политики {backend}', { backend: fw.backend })}</Text>
          <DataTable headers={[t('Цепочка'), 'Hook', t('Политика'), t('Приоритет')]}>
            {fw.policies.slice(0, 100).map((policy, i) =>
              <TableRow key={i}><Cell>{policy.chain}</Cell><Cell>{policy.hook}</Cell><Cell>{policy.policy}</Cell><Cell>{policy.priority ?? '—'}</Cell></TableRow>)}
            {!fw.policies.length && <TableRow><Cell>{t('Политики не обнаружены')}</Cell></TableRow>}
          </DataTable>
          {fw.policies.length > 100 && <Text tone="muted" breakWord>{t('Первые 100 цепочек. Остальные доступны в исходной конфигурации.')}</Text>}
        </Stack>)}
      </> : <Text tone="muted" breakWord>{t('Выполните проверку сервера, чтобы получить состояние firewall.')}</Text>}
    </>}
    {tab === 'Правила' && (visibleFirewalls.length ? visibleFirewalls.map((fw) => <Stack direction="col" gap={10} key={fw.backend}>
      {firewalls.length > 1 && <Text variant="h3" layout={{ role: "heading", headingLevel: 3 }}>{fw.backend}</Text>}
      {fw.error && <Notice tone="error">{fw.error}</Notice>}
      {fw.partialRules && <Notice>{fw.backend === 'nftables'
        ? t('Большой набор правил. Показаны правила из таблицы FWMan, а политики сторонних цепочек учтены при проверке.')
        : t('Большой набор правил. Показаны политики и примеры правил из каждой таблицы.')}</Notice>}
      {writeError && fw.backend === 'nftables' && <Notice tone="warning">{writeError}</Notice>}
      <Rules firewall={fw} canWrite={canWriteNftables && fw.backend === 'nftables'} busy={busy}
        showSelection={showRuleSelection} selectedHostCount={selectedHostCount} edit={edit} drop={drop} />
    </Stack>) : <Text tone="muted" breakWord>{t('Правила пока недоступны.')}</Text>)}
    {tab === 'Слушающие порты' && (snapshot?.detailsPending
      ? <Text tone="muted" breakWord>{failure ? t('Не удалось прочитать сокеты.') : t('Загрузка сокетов…')}</Text>
      : snapshot ? <Ports snapshot={snapshot} /> : <Text tone="muted" breakWord>{t('Сначала проверьте сервер.')}</Text>)}
    {tab === 'Исходная конфигурация' && (snapshot?.detailsPending
      ? <Text tone="muted" breakWord>{failure ? t('Не удалось прочитать исходную конфигурацию.') : t('Загрузка исходной конфигурации…')}</Text>
      : visibleFirewalls.length ? visibleFirewalls.map((fw) => <Stack direction="col" gap={10} key={fw.backend}>
        {firewalls.length > 1 && <Text variant="h3" layout={{ role: "heading", headingLevel: 3 }}>{fw.backend}</Text>}
        {fw.error && <Notice tone="error">{fw.error}</Notice>}
        {fw.rawError ? <Notice tone="error">{fw.rawError}</Notice> :
          fw.partialRaw && <Notice>{t('Показан сокращённый вывод из-за размера конфигурации.')}</Notice>}
        <Actions><Button variant="outline" disabled={busy || !fw.raw} onClick={() => copy(fw.raw)}>{fw.partialRaw ? t('Копировать показанный вывод') : t('Копировать конфигурацию')}</Button></Actions>
        <RawText text={fw.raw} />
      </Stack>) : <Text tone="muted" breakWord>{t('Конфигурация пока недоступна.')}</Text>)}
    {tab === 'Резервные копии' && <Stack direction="col" gap={8}>
      <Actions><Button variant="primary" disabled={busy || !canWriteNftables} onClick={backup}>{t('Создать копию правил FWMan')}</Button></Actions>
      {!canWriteNftables && <Notice tone="warning">{writeError || t('Для резервного копирования и восстановления нужен доступный для записи nftables.')}</Notice>}
      <DataTable columns={[2, 1, 5]} headers={[t('Создана'), t('Правил'), t('Действия')]}>
        {backups.map((item) => <TableRow key={item.id}>
          <Cell>{time(item.at, language)}</Cell><Cell>{item.rules.length}</Cell><Cell><Actions>
            <Button variant="outline" disabled={busy || !item.raw} onClick={() => copy(item.raw)}>{t('Копировать')}</Button>
            <Button variant="outline" disabled={busy || !canWriteNftables} onClick={() => restore(item)}>{t('Предпросмотр восстановления')}</Button>
            <Button variant="destructive" disabled={busy} onClick={() => deleteBackup(item)}>{t('Удалить копию')}</Button>
          </Actions></Cell>
        </TableRow>)}
        {!backups.length && <TableRow><Cell>{t('Резервных копий пока нет')}</Cell></TableRow>}
      </DataTable>
    </Stack>}
  </Stack>;
}

function Rules({ firewall, canWrite, busy, showSelection, selectedHostCount, edit, drop }: {
  firewall: Firewall; canWrite: boolean; busy: boolean; showSelection: boolean; edit: (rule: Rule, position: string) => void;
  drop: (rules: Rule[], batch: boolean) => void; selectedHostCount: number;
}) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('');
  const [port, setPort] = useState('');
  const [address, setAddress] = useState('');
  const [action, setAction] = useState('');
  const [sort, setSort] = useState<'chain' | 'protocol' | 'port' | 'action' | ''>('');
  const [managedOnly, setManagedOnly] = useState(false);
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState(new Set<string>());
  const size = 15;
  const dockerAction = t('DROP для остальных');
  const rules = useMemo(() => {
    const [query, protocolQuery, addressQuery, actionQuery] = [search, protocol, address, action]
      .map((value) => value.trim().toLowerCase());
    const portQuery = port.trim();
    const has = (text: string, value: string) => !value || text.toLowerCase().includes(value);
    const filtered = managedOnly || query || protocolQuery || portQuery || addressQuery || actionQuery
      ? firewall.rules.filter((row) =>
        (!managedOnly || row.managed) && (!query || has(row.chain + ' ' + row.expression, query)) &&
        has(row.protocol, protocolQuery) && (!portQuery || matchesPort(row.port, portQuery)) &&
        has(row.address, addressQuery) && (has(row.action, actionQuery) || (row.managed?.docker && has(dockerAction, actionQuery))))
      : firewall.rules;
    return sort ? [...filtered].sort((a, b) => a[sort].localeCompare(b[sort], undefined, { numeric: true })) : filtered;
  }, [firewall.rules, managedOnly, search, protocol, port, address, action, dockerAction, sort]);
  const current = Math.min(page, Math.max(0, Math.ceil(rules.length / size) - 1));
  const selectable = canWrite && showSelection;
  const matching = useMemo(() => selectable ? rules.flatMap(({ managed }) => managed ? [managed] : []) : [], [rules, selectable]);
  const selection = matching.filter(({ id }) => selected.has(id));
  const batchUnavailable = selection.some((rule) => rule.docker) ? t('Ограничения Docker удаляются на каждом сервере отдельно.') :
    selectedHostCount === 0 ? t('Отметьте целевые серверы в списке серверов.') : undefined;
  const allChecked = matching.length > 0 && selection.length === matching.length;
  function select(items: Rule[], checked: boolean) {
    setSelected((previous) => {
      const next = new Set(previous);
      for (const { id } of items) {
        if (checked) next.add(id); else next.delete(id);
      }
      return next;
    });
  }
  const selectAll = <Checkbox checked={allChecked} mixed={selection.length > 0 && !allChecked}
    disabled={busy || !matching.length} onChange={(checked) => select(matching, checked)} layout={{ ariaLabel: t('Выбрать все найденные правила') }} />;
  const field = (label: string, value: string, change: (text: string) => void, width = 110) =>
    <Input placeholder={label} value={value} onChange={(value) => { setPage(0); setSelected(new Set()); change(value); }}
      layout={{ width, ariaLabel: label }} />;
  return <>
    <Actions>
      {field(t('Поиск по правилам'), search, setSearch, 190)}
      {field(t('Протокол'), protocol, setProtocol)}
      {field(t('Порт'), port, setPort)}
      {field('IP / CIDR', address, setAddress)}
      {field(t('Действие'), action, setAction)}
      <Select value={sort} layout={{ ariaLabel: t('Сортировка'), minWidth: 140 }}
        onChange={(value) => { setPage(0); setSort(value as typeof sort); }} options={[
          { value: '', label: t('Порядок firewall') }, { value: 'chain', label: t('Цепочка') },
          { value: 'protocol', label: t('Протокол') }, { value: 'port', label: t('Порт') }, { value: 'action', label: t('Действие') },
        ]} />
      {firewall.backend === 'nftables' && <Checkbox label={t('Правила FWMan')} checked={managedOnly}
        onChange={(checked) => { setPage(0); setManagedOnly(checked); }} />}
      {selectable && <>
        <Button variant="destructive" disabled={busy || !selection.length} onClick={() => drop(selection, false)}>
          {t('Удалить выбранные правила ({count})', { count: selection.length })}
        </Button>
        <Button variant="destructive" disabled={busy || !selection.length || Boolean(batchUnavailable)} title={batchUnavailable} onClick={() => drop(selection, true)}>
          {t('Удалить правила ({rules}) на выбранных серверах ({hosts})', { rules: selection.length, hosts: selectedHostCount })}
        </Button>
      </>}
    </Actions>
    <DataTable minWidth={660} columns={[...(showSelection ? [{ width: 35 }] : []), 4, 2, 2, 3, 2, 4]}
      headers={[...(showSelection ? [selectable ? selectAll : ''] : []), t('Цепочка / условия'), t('Протокол'), t('Порт'), t('Адрес'), t('Действие'), '']}>
      {rules.slice(current * size, (current + 1) * size).map((row, i) => {
        const managed = row.managed;
        return <TableRow key={row.id + '/' + i}>
          {showSelection ? <Cell>{selectable && managed && <Checkbox checked={selected.has(managed.id)} disabled={busy}
            onChange={(checked) => select([managed], checked)} layout={{ ariaLabel: t('Выбрать правило {number}', { number: current * size + i + 1 }) }} />}</Cell> : null}
          <Cell><Text breakWord>{row.chain}</Text>
            <RuleConditions title={managed?.comment || t('Условия')} expression={row.expression} />
          </Cell>
          <Cell>{row.protocol || '—'}</Cell><Cell>{row.port || '—'}</Cell>
          <Cell>{managed?.docker && <Text variant="caption" tone="muted">{t('Разрешённые IP / CIDR')}</Text>}
            <Text breakWord>{row.address || '—'}</Text>
          </Cell>
          <Cell>{managed?.docker ? dockerAction : row.action}</Cell>
          <Cell>{canWrite && managed && <Actions>
            <Button variant="outline" disabled={busy} onClick={() => {
              const position = managed.docker ? 0 : (firewall.managed ?? []).filter((rule) =>
                !rule.docker && rule.direction === managed.direction).findIndex(({ id }) => id === managed.id) + 1;
              edit(managed, String(position));
            }}>{t('Изменить')}</Button>
            <Button variant="outline" disabled={busy} onClick={() => drop([managed], false)}>{t('Удалить')}</Button>
            {!managed.docker && <Button variant="outline" disabled={busy} onClick={() => drop([managed], true)}>{t('Удалить на выбранных')}</Button>}
          </Actions>}</Cell>
        </TableRow>;
      })}
      {!rules.length && <TableRow><Cell>{t('Правила не найдены')}</Cell></TableRow>}
    </DataTable>
    <Pager count={rules.length} page={current} size={size} setPage={setPage} />
  </>;
}

function RuleConditions({ title, expression }: { title: string; expression: string }) {
  const [open, setOpen] = useState(false);
  return <Stack direction="col" gap={4}>
    <LinkButton expanded={open} onClick={() => setOpen(!open)}>{title}</LinkButton>
    {open && <Text variant="mono" preWrap breakWord selectable>{expression.slice(0, 1600)}</Text>}
  </Stack>;
}

function Ports({ snapshot }: { snapshot: Snapshot }) {
  const { t } = useTranslation();
  const [page, setPage] = useState(0);
  const [search, setSearch] = useState('');
  const size = 25;
  const ports = useMemo(() => {
    const query = search.trim().toLowerCase();
    return query ? snapshot.listeners.filter((row) => Object.values(row).join(' ').toLowerCase().includes(query)) : snapshot.listeners;
  }, [search, snapshot.listeners]);
  const current = Math.min(page, Math.max(0, Math.ceil(ports.length / size) - 1));
  return <>
    <Actions><Input placeholder={t('Поиск по сокетам')} value={search} onChange={(value) => { setPage(0); setSearch(value); }}
      layout={{ width: 190, ariaLabel: t('Поиск по сокетам') }} /></Actions>
    {snapshot.issues.map(({ message, tone }, i) => <Notice key={i} tone={tone}>{message}</Notice>)}
    <DataTable headers={[t('Протокол'), t('Локальный адрес'), t('Порт'), t('Процесс'), 'PID', t('Пользователь')]}>
      {ports.slice(current * size, (current + 1) * size).map((row, i) =>
        <TableRow key={i}><Cell>{row.protocol}</Cell><Cell>{row.address}</Cell><Cell>{row.port}</Cell>
          <Cell>{row.process}</Cell><Cell>{row.pid}</Cell><Cell>{row.user}</Cell></TableRow>)}
      {!ports.length && <TableRow><Cell>{t('Слушающие порты не найдены')}</Cell></TableRow>}
    </DataTable>
    <Pager count={ports.length} page={current} size={size} setPage={setPage} />
  </>;
}
