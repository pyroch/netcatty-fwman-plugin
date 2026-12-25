import { useTranslation } from './i18n';
import { useMemo, useState, type ComponentProps } from 'react';
import type { Backup, Backend, Firewall, Host, Rule, Snapshot } from '../types';
import { DataTable, FwmanServiceState, Notice, Pager, RawText, State, hostName, time } from './parts';
import { RuleAddMenu } from './ChangePanel';
import { writeAvailability } from '../adapters';
import { matchesPort } from '../rules';

const tabs = ['Обзор', 'Правила', 'Слушающие порты', 'Исходная конфигурация', 'Резервные копии'] as const;
type Tab = typeof tabs[number];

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
  return <section className="detail">
    <header className="section-head">
      <div><h2>{hostName(host)}</h2><p>{host.metadata.hostname} · {snapshot?.os || host.metadata.os || t('ОС не определена')}</p></div>
      <div className="actions server-toolbar">
        <button id="fwman-server-add-actions" className="primary" aria-expanded={Boolean(addMenu)} disabled={busy}
          onClick={toggleAdd}>{t('Добавить правило')}</button>
        <button disabled={busy || refreshing} onClick={refresh}>{t(refreshing ? 'Проверка сервера…' : 'Проверить сервер')}</button>
        <button className="danger" disabled={busy || !snapshot || Boolean(failure || writeError)} onClick={reset}>{t('Сбросить правила FWMan')}</button>
        <button className="danger" disabled={busy} onClick={remove}>{t('Убрать из FWMan')}</button>
      </div>
    </header>
    {addMenu && <RuleAddMenu {...addMenu} anchor="fwman-server-add-actions" busy={busy}
      onAddDocker={canWriteNftables && snapshot?.docker?.ports.length ? addDocker : undefined} />}
    {failure && <Notice tone="error">{failure}</Notice>}
    <nav className="tabs" aria-label={t('Сведения о сервере')}>
      {tabs.map((name) => <button key={name} aria-pressed={tab === name} onClick={() => setTab(name)}>{t(name)}</button>)}
    </nav>
    {showBackendFilter && <div className="filters">
      <label>Backend <select value={backend} onChange={(event) => setBackend(event.currentTarget.value as Backend | '')}>
        <option value="">{t('Все backend')}</option>
        {firewalls.map((fw) => <option key={fw.backend}>{fw.backend}</option>)}
      </select></label>
      {firewalls.filter((fw) => fw.status !== 'inactive' && fw.iptablesActivity !== 'nft-only').length > 1 &&
        <Notice tone="warning">{t('Обнаружено несколько активных или непроверенных механизмов. Их правила могут пересекаться.')}</Notice>}
    </div>}
    {tab === 'Обзор' && <>
      {snapshot ? <>
        <dl className="overview">
          <div><dt>{t('Синхронизация')}</dt><dd>{time(snapshot.at, language)}</dd></div>
          <div><dt>{t('Интерфейсы')}</dt><dd>{snapshot.interfaces.join(', ') || '—'}</dd></div>
          <div><dt>{t('IP-адреса')}</dt><dd>{snapshot.addresses.join(', ') || '—'}</dd></div>
          <div><dt>Backend</dt><dd>{firewalls.length ? firewalls.map((fw) =>
            <span className="backend-label" key={fw.backend}>{fw.backend} <State firewall={fw} /></span>) : t('Не обнаружен')}</dd></div>
          <div><dt>{t('Служба FWMan')}</dt><dd>
            <FwmanServiceState installed={failure ? undefined : snapshot.fwmanServiceInstalled} />
          </dd></div>
        </dl>
        {writeError && <Notice tone="warning">{writeError}</Notice>}
        {snapshot.issues.map(({ message: issue, tone }, i) => <Notice key={i} tone={tone}>{issue}</Notice>)}
        {snapshot.dockerError && <Notice tone="error">{t('Публикации Docker · {detail}', { detail: message(snapshot.dockerError) })}</Notice>}
        {firewalls.map((fw) => fw.error &&
          <Notice key={fw.backend} tone="error">{fw.backend} · {message(fw.error)}</Notice>)}
        {visibleFirewalls.map((fw) => <div key={fw.backend}>
          <h3>{t('Политики {backend}', { backend: fw.backend })}</h3>
          <DataTable className="policy-table" headers={[t('Цепочка'), 'Hook', t('Политика'), t('Приоритет')]}>
            {fw.policies.slice(0, 100).map((policy, i) =>
              <tr key={i}><td>{policy.chain}</td><td>{policy.hook}</td><td>{policy.policy}</td><td>{policy.priority ?? '—'}</td></tr>)}
            {!fw.policies.length && <tr><td colSpan={4}>{t('Политики не обнаружены')}</td></tr>}
          </DataTable>
          {fw.policies.length > 100 && <p>{t('Первые 100 цепочек. Остальные доступны в исходной конфигурации.')}</p>}
        </div>)}
      </> : <p>{t('Выполните проверку сервера, чтобы получить состояние firewall.')}</p>}
    </>}
    {tab === 'Правила' && (visibleFirewalls.length ? visibleFirewalls.map((fw) => <section key={fw.backend}>
      {firewalls.length > 1 && <h3>{fw.backend}</h3>}
      {fw.error && <Notice tone="error">{fw.error}</Notice>}
      {fw.partialRules && <Notice>{fw.backend === 'nftables'
        ? t('Большой набор правил. Показаны правила из таблицы FWMan, а политики сторонних цепочек учтены при проверке.')
        : t('Большой набор правил. Показаны политики и примеры правил из каждой таблицы.')}</Notice>}
      {writeError && fw.backend === 'nftables' && <Notice tone="warning">{writeError}</Notice>}
      <Rules firewall={fw} canWrite={canWriteNftables && fw.backend === 'nftables'} busy={busy}
        showSelection={showRuleSelection} selectedHostCount={selectedHostCount} edit={edit} drop={drop} />
    </section>) : <p>{t('Правила пока недоступны.')}</p>)}
    {tab === 'Слушающие порты' && (snapshot?.detailsPending
      ? <p>{failure ? t('Не удалось прочитать сокеты.') : t('Загрузка сокетов…')}</p>
      : snapshot ? <Ports snapshot={snapshot} /> : <p>{t('Сначала проверьте сервер.')}</p>)}
    {tab === 'Исходная конфигурация' && (snapshot?.detailsPending
      ? <p>{failure ? t('Не удалось прочитать исходную конфигурацию.') : t('Загрузка исходной конфигурации…')}</p>
      : visibleFirewalls.length ? visibleFirewalls.map((fw) => <section key={fw.backend}>
        {firewalls.length > 1 && <h3>{fw.backend}</h3>}
        {fw.error && <Notice tone="error">{fw.error}</Notice>}
        {fw.rawError ? <Notice tone="error">{fw.rawError}</Notice> :
          fw.partialRaw && <Notice>{t('Показан сокращённый вывод из-за размера конфигурации.')}</Notice>}
        <div className="actions"><button disabled={busy || !fw.raw}
          onClick={() => copy(fw.raw)}>{fw.partialRaw ? t('Копировать показанный вывод') : t('Копировать конфигурацию')}</button></div>
        <RawText text={fw.raw} />
      </section>) : <p>{t('Конфигурация пока недоступна.')}</p>)}
    {tab === 'Резервные копии' && <div className="backups-panel">
      <div className="actions"><button className="primary" disabled={busy || !canWriteNftables} onClick={backup}>{t('Создать копию правил FWMan')}</button></div>
      {!canWriteNftables && <Notice tone="warning">{writeError || t('Для резервного копирования и восстановления нужен доступный для записи nftables.')}</Notice>}
      <DataTable headers={[t('Создана'), t('Правил'), t('Действия')]}>
        {backups.map((item) => <tr key={item.id}>
          <td>{time(item.at, language)}</td><td>{item.rules.length}</td><td><div className="actions">
            <button disabled={busy || !item.raw} onClick={() => copy(item.raw)}>{t('Копировать')}</button>
            <button disabled={busy || !canWriteNftables} onClick={() => restore(item)}>{t('Предпросмотр восстановления')}</button>
            <button className="danger" disabled={busy} onClick={() => deleteBackup(item)}>{t('Удалить копию')}</button>
          </div></td>
        </tr>)}
        {!backups.length && <tr><td colSpan={3}>{t('Резервных копий пока нет')}</td></tr>}
      </DataTable>
    </div>}
  </section>;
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
  const selectAll = <input type="checkbox" className="fleet-checkbox" aria-label={t('Выбрать все найденные правила')}
    checked={allChecked} aria-checked={selection.length > 0 && !allChecked ? 'mixed' : allChecked}
    disabled={busy || !matching.length} onChange={(event) => select(matching, event.currentTarget.checked)} />;
  const field = (label: string, value: string, change: (text: string) => void) =>
    <input aria-label={label} placeholder={label} value={value}
      onChange={(event) => { setPage(0); setSelected(new Set()); change(event.currentTarget.value); }} />;
  return <>
    <div className="filters">
      {field(t('Поиск по правилам'), search, setSearch)}
      {field(t('Протокол'), protocol, setProtocol)}
      {field(t('Порт'), port, setPort)}
      {field('IP / CIDR', address, setAddress)}
      {field(t('Действие'), action, setAction)}
      <label>{t('Сортировка')} <select value={sort} onChange={(event) => { setPage(0); setSort(event.currentTarget.value as typeof sort); }}>
        <option value="">{t('Порядок firewall')}</option><option value="chain">{t('Цепочка')}</option><option value="protocol">{t('Протокол')}</option>
        <option value="port">{t('Порт')}</option><option value="action">{t('Действие')}</option>
      </select></label>
      {firewall.backend === 'nftables' && <label><input type="checkbox" checked={managedOnly}
        onChange={(event) => { setPage(0); setManagedOnly(event.currentTarget.checked); }} /> {t('Правила FWMan')}</label>}
      {selectable && <>
        <button className="danger" disabled={busy || !selection.length} onClick={() => drop(selection, false)}>
          {t('Удалить выбранные правила ({count})', { count: selection.length })}
        </button>
        <button className="danger" disabled={busy || !selection.length || Boolean(batchUnavailable)}
          title={batchUnavailable} onClick={() => drop(selection, true)}>
          {t('Удалить правила ({rules}) на выбранных серверах ({hosts})', { rules: selection.length, hosts: selectedHostCount })}
        </button>
      </>}
    </div>
    <DataTable className={showSelection ? 'rules-table selectable-rules-table' : 'rules-table'}
      headers={[...(showSelection ? [selectable ? selectAll : ''] : []), t('Цепочка / условия'), t('Протокол'), t('Порт'), t('Адрес'), t('Действие'), '']}>
      {rules.slice(current * size, (current + 1) * size).map((row, i) => {
        const managed = row.managed;
        return <tr key={row.id + '/' + i}>
          {showSelection && <td>{selectable && managed && <input type="checkbox" className="fleet-checkbox"
            aria-label={t('Выбрать правило {number}', { number: current * size + i + 1 })}
            checked={selected.has(managed.id)} disabled={busy}
            onChange={(event) => select([managed], event.currentTarget.checked)} />}</td>}
          <td>{row.chain}<details><summary>{managed?.comment || t('Условия')}</summary><code>{row.expression.slice(0, 1600)}</code></details></td>
          <td>{row.protocol || '—'}</td><td>{row.port || '—'}</td>
          <td>{managed?.docker && <small>{t('Разрешённые IP / CIDR')}</small>}{row.address || '—'}</td>
          <td>{managed?.docker ? dockerAction : row.action}</td>
          <td>{canWrite && managed && <div className="actions">
            <button disabled={busy} onClick={() => {
              const position = managed.docker ? 0 : (firewall.managed ?? []).filter((rule) =>
                !rule.docker && rule.direction === managed.direction).findIndex(({ id }) => id === managed.id) + 1;
              edit(managed, String(position));
            }}>{t('Изменить')}</button>
            <button disabled={busy} onClick={() => drop([managed], false)}>{t('Удалить')}</button>
            {!managed.docker && <button disabled={busy} onClick={() => drop([managed], true)}>{t('Удалить на выбранных')}</button>}
          </div>}</td>
        </tr>;
      })}
      {!rules.length && <tr><td colSpan={showSelection ? 7 : 6}>{t('Правила не найдены')}</td></tr>}
    </DataTable>
    <Pager count={rules.length} page={current} size={size} setPage={setPage} />
  </>;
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
    <div className="filters"><input aria-label={t('Поиск по сокетам')} placeholder={t('Поиск по сокетам')} value={search}
      onChange={(event) => { setPage(0); setSearch(event.currentTarget.value); }} /></div>
    {snapshot.issues.map(({ message, tone }, i) => <Notice key={i} tone={tone}>{message}</Notice>)}
    <DataTable headers={[t('Протокол'), t('Локальный адрес'), t('Порт'), t('Процесс'), 'PID', t('Пользователь')]}>
      {ports.slice(current * size, (current + 1) * size).map((row, i) =>
        <tr key={i}><td>{row.protocol}</td><td>{row.address}</td><td>{row.port}</td>
          <td>{row.process}</td><td>{row.pid}</td><td>{row.user}</td></tr>)}
      {!ports.length && <tr><td colSpan={6}>{t('Слушающие порты не найдены')}</td></tr>}
    </DataTable>
    <Pager count={ports.length} page={current} size={size} setPage={setPage} />
  </>;
}
