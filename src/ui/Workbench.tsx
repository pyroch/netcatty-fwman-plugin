import { useTranslation } from './i18n';
import { useEffect, useRef, useState } from 'react';
import type { PluginContext } from '@netcatty/plugin-sdk';
import { inspectHost, writeAvailability } from '../adapters';
import { hostIdentity, resolveHosts, uniqueHosts } from '../hosts';
import { draftOf, emptyDraft, newId, nftPolicy } from '../rules';
import { createSshScheduler, errorText, fleet, Ssh } from '../ssh';
import { transaction } from '../transaction';
import type { Change } from '../transaction';
import type { Backup, Draft, EventRecord, Host, Rule, Snapshot } from '../types';
import { ChangePanel, CopyRuleSelection, RuleAddMenu, RuleEditor } from './ChangePanel';
import type { Result } from './ChangePanel';
import { Compare } from './Compare';
import { Server } from './Server';
import { DataTable, FleetTable, Notice, hostName, time } from './parts';

type Editor = { targets: Host[]; draft: Draft; dropOthers: boolean; original?: Rule; docker?: boolean };
type CopyDraft = { source: Host; targets: Host[]; rules: Rule[]; selected: Set<string> };
const maxBatch = 12;

export function Workbench({ context }: { context: PluginContext }) {
  const { t, message, language } = useTranslation();
  const [hosts, setHosts] = useState<Host[]>([]);
  const [snapshots, setSnapshots] = useState<Record<string, Snapshot>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [selected, setSelected] = useState('');
  const [checked, setChecked] = useState(new Set<string>());
  const [filter, setFilter] = useState('');
  const [state, setState] = useState('');
  const [busy, setBusy] = useState('Загрузка Vault…');
  const [backgroundChecks, setBackgroundChecks] = useState(0);
  const [refreshing, setRefreshing] = useState<ReadonlySet<string>>(new Set());
  const [warning, setWarning] = useState('');
  const [temporaryNotice, setTemporaryNotice] = useState<{ text: string }>();
  const [failure, setFailure] = useState('');
  const [mode, setMode] = useState<'fleet' | 'server' | 'compare' | 'history'>('fleet');
  const [editor, setEditor] = useState<Editor>();
  const [copyDraft, setCopyDraft] = useState<CopyDraft>();
  const [addMenu, setAddMenu] = useState<'fleet' | 'server'>();
  const [results, setResults] = useState<Result[]>();
  const [preview, setPreview] = useState(false);
  const [copySource, setCopySource] = useState('');
  const [backups, setBackups] = useState<Backup[]>([]);
  const [history, setHistory] = useState<EventRecord[]>([]);
  const locked = useRef(true);
  const syncRequests = useRef(new Map<string, { view: 'full' | 'summary' }>());
  const refreshRequests = useRef(new Set<string>());
  const historyRef = useRef<EventRecord[]>([]);
  const historyWrite = useRef(Promise.resolve());
  const [scheduleSsh] = useState(createSshScheduler);
  const ssh = (host: Host, background = false) => new Ssh(context.vault, host.token, (task) => scheduleSsh(task, background));
  const selectedHost = hosts.find(({ token }) => token === selected);
  const chosen = hosts.filter(({ token }) => checked.has(token));

  useEffect(() => {
    if (!temporaryNotice) return;
    const timer = setTimeout(() => {
      setTemporaryNotice((current) => current === temporaryNotice ? undefined : current);
    }, 5000);
    return () => clearTimeout(timer);
  }, [temporaryNotice]);

  function showTemporaryNotice(text: string) {
    setTemporaryNotice({ text });
  }

  function operation(label: string, work: () => Promise<void>) {
    if (locked.current) return;
    locked.current = true;
    setBusy(label);
    setFailure('');
    setWarning('');
    setTemporaryNotice(undefined);
    void work().catch((error) => setFailure(errorText(error))).finally(() => {
      locked.current = false;
      setBusy('');
    });
  }

  async function record(entries: EventRecord[]) {
    const updated = [...entries, ...historyRef.current].slice(0, 100);
    historyRef.current = updated;
    setHistory(updated);
    historyWrite.current = historyWrite.current.then(async () => {
      try { await context.storage.set('history-v1', updated); }
      catch (error) { setWarning('История доступна до закрытия страницы · ' + errorText(error)); }
    });
    await historyWrite.current;
  }

  function sync(targets: Host[], { view = 'full', background = false, onSettled }: {
    view?: 'full' | 'summary'; background?: boolean; onSettled?: (token: string) => void;
  } = {}) {
    const request = { view };
    for (const { token } of targets) syncRequests.current.set(token, request);
    return fleet(targets, async (host) => {
      const currentRequest = () => syncRequests.current.get(host.token) === request;
      try {
        if (!currentRequest()) throw new Error('Проверку заменил более новый запрос.');
        const snapshot = await inspectHost(ssh(host, background), host.metadata.os, view);
        if (currentRequest()) {
          setSnapshots((current) => ({ ...current, [host.token]: snapshot }));
          setErrors((current) => ({ ...current, [host.token]: '' }));
        }
        return snapshot;
      } catch (error) {
        if (currentRequest()) setErrors((current) => ({ ...current, [host.token]: errorText(error) }));
        throw error;
      } finally {
        if (currentRequest()) syncRequests.current.delete(host.token);
        onSettled?.(host.token);
      }
    });
  }

  function backgroundSync(targets: Host[], view: 'full' | 'summary') {
    const pending = targets.filter(({ token }) => syncRequests.current.get(token)?.view !== 'full');
    if (!pending.length) return;
    setBackgroundChecks((count) => count + pending.length);
    void sync(pending, { view, background: true }).finally(() => setBackgroundChecks((count) => count - pending.length));
  }

  function loadDetails(targets: Host[]) {
    backgroundSync(targets.filter(({ token }) => !snapshots[token] || snapshots[token].detailsPending), 'full');
  }

  useEffect(() => {
    let active = true;
    const initialize = async () => {
      const saved = await Promise.allSettled([
        context.storage.get<string[]>('hosts-v1'),
        context.storage.get<Backup[]>('backups-v1'),
        context.storage.get<EventRecord[]>('history-v1'),
      ]);
      if (!active) return;
      if (saved[1].status === 'fulfilled') setBackups(saved[1].value ?? []);
      if (saved[2].status === 'fulfilled') {
        historyRef.current = saved[2].value ?? [];
        setHistory(historyRef.current);
      }
      if (saved[0].status === 'rejected') throw saved[0].reason;
      const { hosts: restored, missing } = await resolveHosts(context.vault, saved[0].value ?? []);
      if (!active) return;
      setHosts(restored);
      if (missing) setWarning('Недоступных привязок Vault · ' + missing + '. Выберите эти серверы заново.');
      backgroundSync(restored, 'summary');
    };
    void initialize().catch((error) => { if (active) setFailure(errorText(error)); }).finally(() => {
      if (!active) return;
      locked.current = false;
      setBusy('');
    });
    return () => {
      active = false;
      syncRequests.current.clear();
    };
  }, [context]);

  function addHosts() {
    operation('Выбор в Vault…', async () => {
      const selection = await context.vault.selectHosts({ title: t('Выберите SSH-серверы для FWMan'), durable: true });
      if (selection.cancelled) return;
      const added = selection.hosts.flatMap(({ hostBindingToken, metadata }) =>
        hostBindingToken && metadata.protocol === 'ssh' ? [{ token: hostBindingToken, metadata }] : []);
      if (!added.length) throw new Error('В выборке нет сохранённых SSH-хостов.');
      let existing = hosts;
      try { existing = (await resolveHosts(context.vault, hosts.map(({ token }) => token))).hosts; }
      catch (error) { setWarning('Vault не подтвердил старые привязки · ' + errorText(error)); }
      const merged = uniqueHosts([...existing, ...added]);
      setHosts(merged);
      setChecked((current) => {
        const selectedIdentities = new Set(hosts.filter(({ token }) => current.has(token)).map(hostIdentity));
        return new Set(merged.filter((host) => selectedIdentities.has(hostIdentity(host))).map(({ token }) => token));
      });
      try { await context.storage.set('hosts-v1', merged.map(({ token }) => token)); }
      catch (error) { setWarning('Привязки доступны до закрытия страницы · ' + errorText(error)); }
      const activeTokens = new Set(merged.map(({ token }) => token));
      for (const { token } of hosts) if (!activeTokens.has(token)) syncRequests.current.delete(token);
      backgroundSync(uniqueHosts(added), 'summary');
    });
  }

  function removeHosts(targets: Host[]) {
    if (!targets.length) return;
    operation('Удаление привязок…', async () => {
      const single = targets.length === 1;
      if (!await context.ui.confirm({
        title: t(single ? 'Убрать сервер из FWMan?' : 'Убрать выбранные серверы из FWMan?'),
        message: single ? hostName(targets[0]) :
          t('Выбрано серверов: {count}. Серверы останутся в Vault, а их правила продолжат действовать.', { count: targets.length }),
        destructive: true,
        confirmLabel: t('Убрать из FWMan'),
      })) return;
      const removed = new Set(targets.map(({ token }) => token));
      const remaining = hosts.filter(({ token }) => !removed.has(token));
      await context.storage.set('hosts-v1', remaining.map(({ token }) => token));
      for (const token of removed) syncRequests.current.delete(token);
      setHosts(remaining);
      setChecked((current) => new Set([...current].filter((token) => !removed.has(token))));
      setSelected('');
      setMode('fleet');
      const revoked = await fleet(targets, (host) => context.vault.revokeHostBinding(host.token));
      const failed = revoked.flatMap((result, i) => result.status === 'rejected'
        ? [hostName(targets[i]) + ' · ' + errorText(result.reason)] : []);
      const removedMessage = single ? 'Сервер убран из списка.' : 'Убрано серверов: ' + targets.length + '.';
      if (failed.length) setWarning(removedMessage + ' Vault не подтвердил отзыв привязок: ' + failed.join('; '));
      else showTemporaryNotice(removedMessage);
    });
  }

  function refresh(targets: Host[]) {
    if (locked.current) return;
    const pending = targets.filter(({ token }) => !refreshRequests.current.has(token));
    if (!pending.length) return;
    for (const { token } of pending) refreshRequests.current.add(token);
    setRefreshing(new Set(refreshRequests.current));
    void sync(pending, {
      onSettled(token) {
        refreshRequests.current.delete(token);
        setRefreshing(new Set(refreshRequests.current));
      },
    }).then((output) => record(pending.map((host, i) => {
      const result = output[i];
      return {
        at: Date.now(), host: hostName(host),
        message: result.status === 'fulfilled' ? 'Проверка SSH и firewall выполнена.' : errorText(result.reason),
      };
    })));
  }

  async function previewChanges(targets: Host[], change: Change, source = '') {
    const plans = await fleet(targets, (host) => transaction.preview(ssh(host), change));
    setResults(targets.map((host, i) => {
      const item = plans[i];
      return item.status === 'fulfilled' ? { host, plan: item.value } : { host, error: errorText(item.reason) };
    }));
    setCopySource(source);
    setPreview(true);
  }

  function prepare(targets: Host[], change: Change) {
    if (!targets.length || targets.length > maxBatch) {
      setFailure('Для одной операции выберите от 1 до ' + maxBatch + ' серверов.');
      return;
    }
    operation('Проверка SSH и синтаксиса…', () => previewChanges(targets, change));
  }

  function chooseCopyRules(source: Host, targets: Host[]) {
    if (!targets.length || targets.length > maxBatch) {
      setFailure('Для копирования выберите от 1 до ' + maxBatch + ' целевых серверов.');
      return;
    }
    operation('Чтение правил источника…', async () => {
      const snapshot = await inspectHost(ssh(source), source.metadata.os, 'write');
      const firewall = snapshot.firewalls.find(({ backend }) => backend === 'nftables');
      if (!firewall?.managed) throw new Error('Не удалось прочитать правила FWMan на ' + hostName(source) +
        (firewall?.error ? ' · ' + firewall.error : '.'));
      if (!firewall.managed.length) {
        showTemporaryNotice('На сервере ' + hostName(source) + ' нет правил FWMan для копирования.');
        return;
      }
      const rules = firewall.managed;
      setCopyDraft({ source, targets, rules, selected: new Set(rules.map(({ id }) => id)) });
      setAddMenu(undefined);
    });
  }

  function selectCopyRules(ids: string[], checked: boolean) {
    setCopyDraft((current) => {
      if (!current) return current;
      const selected = new Set(current.selected);
      for (const id of ids) {
        if (checked) selected.add(id);
        else selected.delete(id);
      }
      return { ...current, selected };
    });
  }

  function previewCopy(draft: CopyDraft) {
    const rules = draft.rules.filter(({ id }) => draft.selected.has(id));
    if (!rules.length) return;
    operation('Проверка выбранных правил и получателей…', () =>
      previewChanges(draft.targets, { kind: 'copy', rules }, hostName(draft.source)));
  }

  function startTrial() {
    operation('Пробное применение…', async () => {
      const entries = results ?? [];
      const targets = entries.filter((entry): entry is Result & { plan: NonNullable<Result['plan']> } => Boolean(entry.plan));
      const reset = targets.some(({ plan }) => plan.reset);
      if (reset && !await context.ui.confirm({
        title: t('Временно сбросить правила FWMan?'),
        message: t('Серверов: {count}. Ограниченные FWMan порты могут стать доступны. Служба загрузки будет удалена только после подтверждения сброса.',
          { count: targets.length }),
        destructive: true, confirmLabel: t('Начать пробный сброс'),
      })) return;
      setPreview(false);
      setCopyDraft(undefined);
      setEditor(undefined);
      const outcomes = await fleet(targets, async ({ host, plan }) => {
        let update: Pick<Result, 'deadline' | 'error' | 'result'>;
        try { update = { deadline: await transaction.apply(ssh(host), plan) }; }
        catch (error) {
          let canceled = false;
          try {
            await transaction.cancel(ssh(host), plan.id);
            canceled = true;
          } catch { /* The timer owns recovery if the SSH channel is already gone. */ }
          update = {
            error: errorText(error) + (canceled ? ' · выполнен откат.' :
              ' · состояние не подтверждено. Если таймер был запущен, он выполнит откат.'),
            result: 'Пробное применение не подтверждено.',
          };
        }
        setResults((current) => current?.map((entry) => entry.host.token === host.token ? { ...entry, ...update } : entry));
        return { at: Date.now(), host: hostName(host), message: update.error ?? 'Пробное применение. Ожидается подтверждение.' };
      });
      await record(outcomes.flatMap((outcome, i) => outcome.status === 'fulfilled' ? [outcome.value] :
        [{ at: Date.now(), host: hostName(targets[i].host), message: errorText(outcome.reason) }]));
    });
  }

  function finish(targets: Result[], commit: boolean) {
    operation(commit ? 'Проверка SSH и сохранение…' : 'Откат…', async () => {
      const outcomes = await fleet(targets, async ({ host, plan, deadline }) => {
        if (!plan) throw new Error('Транзакция отсутствует.');
        if (commit && deadline && Date.now() >= deadline) {
          throw new Error('Время подтверждения истекло. Проверьте конфигурацию после серверного отката.');
        }
        if (commit) await transaction.confirm(ssh(host), plan.id, plan.dockerFingerprint, plan.reset);
        else await transaction.cancel(ssh(host), plan.id);
      });
      const entries = targets.map((item, i) => ({
        ...item, result: outcomes[i].status === 'fulfilled'
          ? (commit ? (item.plan?.reset ? 'Сброс завершён.' : 'Сохранено.') : 'Откат выполнен.')
          : 'Состояние не подтверждено. Проверьте конфигурацию сервера.',
        error: outcomes[i].status === 'rejected' ? errorText((outcomes[i] as PromiseRejectedResult).reason) : undefined,
      }));
      const replacements = new Map(entries.map((entry) => [entry.host.token, entry]));
      setResults((current) => current?.map((entry) => replacements.get(entry.host.token) ?? entry));
      await record(entries.map(({ host, result, error }) => ({
        at: Date.now(), host: hostName(host), message: error ? result + ' ' + error : result,
      })));
      await sync(targets.map(({ host }) => host));
    });
  }

  function copy(text: string) {
    operation('Копирование…', async () => {
      if (await context.clipboard.writeText(text, t('Копировать конфигурацию FWMan'))) showTemporaryNotice('Скопировано.');
    });
  }

  function backup(host: Host) {
    operation('Создание резервной копии…', async () => {
      const [fresh] = await sync([host]);
      if (fresh.status === 'rejected') throw fresh.reason;
      const rules = writeAvailability(fresh.value).managed ?? [];
      const entry = { id: newId(), host: hostIdentity(host), at: Date.now(), rules, raw: nftPolicy(rules) };
      const updated = [entry, ...backups].filter(({ host: token }, i, all) =>
        all.slice(0, i).filter((other) => other.host === token).length < 10).slice(0, 30);
      await context.storage.set('backups-v1', updated);
      setBackups(updated);
      await record([{ at: entry.at, host: hostName(host), message: 'Создана копия правил FWMan.' }]);
      showTemporaryNotice('Резервная копия создана.');
    });
  }

  function deleteBackup(host: Host, item: Backup) {
    operation('Удаление резервной копии…', async () => {
      const index = backups.indexOf(item);
      if (index < 0) return;
      if (!await context.ui.confirm({
        title: t('Удалить резервную копию?'),
        message: hostName(host) + ' · ' + time(item.at, language),
        destructive: true,
        confirmLabel: t('Удалить копию'),
      })) return;

      const updated = backups.filter((_, position) => position !== index);
      await context.storage.set('backups-v1', updated);
      setBackups(updated);
      const message = 'Резервная копия удалена.';
      await record([{ at: Date.now(), host: hostName(host), message }]);
      showTemporaryNotice(message);
    });
  }

  function diagnostics(targets: Host[]) {
    operation('Экспорт диагностики…', async () => {
      const incomplete = targets.filter(({ token }) => !snapshots[token] || snapshots[token].detailsPending);
      const output = await sync(incomplete);
      const fetched = new Map(incomplete.map(({ token }, index) => [token, output[index]]));
      const entries = targets.map((host) => {
        const result = fetched.get(host.token);
        return {
          name: hostName(host), address: host.metadata.hostname,
          state: result?.status === 'fulfilled' ? result.value : snapshots[host.token],
          error: result?.status === 'rejected' ? errorText(result.reason) : result ? '' : errors[host.token],
        };
      });
      const data = JSON.stringify({ exportedAt: new Date().toISOString(), hosts: entries, history }, null, 2);
      const saved = await context.ui.saveFile({ defaultName: 'fwman-diagnostics.json', data, encoding: 'utf8',
        filters: [{ name: 'JSON', extensions: ['json'] }] });
      if (!saved.cancelled) {
        await context.ui.closeFileHandle(saved.handleId);
        showTemporaryNotice('Диагностика сохранена.');
      }
    });
  }

  const filtered = hosts.filter((host) => {
    const snapshot = snapshots[host.token];
    return (!state || (state === 'errors' ? errors[host.token] || snapshot?.firewalls.some((fw) => fw.error) :
      snapshot?.firewalls.some((fw) => fw.status === state))) &&
      [hostName(host), host.metadata.hostname, host.metadata.group, snapshot?.os, snapshot?.ssh.local,
        ...(snapshot?.firewalls.map(({ backend }) => backend) ?? [])].join(' ').toLowerCase().includes(filter.trim().toLowerCase());
  });
  const isBusy = Boolean(busy);
  const refreshTargets = chosen.length ? chosen : hosts;
  const activity = busy || (refreshing.size ? 'Синхронизация по SSH…' : backgroundChecks ? 'Синхронизация по SSH в фоне…' : '');
  const activePanel = Boolean(editor || copyDraft || results);
  const canChangeSelection = preview && Boolean(copyDraft || (editor && results?.some(({ plan }) => !plan)));
  const addActionsExpanded = addMenu === 'fleet' && chosen.length > 0;
  const ruleSources = (targets: Host[]) => hosts.filter((host) => !targets.some(({ token }) => token === host.token))
    .map((host) => {
      const ruleCount = errors[host.token] ? undefined : snapshots[host.token]?.firewalls
        .find(({ backend }) => backend === 'nftables')?.managed?.length;
      return { host, ruleCount };
    }).sort((a, b) => Number(Boolean(b.ruleCount)) - Number(Boolean(a.ruleCount)));
  const toggle = (token: string) => setChecked((current) => {
    const next = new Set(current);
    if (next.has(token)) next.delete(token); else next.add(token);
    return next;
  });
  const toggleAll = (selected: boolean) => setChecked((current) => {
    const next = new Set(current);
    for (const { token } of filtered) {
      if (selected) next.add(token); else next.delete(token);
    }
    return next;
  });
  const openEditor = (targets: Host[], draft = emptyDraft, original?: Rule, docker = Boolean(original?.docker)) => {
    setFailure('');
    setAddMenu(undefined);
    setEditor({ targets, draft, dropOthers: false, original, docker });
  };
  function previewEditor(current: Editor, draft: Draft, allowlist?: { dropOthers: boolean }) {
    setEditor({ ...current, draft, dropOthers: allowlist?.dropOthers ?? false });
    prepare(current.targets, current.docker ? { kind: 'docker', draft, original: current.original } :
      current.original ? { kind: 'edit', draft, original: current.original } :
        allowlist ? { kind: 'allowlist', draft, ...allowlist } : { kind: 'add', draft });
  }

  const interfaces = editor?.targets.flatMap(({ token }) => snapshots[token]?.interfaces ?? []) ?? [];

  return <main className="fwman">
    <header className="top">
      <h1>{t('Файрвол')}</h1>
      <nav className="tabs" aria-label={t('Файрвол')}>
        <button aria-pressed={mode === 'fleet' || mode === 'server' || mode === 'compare'}
          disabled={activePanel} onClick={() => { setAddMenu(undefined); setMode('fleet'); }}>{t('Серверы')}</button>
        <button aria-pressed={mode === 'history'} disabled={activePanel}
          onClick={() => { setAddMenu(undefined); setMode('history'); }}>{t('История')}</button>
      </nav>
      {activity && <span className="activity" role="status">{message(activity)}</span>}
    </header>
    <div className="content">
      {failure && <Notice error onDismiss={() => setFailure('')}>{failure}</Notice>}
      {warning && <Notice onDismiss={() => setWarning('')}>{warning}</Notice>}
      {temporaryNotice && <Notice onDismiss={() => setTemporaryNotice(undefined)}>{temporaryNotice.text}</Notice>}
      {results && <ChangePanel results={results} busy={isBusy} copySource={copySource} apply={preview ? startTrial : undefined}
        confirm={(targets) => finish(targets, true)} cancel={(targets) => finish(targets, false)}
        closeLabel={canChangeSelection ? 'Изменить выбор' : undefined} close={() => {
          if (!canChangeSelection) setEditor(undefined);
          setResults(undefined);
        }} />}
      {copyDraft && !results && <CopyRuleSelection source={copyDraft.source} targets={copyDraft.targets}
        rules={copyDraft.rules} selected={copyDraft.selected} busy={isBusy} onSelect={selectCopyRules}
        onPreview={() => previewCopy(copyDraft)} onCancel={() => setCopyDraft(undefined)} />}
      {editor && !results && <RuleEditor initial={editor.draft} hosts={editor.targets} interfaces={interfaces} busy={isBusy}
        initialDropOthers={editor.dropOthers} multiSource={!editor.original}
        published={editor.docker ? snapshots[editor.targets[0].token]?.docker?.ports ?? [] : undefined}
        onCancel={() => setEditor(undefined)} onPreview={(draft, allowlist) => previewEditor(editor, draft, allowlist)} />}
      {!activePanel && mode === 'fleet' && <section>
        <header className="section-head">
          <div><h2>{t('Серверы')}</h2><p>{t('{hosts} добавлено · {selected} выбрано', { hosts: hosts.length, selected: chosen.length })}</p></div>
          <div className="actions">
            <button disabled={isBusy || refreshTargets.every(({ token }) => refreshing.has(token))}
              onClick={() => refresh(refreshTargets)}>{t('Синхронизировать')}</button>
            <button className="primary" disabled={isBusy} onClick={addHosts}>{t('Выбрать в Vault')}</button>
          </div>
        </header>
        {hosts.length ? <>
          <div className="filters server-toolbar">
            <input aria-label={t('Поиск серверов')} placeholder={t('Поиск по имени, IP и ОС')} value={filter}
              onChange={(event) => setFilter(event.currentTarget.value)} />
            <select aria-label={t('Состояние firewall')} value={state} onChange={(event) => setState(event.currentTarget.value)}>
              <option value="">{t('Все состояния')}</option><option value="active">{t('Активен')}</option>
              <option value="inactive">{t('Неактивен')}</option><option value="errors">{t('Ошибки')}</option>
            </select>
            <button id="fwman-add-actions" className="primary" disabled={isBusy || !chosen.length} aria-expanded={addActionsExpanded}
              onClick={() => { setFailure(''); setAddMenu(addActionsExpanded ? undefined : 'fleet'); }}>{t('Добавить на выбранных')}</button>
            {addActionsExpanded && <RuleAddMenu anchor="fwman-add-actions" sources={ruleSources(chosen)}
              busy={isBusy} onClose={() => setAddMenu(undefined)} onCreate={() => openEditor(chosen)}
              onCopy={(source) => chooseCopyRules(source, chosen)} />}
            <button className="danger" disabled={isBusy || !chosen.length} onClick={() => prepare(chosen, { kind: 'reset' })}>
              {t('Сбросить правила выбранных')}
            </button>
            <button className="danger" disabled={isBusy || !chosen.length} onClick={() => removeHosts(chosen)}>{t('Убрать выбранных из FWMan')}</button>
            <button disabled={isBusy || chosen.length < 2} onClick={() => {
              setMode('compare');
              loadDetails(chosen.slice(0, 2));
            }}>{t('Сравнить')}</button>
            <button disabled={isBusy} onClick={() => diagnostics(chosen.length ? chosen : hosts)}>{t('Экспорт диагностики')}</button>
          </div>
          {filtered.length ? <FleetTable hosts={filtered} snapshots={snapshots} errors={errors} checks={checked}
            toggle={toggle} toggleAll={toggleAll}
            open={(token) => {
              setSelected(token);
              setMode('server');
              loadDetails(hosts.filter((host) => host.token === token));
            }} /> : <p>{t('Серверы не найдены.')}</p>}
        </> : <p>{t('Выберите сохранённые SSH-хосты из Vault.')}</p>}
      </section>}
      {!activePanel && mode === 'server' && selectedHost && <>
        <button className="link" onClick={() => { setAddMenu(undefined); setMode('fleet'); }}>{t('← Все серверы')}</button>
        <Server key={selectedHost.token} host={selectedHost} snapshot={snapshots[selectedHost.token]}
          failure={errors[selectedHost.token]} busy={isBusy} backups={backups.filter(({ host }) => host === hostIdentity(selectedHost))}
          addOpen={addMenu === 'server'}
          toggleAdd={() => { setFailure(''); setAddMenu(addMenu === 'server' ? undefined : 'server'); }}
          refresh={() => refresh([selectedHost])} refreshing={refreshing.has(selectedHost.token)} remove={() => removeHosts([selectedHost])}
          reset={() => prepare([selectedHost], { kind: 'reset' })}
          addDocker={() => openEditor([selectedHost], emptyDraft, undefined, true)}
          edit={(rule, position) => openEditor([selectedHost], draftOf(rule, position), rule)}
          drop={(rule, batch) => prepare(batch ? chosen : [selectedHost], { kind: 'delete', original: rule, equivalent: batch })}
          backup={() => backup(selectedHost)} restore={(item) => prepare([selectedHost], { kind: 'restore', rules: item.rules })}
          deleteBackup={(item) => deleteBackup(selectedHost, item)}
          copy={copy} exportReport={() => diagnostics([selectedHost])} />
        {addMenu === 'server' && <RuleAddMenu anchor="fwman-server-add-actions" sources={ruleSources([selectedHost])}
          busy={isBusy} onClose={() => setAddMenu(undefined)} onCreate={() => openEditor([selectedHost])}
          onCopy={(source) => chooseCopyRules(source, [selectedHost])} />}
      </>}
      {!activePanel && mode === 'compare' && chosen.length >= 2 &&
        <Compare hosts={chosen} snapshots={snapshots} errors={errors} load={(host) => loadDetails([host])}
          copy={copy} close={() => setMode('fleet')} />}
      {!activePanel && mode === 'history' && <section>
        <header className="section-head"><h2>{t('История операций')}</h2></header>
        <DataTable headers={[t('Время'), t('Сервер'), t('Результат')]}>
          {history.map((entry, i) => <tr key={i}><td>{time(entry.at, language)}</td><td>{entry.host}</td><td>{message(entry.message)}</td></tr>)}
          {!history.length && <tr><td colSpan={3}>{t('Операций пока нет')}</td></tr>}
        </DataTable>
      </section>}
    </div>
  </main>;
}
