import { Button, Input, ScrollArea, Select, Stack, Text } from '@netcatty/plugin-sdk/semantic-gpui';
import { Actions, SectionHeader } from './controls';
import { useTranslation } from './i18n';
import { Activity, useEffect, useRef, useState } from 'react';
import type { PluginContext } from '@netcatty/plugin-sdk';
import { inspectHost, writeAvailability } from '../adapters';
import { hostIdentity, resolveHosts, uniqueHosts } from '../hosts';
import { draftOf, emptyDraft, newId, nftPolicy } from '../rules';
import { createSshScheduler, errorText, fleet, Ssh } from '../ssh';
import { NoMatchingDeleteRules, transaction } from '../transaction';
import type { Change } from '../transaction';
import type { Backup, Draft, EventRecord, Host, Rule, Snapshot } from '../types';
import { ChangePanel, CopyRuleSelection, RuleAddMenu, RuleEditor } from './ChangePanel';
import type { Result } from './ChangePanel';
import { Server } from './Server';
import { Cell, DataTable, FleetTable, Notice, Pager, TableRow, fwmanRuleCount, hostName, time } from './parts';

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
  const [temporaryNotice, setTemporaryNotice] = useState<{ text: string; tone: 'info' | 'success' }>();
  const [failure, setFailure] = useState('');
  const [mode, setMode] = useState<'fleet' | 'server' | 'history'>('fleet');
  const [editor, setEditor] = useState<Editor>();
  const [copyDraft, setCopyDraft] = useState<CopyDraft>();
  const [addMenu, setAddMenu] = useState<'fleet' | 'server'>();
  const [results, setResults] = useState<Result[]>();
  const [preview, setPreview] = useState(false);
  const [copySource, setCopySource] = useState('');
  const [backups, setBackups] = useState<Backup[]>([]);
  const [history, setHistory] = useState<EventRecord[]>([]);
  const [historyPage, setHistoryPage] = useState(0);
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

  function showTemporaryNotice(text: string, tone: 'info' | 'success' = 'success') {
    setTemporaryNotice({ text, tone });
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
      if (item.status === 'fulfilled') return { host, plan: item.value };
      if (item.reason instanceof NoMatchingDeleteRules) {
        return { host, result: item.reason.message, warnings: item.reason.warnings };
      }
      return { host, error: errorText(item.reason) };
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
        showTemporaryNotice('На сервере ' + hostName(source) + ' нет правил FWMan для копирования.', 'info');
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

  const search = filter.trim().toLowerCase();
  const filtered = !state && !search ? hosts : hosts.filter((host) => {
    const snapshot = snapshots[host.token];
    return (!state || (state === 'errors' ? errors[host.token] || snapshot?.firewalls.some((fw) => fw.error) :
      snapshot?.firewalls.some((fw) => fw.status === state))) &&
      (!search || [hostName(host), host.metadata.hostname, host.metadata.group, snapshot?.os, snapshot?.ssh.local,
        ...(snapshot?.firewalls.map(({ backend }) => backend) ?? [])].join(' ').toLowerCase().includes(search));
  });
  const isBusy = Boolean(busy);
  const refreshTargets = chosen.length ? chosen : hosts;
  const activity = busy || (refreshing.size ? 'Синхронизация по SSH…' : backgroundChecks ? 'Синхронизация по SSH в фоне…' : '');
  const activePanel = Boolean(editor || copyDraft || results);
  const addActionsExpanded = addMenu === 'fleet' && chosen.length > 0;
  const ruleSources = (targets: Host[]) => hosts.filter((host) => !targets.some(({ token }) => token === host.token))
    .map((host) => {
      const ruleCount = fwmanRuleCount(snapshots[host.token], errors[host.token]);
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
  const historyPageSize = 20;

  return <Stack direction="col" layout={{ height: "100%", surface: "background" }}>
    <Stack direction="row" align="center" wrap gap={16} layout={{ px: 20, py: 8, border: "bottom" }}>
      <Text variant="h1" layout={{ role: "heading", headingLevel: 1 }}>{t('Файрвол')}</Text>
      <Stack direction="row" align="center" wrap gap={6} layout={{ role: "navigation", ariaLabel: t('Файрвол') }}>
        <Button variant="outline" active={mode === 'fleet' || mode === 'server'} disabled={activePanel} onClick={() => { setAddMenu(undefined); setMode('fleet'); }} layout={{ ariaPressed: mode === 'fleet' || mode === 'server' }}>{t('Серверы')}</Button>
        <Button variant="outline" active={mode === 'history'} disabled={activePanel} onClick={() => { setAddMenu(undefined); setMode('history'); }} layout={{ ariaPressed: mode === 'history' }}>{t('История')}</Button>
      </Stack>
      {activity && <Text layout={{ role: "status" }}>{message(activity)}</Text>}
    </Stack>
    <ScrollArea axis="y" layout={{ flex: 1, minHeight: 0 }}>
      <Stack direction="col" gap={10} layout={{ p: 16 }}>
      {failure && <Notice tone="error" onDismiss={() => setFailure('')}>{failure}</Notice>}
      {warning && <Notice tone="warning" onDismiss={() => setWarning('')}>{warning}</Notice>}
      {temporaryNotice && <Notice tone={temporaryNotice.tone} onDismiss={() => setTemporaryNotice(undefined)}>{temporaryNotice.text}</Notice>}
      {results && <ChangePanel results={results} busy={isBusy} copySource={copySource} apply={preview ? startTrial : undefined}
        confirm={(targets) => finish(targets, true)} cancel={(targets) => finish(targets, false)}
        close={() => setResults(undefined)} />}
      {copyDraft && !results && <CopyRuleSelection source={copyDraft.source} targets={copyDraft.targets}
        rules={copyDraft.rules} selected={copyDraft.selected} busy={isBusy} onSelect={selectCopyRules}
        onPreview={() => previewCopy(copyDraft)} onCancel={() => setCopyDraft(undefined)} />}
      {editor && !results && <RuleEditor initial={editor.draft} hosts={editor.targets} interfaces={interfaces} busy={isBusy}
        initialDropOthers={editor.dropOthers} multiSource={!editor.original}
        published={editor.docker ? snapshots[editor.targets[0].token]?.docker?.ports ?? [] : undefined}
        onCancel={() => setEditor(undefined)} onPreview={(draft, allowlist) => previewEditor(editor, draft, allowlist)} />}
      {!activePanel && mode === 'fleet' && <Stack direction="col" gap={10}>
        <SectionHeader>
          <Stack direction="col" gap={8}><Text variant="h2" layout={{ role: "heading", headingLevel: 2 }}>{t('Серверы')}</Text><Text tone="muted" breakWord>{t('{hosts} добавлено · {selected} выбрано', { hosts: hosts.length, selected: chosen.length })}</Text></Stack>
          <Actions>
            <Button variant="outline" disabled={isBusy || refreshTargets.every(({ token }) => refreshing.has(token))} onClick={() => refresh(refreshTargets)}>{t('Синхронизировать')}</Button>
            <Button variant="primary" disabled={isBusy} onClick={addHosts}>{t('Выбрать в Vault')}</Button>
          </Actions>
        </SectionHeader>
        {hosts.length ? <>
          <Actions>
            <Input placeholder={t('Поиск по имени, IP и ОС')} value={filter} onChange={(value) => setFilter(value)} layout={{ minWidth: 105, ariaLabel: t('Поиск серверов') }} />
            <Select value={state} onChange={setState} layout={{ ariaLabel: t('Состояние firewall'), minWidth: 140 }} options={[
              { value: '', label: t('Все состояния') }, { value: 'active', label: t('Активен') },
              { value: 'inactive', label: t('Неактивен') }, { value: 'errors', label: t('Ошибки') },
            ]} />
            <Button variant="primary" anchorId="fwman-add-actions" disabled={isBusy || !chosen.length} onClick={() => { setFailure(''); setAddMenu(addActionsExpanded ? undefined : 'fleet'); }} layout={{ ariaExpanded: addActionsExpanded }}>{t('Добавить на выбранных')}</Button>
            {addActionsExpanded && <RuleAddMenu anchor="fwman-add-actions" sources={ruleSources(chosen)}
              busy={isBusy} onClose={() => setAddMenu(undefined)} onCreate={() => openEditor(chosen)}
              onCopy={(source) => chooseCopyRules(source, chosen)} />}
            <Button variant="destructive" disabled={isBusy || !chosen.length} onClick={() => prepare(chosen, { kind: 'reset' })}>
              {t('Сбросить правила выбранных')}
            </Button>
            <Button variant="destructive" disabled={isBusy || !chosen.length} onClick={() => removeHosts(chosen)}>{t('Убрать выбранных из FWMan')}</Button>
          </Actions>
          {filtered.length ? <FleetTable hosts={filtered} snapshots={snapshots} errors={errors} checks={checked}
            toggle={toggle} toggleAll={toggleAll}
            open={(token) => {
              setSelected(token);
              setMode('server');
              loadDetails(hosts.filter((host) => host.token === token));
            }} /> : <Text tone="muted" breakWord>{t('Серверы не найдены.')}</Text>}
        </> : <Text tone="muted" breakWord>{t('Выберите сохранённые SSH-хосты из Vault.')}</Text>}
      </Stack>}
      {mode === 'server' && selectedHost && <Activity mode={activePanel ? 'hidden' : 'visible'}>
        <Stack direction="col" gap={8}>
        <Button variant="ghost" onClick={() => { setAddMenu(undefined); setMode('fleet'); }}>{t('← Все серверы')}</Button>
        <Server key={selectedHost.token} host={selectedHost} snapshot={snapshots[selectedHost.token]}
          failure={errors[selectedHost.token]} busy={isBusy} backups={backups.filter(({ host }) => host === hostIdentity(selectedHost))}
          selectedHostCount={chosen.length}
          addMenu={addMenu === 'server' ? {
            sources: ruleSources([selectedHost]),
            onClose: () => setAddMenu(undefined),
            onCreate: () => openEditor([selectedHost]),
            onCopy: (source) => chooseCopyRules(source, [selectedHost]),
          } : undefined}
          toggleAdd={() => { setFailure(''); setAddMenu(addMenu === 'server' ? undefined : 'server'); }}
          refresh={() => refresh([selectedHost])} refreshing={refreshing.has(selectedHost.token)} remove={() => removeHosts([selectedHost])}
          reset={() => prepare([selectedHost], { kind: 'reset' })}
          addDocker={() => openEditor([selectedHost], emptyDraft, undefined, true)}
          edit={(rule, position) => openEditor([selectedHost], draftOf(rule, position), rule)}
          drop={(rules, batch) => prepare(batch ? chosen : [selectedHost], { kind: 'delete', rules, equivalent: batch })}
          backup={() => backup(selectedHost)} restore={(item) => prepare([selectedHost], { kind: 'restore', rules: item.rules })}
          deleteBackup={(item) => deleteBackup(selectedHost, item)}
          copy={copy} />
        </Stack>
      </Activity>}
      {!activePanel && mode === 'history' && <Stack direction="col" gap={10}>
        <SectionHeader><Text variant="h2" layout={{ role: "heading", headingLevel: 2 }}>{t('История операций')}</Text></SectionHeader>
        <DataTable columns={[2, 2, 5]} headers={[t('Время'), t('Сервер'), t('Результат')]}>
          {history.slice(historyPage * historyPageSize, (historyPage + 1) * historyPageSize).map((entry, i) =>
            <TableRow key={i}><Cell>{time(entry.at, language)}</Cell><Cell>{entry.host}</Cell><Cell>{message(entry.message)}</Cell></TableRow>)}
          {!history.length && <TableRow><Cell>{t('Операций пока нет')}</Cell></TableRow>}
        </DataTable>
        <Pager count={history.length} page={historyPage} setPage={setHistoryPage} size={historyPageSize} />
      </Stack>}
      </Stack>
    </ScrollArea>
  </Stack>;
}
