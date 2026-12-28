import { Box, Button, ScrollArea, Stack, Text } from '@netcatty/plugin-sdk/semantic-gpui';
import { Checkbox } from './controls';
import { useTranslation, type Language } from './i18n';
import { Children, createContext, useContext, useState, type ReactNode } from 'react';
import type { Firewall, Host, Snapshot } from '../types';

const stateLabel = { active: 'Активен', inactive: 'Неактивен', unknown: 'Не определён' } as const;
export const time = (stamp: number | undefined, language: Language) => stamp ? new Date(stamp).toLocaleString(language) : '—';
export const hostName = (host: Host) => host.metadata.label || host.metadata.hostname;

export function fwmanRuleCount(snapshot: Snapshot | undefined, failure?: string) {
  if (failure) return undefined;
  return snapshot?.firewalls.find(({ backend }) => backend === 'nftables')?.managed?.length;
}

export function Notice({ children, tone = 'info', onDismiss }: {
  children: ReactNode; tone?: 'info' | 'warning' | 'error' | 'success'; onDismiss?: () => void;
}) {
  const { message, t } = useTranslation();
  const content = typeof children === 'string' ? message(children) : children;
  const surface = { info: 'muted', warning: 'warning-soft', error: 'danger-soft', success: 'success-soft' } as const;
  return <Box surface={surface[tone]} radius="sm" layout={{ p: 8 }}>
    <Stack direction="row" align="start" gap={8}>
      <Text breakWord layout={{ flex: 1, minWidth: 0, role: tone === 'error' ? 'alert' : 'status' }}>{content}</Text>
      {onDismiss && <Button variant="ghost" size="xs" onClick={onDismiss} layout={{ ariaLabel: t('Закрыть уведомление') }}>×</Button>}
    </Stack>
  </Box>;
}

function StatusDot({ status, label }: { status: Firewall['status']; label: string }) {
  const tone = { active: 'success', inactive: 'muted', unknown: 'warning' } as const;
  return <Text tone={tone[status]} layout={{ ariaLabel: label, tooltip: label }}>●</Text>;
}

export function State({ firewall }: { firewall: Firewall }) {
  const { t } = useTranslation();
  return <StatusDot status={firewall.status} label={t(stateLabel[firewall.status])} />;
}

export function FwmanServiceState({ installed }: { installed?: boolean }) {
  const { t } = useTranslation();
  if (installed === undefined) return <StatusDot status="unknown" label={t('Не проверена')} />;
  return <StatusDot status={installed ? 'active' : 'inactive'}
    label={t(installed ? 'Установлена' : 'Не установлена')} />;
}

const TableColumns = createContext<number[] | undefined>(undefined);

export function DataTable({ headers, children, columns }: { headers: readonly ReactNode[]; children: ReactNode; columns?: number[] }) {
  return <Box border="all" radius="md" layout={{ width: '100%' }}>
    <TableColumns.Provider value={columns}>
      <TableRow header>{headers.map((header, index) => <Cell key={index} header>{header}</Cell>)}</TableRow>
      {children}
    </TableColumns.Provider>
  </Box>;
}

export function TableRow({ children, header }: { children: ReactNode; header?: boolean }) {
  const columns = useContext(TableColumns);
  return <Stack direction="row" align="start" gap={4}
    layout={{ width: '100%', px: 6, py: 4, border: 'bottom', surface: header ? 'muted' : 'transparent' }}>
    {Children.map(Children.toArray(children), (child, index) =>
      <Box layout={{ flex: columns?.[index] ?? 1, minWidth: 0 }}>{child}</Box>)}
  </Stack>;
}

export function Cell({ children, header }: { children: ReactNode; header?: boolean }) {
  const text = typeof children === 'string' || typeof children === 'number';
  return <Stack direction="col" gap={2} layout={{ minWidth: 0, p: 3 }}>
    {text ? <Text size="sm" weight={header ? 'semibold' : 'normal'} breakWord>{children}</Text> : children}
  </Stack>;
}

export function Pager({ count, page, setPage, size }: {
  count: number; page: number; setPage: (page: number) => void; size: number;
}) {
  const { t } = useTranslation();
  const pages = Math.ceil(count / size);
  if (pages <= 1) return null;
  return <Stack direction="row" align="center" justify="end" gap={8}>
    <Button variant="outline" disabled={page === 0} onClick={() => setPage(page - 1)}>{t('Назад')}</Button>
    <Text>{page + 1} / {pages}</Text>
    <Button variant="outline" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>{t('Далее')}</Button>
  </Stack>;
}

export function RawText({ text }: { text: string }) {
  const { t } = useTranslation();
  const [offset, setOffset] = useState(0);
  const size = 14_000;
  const page = Math.min(offset, Math.max(0, Math.ceil(text.length / size) - 1));
  return <>
    <ScrollArea axis="y" layout={{ maxHeight: 390, p: 8, surface: 'muted', radius: 'sm' }}>
      <Text variant="mono" preWrap breakWord selectable>{text.slice(page * size, (page + 1) * size) || t('Нет данных')}</Text>
    </ScrollArea>
    <Pager count={text.length} page={page} size={size} setPage={setOffset} />
  </>;
}

export function FleetTable({ hosts, snapshots, errors, checks, toggle, toggleAll, open }: {
  hosts: Host[];
  snapshots: Record<string, Snapshot>;
  errors: Record<string, string>;
  checks: Set<string>;
  toggle: (token: string) => void;
  toggleAll: (checked: boolean) => void;
  open: (token: string) => void;
}) {
  const { t, message, language } = useTranslation();
  const [page, setPage] = useState(0);
  const size = 24;
  const current = Math.min(page, Math.max(0, Math.ceil(hosts.length / size) - 1));
  const allChecked = hosts.length > 0 && hosts.every(({ token }) => checks.has(token));
  const someChecked = hosts.some(({ token }) => checks.has(token));
  const selectAll = <Checkbox mixed={someChecked && !allChecked} checked={allChecked} disabled={!hosts.length}
    onChange={toggleAll} layout={{ ariaLabel: t('Выбрать все серверы в списке'),
      tooltip: t('Выбрать или снять выделение всех серверов по текущему фильтру') }} />;
  return <>
    <DataTable columns={[1, 5, 3, 3, 2, 2, 3]} headers={[selectAll, t('Сервер / адрес'), t('ОС'), 'Firewall',
      t('Служба FWMan'), t('Правила FWMan'), t('Синхронизация')]}>
      {hosts.slice(current * size, (current + 1) * size).map((host) => {
        const { token, metadata } = host;
        const snapshot = snapshots[token];
        return <TableRow key={token}>
          <Cell><Checkbox checked={checks.has(token)} onChange={() => toggle(token)} layout={{ ariaLabel: t('Выбрать {host}', { host: hostName(host) }) }} /></Cell>
          <Cell>
            <Button variant="ghost" onClick={() => open(token)}>{hostName(host)}</Button>
            <Text variant="caption" tone="muted">{metadata.hostname}{metadata.port ? ':' + metadata.port : ''}</Text>
            {snapshot?.ssh.local && snapshot.ssh.local !== metadata.hostname && <Text variant="caption" tone="muted">{snapshot.ssh.local}</Text>}
          </Cell>
          <Cell>{snapshot?.os || metadata.os || '—'}</Cell>
          <Cell>
            {errors[token] ? <Text layout={{ tooltip: message(errors[token]) }}>{t('Ошибка SSH')}</Text> :
              snapshot?.firewalls.length ? snapshot.firewalls.map((fw) =>
                <Stack direction="row" align="center" gap={4} key={fw.backend}>{fw.backend} <State firewall={fw} /></Stack>) :
                snapshot ? t('Не обнаружен') : '—'}
          </Cell>
          <Cell><FwmanServiceState installed={errors[token] ? undefined : snapshot?.fwmanServiceInstalled} /></Cell>
          <Cell>{fwmanRuleCount(snapshot, errors[token]) ?? '—'}</Cell>
          <Cell>{time(snapshot?.at, language)}</Cell>
        </TableRow>;
      })}
    </DataTable>
    <Pager count={hosts.length} page={current} size={size} setPage={setPage} />
  </>;
}
