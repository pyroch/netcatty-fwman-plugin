import { Box, Button, Stack } from '@netcatty/plugin-sdk/semantic-gpui';
import { Checkbox, LinkButton, ScrollPane, Text } from './controls';
import { useTranslation, type Language } from './i18n';
import { Children, createContext, useContext, useState, type ReactNode } from 'react';
import type { Firewall, Host, Snapshot } from '../types';

const stateLabel = { active: 'Активен', inactive: 'Неактивен', unknown: 'Не определён' } as const;
const neutral = 0x858585ff;
const warning = 0xce7e0dff;
const success = 0x31b870ff;
const twoDigits = (part: number) => String(part).padStart(2, '0');

export function clockTime(date: Date, language: Language) {
  return language === 'ru' ? [date.getHours(), date.getMinutes(), date.getSeconds()].map(twoDigits).join(':') :
    date.toLocaleTimeString(language);
}

export function time(stamp: number | undefined, language: Language) {
  if (!stamp) return '—';
  const date = new Date(stamp);
  return language === 'ru' ? `${twoDigits(date.getDate())}.${twoDigits(date.getMonth() + 1)}.${date.getFullYear()}, ${clockTime(date, language)}` :
    date.toLocaleString(language);
}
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
  const accent = { info: neutral, warning, error: 0xd64b3bff, success };
  return <Box surface="muted" border="all" radius="md" overflow="hidden" layout={{ py: 7, px: 10 }}>
    <Box layout={{ absolute: true, left: 0, top: 0, bottom: 0, width: 3, backgroundRgba: accent[tone] }} />
    <Stack direction="row" align="start" gap={8}>
      <Text breakWord layout={{ flex: 1, minWidth: 0, role: tone === 'error' ? 'alert' : 'status' }}>{content}</Text>
      {onDismiss && <Button variant="ghost" size="xs" onClick={onDismiss} layout={{ ariaLabel: t('Закрыть уведомление') }}>×</Button>}
    </Stack>
  </Box>;
}

function StatusDot({ status, label }: { status: Firewall['status']; label: string }) {
  const background = { active: success, inactive: neutral, unknown: warning };
  return <Box radius="full" layout={{ width: 9, height: 9, flexShrink: 0,
    backgroundRgba: background[status], ariaLabel: label, tooltip: label }} />;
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

export function BackendStatus({ firewall }: { firewall: Firewall }) {
  return <Stack direction="row" align="center" gap={5} layout={{ flexShrink: 0 }}>
    <Text noWrap>{firewall.backend}</Text>
    <State firewall={firewall} />
  </Stack>;
}

type TableColumn = number | { width: number; centered?: boolean };
const TableLayout = createContext<{ columns?: TableColumn[]; fleet?: boolean }>({});

export function DataTable({ headers, children, columns, minWidth = 0, fleet }: {
  headers: readonly ReactNode[]; children: ReactNode; columns?: TableColumn[]; minWidth?: number; fleet?: boolean;
}) {
  return <ScrollPane axis="x" layout={{ width: '100%', minWidth: 0, flexShrink: 0 }}>
    <Box border="all" radius="md" overflow="hidden" layout={{ width: '100%', minWidth }}>
      <TableLayout.Provider value={{ columns, fleet }}>
        <TableRow header>{headers.map((label, index) =>
          <Cell key={index} header>{label}</Cell>)}
        </TableRow>
        {children}
      </TableLayout.Provider>
    </Box>
  </ScrollPane>;
}

export function TableRow({ children, header }: { children: ReactNode; header?: boolean }) {
  const { columns, fleet } = useContext(TableLayout);
  const cells = Children.toArray(children);
  return <Stack direction="row" align={header || fleet ? 'center' : 'start'}
    layout={{ width: '100%', py: 7, border: 'bottom', surface: header ? 'muted' : 'transparent' }}>
    {Children.map(cells, (child, index) => {
      const column = cells.length > 1 ? columns?.[index] : undefined;
      const sizing = typeof column === 'object' ? { width: column.width, flexShrink: 0 } : { flex: column ?? 1 };
      return <Stack direction="col" align={typeof column === 'object' && column.centered ? 'center' : 'stretch'}
        layout={{ minWidth: 0, ...sizing }}>{child}</Stack>;
    })}
  </Stack>;
}

export function Cell({ children, header }: { children: ReactNode; header?: boolean }) {
  const { fleet } = useContext(TableLayout);
  const text = typeof children === 'string' || typeof children === 'number';
  return <Stack direction="col" gap={2} layout={{ minWidth: 0, px: 9 }}>
    {text ? <Text fontSize={header ? (fleet ? 14 : 11) : 13} lineHeight={header && fleet ? 22 : 19.5}
      weight={header ? 'semibold' : 'normal'}>{children}</Text> : children}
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
  const content = text.slice(page * size, (page + 1) * size) || t('Нет данных');
  // GPUI measures the scroll extent from the text box, so preserve its content size on both axes.
  const codeWidth = Math.min(65_536, content.split('\n').reduce((widest, line) => {
    let width = 0;
    for (const character of line) width += character === '\t' ? 64 : character.charCodeAt(0) >= 0x3000 ? 13 : 8;
    return Math.max(widest, width);
  }, 0));
  return <>
    <ScrollPane key={page} axis="both" layout={{ maxHeight: 390, flexShrink: 0, p: 12, surface: 'muted', border: 'all', radius: 'md', mt: 8 }}>
      <Text variant="mono" preWrap selectable layout={{ minWidth: codeWidth, flexShrink: 0 }}>{content}</Text>
    </ScrollPane>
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
      tooltip: t('Выбрать или снять выделение всех серверов по текущему фильтру'), width: 16, height: 16 }} />;
  return <>
    <DataTable fleet minWidth={900} columns={[{ width: 35 }, 5, 4, 4,
      { width: 121, centered: true }, { width: 130, centered: true }, { width: 190 }]}
      headers={[selectAll, t('Сервер / адрес'), t('ОС'), 'Firewall',
      t('Служба FWMan'), t('Правила FWMan'), t('Синхронизация')]}>
      {hosts.slice(current * size, (current + 1) * size).map((host) => {
        const { token, metadata } = host;
        const snapshot = snapshots[token];
        return <TableRow key={token}>
          <Cell><Checkbox checked={checks.has(token)} onChange={() => toggle(token)}
            layout={{ width: 16, height: 16, ariaLabel: t('Выбрать {host}', { host: hostName(host) }) }} /></Cell>
          <Cell>
            <LinkButton prominent onClick={() => open(token)}>{hostName(host)}</LinkButton>
            <Text tone="muted">{metadata.hostname + (metadata.port ? ':' + metadata.port : '')}</Text>
            {snapshot?.ssh.local && snapshot.ssh.local !== metadata.hostname && <Text tone="muted">{snapshot.ssh.local}</Text>}
          </Cell>
          <Cell>{snapshot?.os || metadata.os || '—'}</Cell>
          <Cell>
            {errors[token] ? <Text variant="caption" layout={{ tooltip: message(errors[token]),
              surface: 'muted', border: 'left', borderRgba: 0xd64b3bff, radius: 'sm', px: 5 }}>{t('Ошибка SSH')}</Text> :
              snapshot?.firewalls.length ? <Stack direction="row" wrap gap={5} layout={{ minWidth: 0 }}>
                {snapshot.firewalls.map((fw) => <BackendStatus key={fw.backend} firewall={fw} />)}
              </Stack> : <Text>{snapshot ? t('Не обнаружен') : '—'}</Text>}
          </Cell>
          <Cell><FwmanServiceState installed={errors[token] ? undefined : snapshot?.fwmanServiceInstalled} /></Cell>
          <Cell><Text tabularNumbers>{fwmanRuleCount(snapshot, errors[token]) ?? '—'}</Text></Cell>
          <Cell><Text tabularNumbers>{time(snapshot?.at, language)}</Text></Cell>
        </TableRow>;
      })}
    </DataTable>
    <Pager count={hosts.length} page={current} size={size} setPage={setPage} />
  </>;
}
