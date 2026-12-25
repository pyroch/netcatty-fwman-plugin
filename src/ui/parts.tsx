import { useTranslation, type Language } from './i18n';
import { useState } from 'react';
import type { ReactNode } from 'react';
import type { Firewall, Host, Snapshot } from '../types';

const stateLabel = { active: 'Активен', inactive: 'Неактивен', unknown: 'Не определён' } as const;
export const time = (stamp: number | undefined, language: Language) => stamp ? new Date(stamp).toLocaleString(language) : '—';
export const hostName = (host: Host) => host.metadata.label || host.metadata.hostname;

export function Notice({ children, error = false, onDismiss }: {
  children: ReactNode; error?: boolean; onDismiss?: () => void;
}) {
  const { message, t } = useTranslation();
  const content = typeof children === 'string' ? message(children) : children;
  const role = error ? 'alert' : 'status';
  return <div className={'notice' + (error ? ' error' : '') + (onDismiss ? ' dismissible' : '')}
    role={onDismiss ? undefined : role}>
    {onDismiss ? <>
      <span role={role}>{content}</span>
      <button type="button" className="notice-dismiss" aria-label={t('Закрыть уведомление')}
        onClick={onDismiss}>×</button>
    </> : content}
  </div>;
}

function StatusDot({ status, label }: { status: Firewall['status']; label: string }) {
  return <span className={'status-dot ' + status} role="img" aria-label={label} title={label} />;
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

export function DataTable({ headers, children, className }: { headers: readonly ReactNode[]; children: ReactNode; className?: string }) {
  return <div className="table-wrap">
    <table className={className}><thead><tr>{headers.map((header, i) => <th key={i} scope="col">{header}</th>)}</tr></thead>
      <tbody>{children}</tbody>
    </table>
  </div>;
}

export function Pager({ count, page, setPage, size }: {
  count: number; page: number; setPage: (page: number) => void; size: number;
}) {
  const { t } = useTranslation();
  const pages = Math.ceil(count / size);
  if (pages <= 1) return null;
  return <div className="pager">
    <button disabled={page === 0} onClick={() => setPage(page - 1)}>{t('Назад')}</button>
    <span>{page + 1} / {pages}</span>
    <button disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>{t('Далее')}</button>
  </div>;
}

export function RawText({ text }: { text: string }) {
  const { t } = useTranslation();
  const [offset, setOffset] = useState(0);
  const size = 14_000;
  const page = Math.min(offset, Math.max(0, Math.ceil(text.length / size) - 1));
  return <>
    <pre className="raw">{text.slice(page * size, (page + 1) * size) || t('Нет данных')}</pre>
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
  const selectAll = <input type="checkbox" className="fleet-checkbox"
    aria-label={t('Выбрать все серверы в списке')} aria-checked={someChecked && !allChecked ? 'mixed' : allChecked}
    title={t('Выбрать или снять выделение всех серверов по текущему фильтру')}
    checked={allChecked} disabled={!hosts.length} onChange={(event) => toggleAll(event.currentTarget.checked)} />;
  return <>
    <DataTable className="fleet-table" headers={[selectAll, t('Сервер / адрес'), t('ОС'), 'Firewall',
      t('Служба FWMan'), t('Правила'), t('Сокеты'), t('Синхронизация')]}>
      {hosts.slice(current * size, (current + 1) * size).map((host) => {
        const { token, metadata } = host;
        const snapshot = snapshots[token];
        const totals = snapshot?.firewalls.filter(({ status }) => status !== 'unknown')
          .map((fw) => fw.backend + ' ' + (fw.partialRules ? '≥' : '') + fw.rules.length) ?? [];
        return <tr key={token}>
          <td><input type="checkbox" className="fleet-checkbox" aria-label={t('Выбрать {host}', { host: hostName(host) })}
            checked={checks.has(token)} onChange={() => toggle(token)} /></td>
          <td>
            <button className="link" onClick={() => open(token)}>{hostName(host)}</button>
            <small>{metadata.hostname}{metadata.port ? ':' + metadata.port : ''}</small>
            {snapshot?.ssh.local && snapshot.ssh.local !== metadata.hostname && <small>{snapshot.ssh.local}</small>}
          </td>
          <td>{snapshot?.os || metadata.os || '—'}</td>
          <td>
            {errors[token] ? <span className="ssh-error" title={message(errors[token])}>{t('Ошибка SSH')}</span> :
              snapshot?.firewalls.length ? snapshot.firewalls.map((fw) =>
                <small className="backend-label" key={fw.backend}>{fw.backend} <State firewall={fw} /></small>) :
                snapshot ? t('Не обнаружен') : '—'}
          </td>
          <td><FwmanServiceState installed={errors[token] ? undefined : snapshot?.fwmanServiceInstalled} /></td>
          <td>{totals.join(' · ') || '—'}</td>
          <td>{snapshot && !snapshot.detailsPending && !snapshot.issues.some((issue) => issue.startsWith('Слушающие сокеты:'))
            ? new Set(snapshot.listeners.map(({ protocol, address, port }) => [protocol, address, port].join('/'))).size : '—'}</td>
          <td>{time(snapshot?.at, language)}</td>
        </tr>;
      })}
    </DataTable>
    <Pager count={hosts.length} page={current} size={size} setPage={setPage} />
  </>;
}
