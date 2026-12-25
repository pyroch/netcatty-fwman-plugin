import { firewalld } from './firewalld';
import { iptables } from './iptables';
import { nftables } from './nftables';
import { ufw } from './ufw';
import { errorText } from '../ssh';
import { inspectDocker } from '../docker';
import { unitPath } from '../persistence';
import type { Ssh } from '../ssh';
import type { Backend, Firewall, Listener, Snapshot, SnapshotIssue } from '../types';

interface Adapter {
  name: Backend;
  read(ssh: Ssh, interfaces: string[], details: boolean): Promise<Firewall>;
}

const adapters: readonly Adapter[] = [nftables, ufw, firewalld, iptables];

export function parseListeners(raw: string, users: Map<string, string>): Listener[] {
  return raw.split('\n').filter(Boolean).flatMap((line): Listener[] => {
    const columns = line.trim().split(/\s+/, 6);
    const endpoint = columns[4] ?? '';
    const split = endpoint.lastIndexOf(':');
    if (split < 0 || !['tcp', 'udp'].includes(columns[0])) return [];
    const socket = {
      protocol: columns[0].toUpperCase(), address: endpoint.slice(0, split), port: endpoint.slice(split + 1),
    };
    const processes = [...line.matchAll(/\("([^"]*)",pid=(\d+),fd=\d+\)/g)];
    const uid = line.match(/\buid:(\d+)\b/)?.[1];
    return processes.length ? processes.map(([, process, pid]) => ({
      ...socket, process, pid, user: users.get(pid) ?? uid ?? '—',
    })) : [{ ...socket, process: '—', pid: '—', user: uid ?? '—' }];
  });
}

async function inspectListeners(ssh: Ssh, issues: SnapshotIssue[]): Promise<Listener[]> {
  const command = 'set -e\nss -H -l -n -t -u -p -e\nprintf "\\n__FWMAN_PS__\\n"\nps -e -o pid=,user:32=';
  try {
    const output = await ssh.run(command, true).catch((error) => {
      issues.push({ message: 'Привилегированное чтение сокетов: ' + errorText(error), tone: 'warning' });
      return ssh.run(command);
    });
    const [sockets, processes = ''] = output.stdout.split('\n__FWMAN_PS__\n');
    const users = new Map(processes.trim().split('\n').map((line) => {
      const [pid, user] = line.trim().split(/\s+/, 2);
      return [pid, user];
    }));
    const listeners = parseListeners(sockets, users);
    if (output.stderr.trim()) issues.push({ message: errorText(output.stderr.trim()), tone: 'warning' });
    return listeners;
  } catch (error) {
    issues.push({ message: 'Слушающие сокеты: ' + errorText(error), tone: 'error' });
    return [];
  }
}

export async function inspectHost(ssh: Ssh, metadataOs = '', view: 'full' | 'summary' | 'write' | 'docker' = 'full'): Promise<Snapshot> {
  const info = await ssh.run([
    'printf "__SSH__\\n%s\\n" "$SSH_CONNECTION"',
    'printf "__OS__\\n"; if [ -r /etc/os-release ]; then sed -n "s/^PRETTY_NAME=//p" /etc/os-release; else uname -sr; fi',
    'printf "__INTERFACES__\\n"; ip -j address show || true',
    'printf "\\n__FIREWALLS__\\n"; PATH="$PATH:/usr/sbin:/sbin"',
    'for tool in nft ufw firewall-cmd docker iptables-save ip6tables-save iptables-nft-save ip6tables-nft-save iptables-legacy-save ip6tables-legacy-save; do',
    '  if command -v "$tool" >/dev/null; then printf "%s\\n" "$tool"; fi',
    'done',
    'printf "__FWMAN_SERVICE__\\n"; if [ -f ' + unitPath + ' ]; then echo installed; else echo absent; fi',
  ].join('\n'));
  const [, connection = '', os = '', network = '', tools = '', service = ''] =
    info.stdout.split(/^__(?:SSH|OS|INTERFACES|FIREWALLS|FWMAN_SERVICE)__\n/m);
  const serviceStatus = service.trim();
  const [peer = '', , local = '', port = ''] = connection.trim().split(/\s+/);
  const issues: SnapshotIssue[] = info.stderr.trim() ? [{ message: errorText(info.stderr.trim()), tone: 'warning' }] : [];
  const links: { ifname: string; addr_info?: { local: string; prefixlen: number }[] }[] = network.trim()
    ? JSON.parse(network) : [];
  const interfaces = links.map(({ ifname }) => ifname);
  const addresses = links.filter(({ ifname }) => ifname !== 'lo').flatMap(({ addr_info }) =>
    (addr_info ?? []).map(({ local, prefixlen }) => local + '/' + prefixlen));
  const found: Record<Backend, boolean> = {
    nftables: /^nft$/m.test(tools), ufw: /^ufw$/m.test(tools), firewalld: /^firewall-cmd$/m.test(tools),
    iptables: /^ip(?:6)?tables(?:-nft|-legacy)?-save$/m.test(tools),
  };
  const details = view === 'full';
  const [firewalls, docker, listeners] = await Promise.all([
    Promise.all(adapters.filter(({ name }) => found[name]).map(async (adapter): Promise<Firewall> => {
      try { return await adapter.read(ssh, interfaces, details); }
      catch (error) {
        return { backend: adapter.name, status: 'unknown', rules: [], policies: [], raw: '', error: errorText(error) };
      }
    })),
    (details || view === 'docker') && /^docker$/m.test(tools)
      ? inspectDocker(ssh).then((docker) => ({ docker }), (error) => ({ dockerError: errorText(error) }))
      : {},
    details ? inspectListeners(ssh, issues) : [],
  ]);
  return {
    os: os.trim().replace(/^"|"$/g, '') || metadataOs || '—',
    ssh: { peer, local, port: Number(port) },
    interfaces, addresses, firewalls, listeners, ...docker, issues, at: Date.now(),
    fwmanServiceInstalled: serviceStatus === 'installed' ? true : serviceStatus === 'absent' ? false : undefined,
    ...(view === 'summary' ? { detailsPending: true } : {}),
  };
}

export function writeAvailability(snapshot: Snapshot) {
  const nft = snapshot.firewalls.find(({ backend }) => backend === 'nftables');
  if (!nft?.managed) throw new Error(nft?.error ?? 'На сервере нужен доступный nftables.');
  const conflicting = snapshot.firewalls.filter((fw) => fw.backend !== 'nftables' && fw.status !== 'inactive' &&
    !(fw.backend === 'iptables' && fw.status === 'active' && fw.iptablesActivity === 'nft-only'));
  if (conflicting.length) {
    const blockers = conflicting.map((fw) => {
      if (fw.status === 'unknown') return 'не удалось проверить ' + fw.backend + (fw.error ? ' (' + fw.error + ')' : '');
      return fw.backend === 'iptables' ? 'активные правила iptables-legacy или неизвестного типа' : 'активен ' + fw.backend;
    });
    throw new Error('Запись заблокирована. ' + blockers.join('. ') + '.');
  }
  return nft;
}
