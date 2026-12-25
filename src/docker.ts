import { network } from './rules';
import type { Ssh } from './ssh';
import type { DockerBindings, DockerPort } from './types';

export const dockerSnapshot = [
  'docker_ports() {',
  '  ids=$(docker -H unix:///var/run/docker.sock ps -q) || return',
  '  [ -n "$ids" ] || return 0',
  '  docker -H unix:///var/run/docker.sock inspect --type container --format \'{{json .NetworkSettings.Ports}}\' $ids',
  '}',
].join('\n');

export function parseDockerPorts(raw: string): DockerPort[] {
  const found = new Map<string, DockerPort>();
  for (const line of raw.split('\n').filter(Boolean)) {
    const data: Record<string, { HostIp: string; HostPort: string }[] | null> | null = JSON.parse(line);
    for (const [target, published] of Object.entries(data ?? {})) {
      const protocol = target.match(/^\d+\/(tcp|udp)$/)?.[1] as DockerPort['protocol'] | undefined;
      if (!protocol || !published) continue;
      for (const { HostIp, HostPort } of published) {
        if (!HostPort || !HostIp) continue; // An address in routed mode has no published host port.
        const port = Number(HostPort);
        if (!/^\d+$/.test(HostPort) || port < 1 || port > 65535) throw new Error('Некорректный опубликованный порт Docker.');
        const scope = network(HostIp);
        if (scope.length !== scope.bits || HostIp.includes('/') || (HostIp.includes(':') && scope.family === 4)) {
          throw new Error('Неподдерживаемый адрес публикации Docker.');
        }
        const key = protocol + '/' + port;
        const entry = found.get(key) ?? { protocol, port, addresses: [] };
        if (!entry.addresses.includes(HostIp)) entry.addresses.push(HostIp);
        found.set(key, entry);
      }
    }
  }
  return [...found.values()].sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
}

export function dockerBindings(addresses: string[]): DockerBindings {
  const bindings: DockerBindings = { ipv4: [], ipv6: [] };
  for (const family of [4, 6] as const) {
    const subset = new Map<string, string>();
    for (const address of addresses) {
      const parsed = network(address);
      if (parsed.family !== family) continue;
      if (parsed.length !== parsed.bits || address.includes('/') || (address.includes(':') && family === 4)) {
        throw new Error('Ожидался адрес публикации Docker без маски.');
      }
      subset.set(parsed.number.toString(16), address);
    }
    const key = family === 4 ? 'ipv4' : 'ipv6';
    bindings[key] = subset.has('0') ? [family === 4 ? '0.0.0.0' : '::']
      : [...subset.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, address]) => address);
  }
  return bindings;
}

export async function inspectDocker(ssh: Ssh) {
  const { stdout } = await ssh.run('set -e\n' + dockerSnapshot + '\ndocker_ports', true);
  const ports = parseDockerPorts(stdout);
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(stdout));
  const fingerprint = Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('');
  return { ports, fingerprint };
}
