import type { Firewall, Policy, RuleRow } from '../types';
import type { Ssh } from '../ssh';

export function parseFirewalld(raw: string): Firewall {
  const rules: RuleRow[] = [];
  const policies: Policy[] = [];
  let chain = '';
  let rich = false;
  let direct = false;
  for (const [index, line] of raw.split('\n').entries()) {
    if (line === 'Direct rules:') {
      direct = true;
      continue;
    }
    if (direct) {
      const rule = line.match(/^(ipv4|ipv6|eb) (\S+) (\S+) (\d+) (.+)$/);
      if (rule) {
        const [, family, table, chain, , text] = rule;
        rules.push({
          id: 'firewalld-direct/' + index, chain: family + ' ' + table + '/' + chain, expression: line,
          protocol: text.match(/(?:^| )-p (\S+)/)?.[1] ?? '', port: text.match(/(?:^| )--dports? (\S+)/)?.[1] ?? '',
          address: [...text.matchAll(/(?:^| )-[sd] (\S+)/g)].map((match) => match[1]).join(' → '),
          action: text.match(/(?:^| )-[jg] (\S+)/)?.[1] ?? '—',
        });
      }
      continue;
    }
    if (/^\S/.test(line)) {
      chain = line;
      rich = false;
      continue;
    }
    const trimmed = line.trim();
    const field = trimmed.match(/^([a-z -]+):\s*(.*)$/);
    if (field) {
      const [, key, value] = field;
      rich = key === 'rich rules' || key === 'rules';
      if (key === 'target') policies.push({ chain, hook: 'zone/policy', policy: value });
      if (!value || !['ports', 'source-ports', 'services', 'protocols', 'forward-ports', 'icmp-blocks',
        'masquerade', 'forward', 'rules'].includes(key) || value === 'no') continue;
      rules.push({
        id: 'firewalld/' + index, chain, protocol: [...value.matchAll(/\/(tcp|udp)/g)].map((m) => m[1]).join(', '),
        port: key.includes('port') ? value : '', address: '', expression: trimmed,
        action: key === 'icmp-blocks' ? 'block' : key === 'forward-ports' ? 'forward' : key,
      });
    } else if (rich && trimmed.startsWith('rule ')) {
      rules.push({
        id: 'firewalld/' + index, chain, expression: trimmed,
        address: [...trimmed.matchAll(/address="([^"]+)"/g)].map((m) => m[1]).join(' → '),
        port: trimmed.match(/port="([^"]+)"/)?.[1] ?? '',
        protocol: trimmed.match(/protocol="([^"]+)"/)?.[1] ?? '',
        action: trimmed.match(/\b(accept|drop|reject|mark)\b/)?.[1] ?? '—',
      });
    }
  }
  return { backend: 'firewalld', status: /^running$/m.test(raw) ? 'active' : 'inactive', rules, policies, raw };
}

export const firewalld = {
  name: 'firewalld',
  async read(ssh: Ssh, _interfaces: string[], details = true) {
    const result = await ssh.run([
      'set -e',
      'if systemctl is-active --quiet firewalld; then',
      '  firewall-cmd --state',
      ...(details ? [
        '  firewall-cmd --list-all-zones',
        '  firewall-cmd --list-all-policies',
        '  printf "Direct rules:\\n"',
        '  firewall-cmd --direct --get-all-rules',
      ] : []),
      'else',
      '  status=$?; case "$status" in 3|4) ;; *) exit "$status" ;; esac',
      '  printf "not running\\n"',
      ...(details ? [
        '  firewall-offline-cmd --list-all-zones',
        '  firewall-offline-cmd --list-all-policies',
      ] : []),
      'fi',
    ].join('\n'), true);
    return parseFirewalld(result.stdout);
  },
} as const;
