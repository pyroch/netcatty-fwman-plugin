import type { Firewall, RuleRow } from '../types';
import type { Ssh } from '../ssh';

export function parseUfw(raw: string): Firewall {
  const active = /^Status:\s+active$/m.test(raw);
  const inactive = /^Status:\s+inactive$/m.test(raw);
  const rules: RuleRow[] = [];
  for (const [index, line] of raw.split('\n').entries()) {
    const match = line.match(/^\s*\[\s*\d+\]\s*(.*?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.*?)\s*$/);
    if (!match) continue;
    const [, to, action, direction, from] = match;
    rules.push({
      id: 'ufw/' + index, chain: direction ?? 'RULE', protocol: to.match(/\/(tcp|udp)\b/)?.[1] ?? '—',
      port: to.match(/^([\d,:-]+)(?:\/|\s|$)/)?.[1] ?? '', address: from + ' → ' + to, action, expression: line.trim(),
    });
  }
  if (!rules.length) {
    for (const [index, line] of raw.split('\n').entries()) {
      const configured = line.match(/^ufw (route )?(allow|deny|reject|limit)(?: (in|out))? (.+)$/);
      if (!configured) continue;
      const [, routed, action, direction, expression] = configured;
      rules.push({
        id: 'ufw-config/' + index, chain: routed ? 'FWD' : (direction ?? 'in').toUpperCase(),
        protocol: expression.match(/(?:\/|\bproto )(tcp|udp)\b/)?.[1] ?? '—',
        port: expression.match(/^(\d[\d,:-]*)(?:\/|\s|$)|\bport (\d[\d,:-]*)/)?.slice(1).find(Boolean) ?? '',
        address: [...expression.matchAll(/\b(?:from|to) (\S+)/g)].map((match) => match[1]).join(' → '),
        action: action.toUpperCase(), expression: line,
      });
    }
  }
  const defaults = raw.match(/^Default:\s*(.+)$/m)?.[1] ?? '';
  return {
    backend: 'ufw', status: active ? 'active' : inactive ? 'inactive' : 'unknown', raw, rules,
    policies: [...defaults.matchAll(/([\w-]+) \((incoming|outgoing|routed)\)/g)].map(([, policy, direction]) => ({
      chain: 'UFW', hook: { incoming: 'input', outgoing: 'output', routed: 'forward' }[direction] ?? direction, policy,
    })),
  };
}

export const ufw = {
  name: 'ufw',
  async read(ssh: Ssh, _interfaces: string[], details = true) {
    const result = await ssh.run(details
      ? 'ufw status verbose && printf "\\n" && ufw status numbered && printf "\\nConfigured:\\n" && ufw show added'
      : 'ufw status', true);
    return parseUfw(result.stdout);
  },
} as const;
