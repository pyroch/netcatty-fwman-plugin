import type { Firewall, Policy, RuleRow } from '../types';
import type { Ssh } from '../ssh';

export const iptablesSources = [
  'iptables_sources() {',
  '  for prefix in iptables ip6tables; do',
  '    for mode in nft legacy; do',
  '      bin="$prefix-$mode-save"',
  '      if command -v "$bin" >/dev/null; then printf "%s %s\\n" "$mode" "$bin"; fi',
  '    done',
  '    if command -v "$prefix-nft-save" >/dev/null && command -v "$prefix-legacy-save" >/dev/null; then continue; fi',
  '    bin="$prefix-save"',
  '    command -v "$bin" >/dev/null || continue',
  '    version=$("$bin" --version 2>/dev/null) || version=',
  '    case "$version" in',
  '      *"(nf_tables)") mode=nft ;;',
  '      *"(legacy)") mode=legacy ;;',
  '      *) mode=unknown ;;',
  '    esac',
  '    if [ "$mode" = unknown ] || ! command -v "$prefix-$mode-save" >/dev/null; then printf "%s %s\\n" "$mode" "$bin"; fi',
  '  done',
  '  return 0',
  '}',
].join('\n');

export function parseIptables(raw: string): Firewall {
  const rules: RuleRow[] = [];
  const policies: Policy[] = [];
  let table = '';
  let family = '';
  let nftSource = false;
  let legacyOrUnknown = false;
  for (const [index, line] of raw.split('\n').entries()) {
    if (line.startsWith('## ')) {
      family = line.slice(3);
      table = '';
      nftSource = /^ip6?tables(?:-nft-save|-save \(nft\))$/.test(family);
    }
    if (line.startsWith('*')) table = line.slice(1);
    const [, chain, policy] = line.match(/^:(\S+) (\S+)/) ?? [];
    if (policy && policy !== '-') {
      policies.push({ chain: family + ' ' + table + '/' + chain, hook: chain.toLowerCase(), policy: policy.toLowerCase() });
      if (!nftSource && policy !== 'ACCEPT') legacyOrUnknown = true;
    }
    const name = line.match(/^-A (\S+)/)?.[1];
    if (!name) continue;
    if (!nftSource) legacyOrUnknown = true;
    const option = (re: RegExp) => [...line.matchAll(re)].map((match) => match[1]).join(', ');
    rules.push({
      id: 'iptables/' + index, chain: family + ' ' + table + '/' + name, expression: line,
      protocol: option(/(?:^| )-p (\S+)/g), port: option(/(?:^| )--dports? (\S+)/g),
      address: option(/(?:^| )-[sd] (\S+)/g), action: option(/(?:^| )-[jg] (\S+)/g),
    });
  }
  const active = rules.length > 0 || policies.some(({ policy }) => policy !== 'accept');
  return {
    backend: 'iptables', status: active ? 'active' : 'inactive',
    iptablesActivity: active ? (legacyOrUnknown ? 'legacy-or-unknown' : 'nft-only') : undefined,
    rules, policies, raw,
  };
}

export const iptables = {
  name: 'iptables',
  async read(ssh: Ssh) {
    const result = await ssh.run([
      'set -eu',
      'tmp=$(mktemp); trap \'rm -f -- "$tmp"\' EXIT',
      iptablesSources,
      'iptables_sources | (while read -r mode bin; do',
      '  case "$bin" in',
      '    *-nft-save|*-legacy-save) printf "## %s\\n" "$bin" ;;',
      '    *) printf "## %s (%s)\\n" "$bin" "$mode" ;;',
      '  esac',
      '  "$bin"',
      'done) > "$tmp"',
      'if [ "$(wc -c < "$tmp")" -le 800000 ]; then',
      '  printf "full\\n"; cat "$tmp"',
      'else',
      '  printf "compact\\n"',
      '  awk \'/^## / {print; next} /^\\*/ {sample=0; print; next} /^:/ && $2 != "-" {print; next} /^-A / && !sample++ {print}\' "$tmp"',
      'fi',
    ].join('\n'), true);
    const header = result.stdout.match(/^(full|compact)\n/);
    if (!header) throw new Error('Нет проверенного снимка iptables.');
    const partial = header[1] === 'compact';
    const parsed = parseIptables(result.stdout.slice(header[0].length));
    return { ...parsed, partialRules: partial, partialRaw: partial };
  },
} as const;
