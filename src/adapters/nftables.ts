import { directions } from '../types';
import type { Direction, Firewall, Rule, RuleRow } from '../types';
import { addressKey, dockerChain, dockerSources, emptyDraft, network, parseSources, portText, ruleExpression, table, validateDraft } from '../rules';
import { dockerBindings } from '../docker';
import { errorText, type Ssh } from '../ssh';

type Nft = {
  family?: string; table?: string; name?: string; chain?: string;
  handle?: number; hook?: string; policy?: string; prio?: number; type?: string;
  comment?: string; expr?: Record<string, unknown>[];
};
type NftEntry = { table?: Nft; chain?: Nft; rule?: Nft };

// Keep the classification and the preflight recheck on the same representation.
export const nftSnapshot = 'nft -j -a -s list ruleset';
const viewBytes = 800_000;
const chainMarker = '\n__FWMAN_NFT_TABLE__\n';

function decodeNft(json: string): NftEntry[] {
  const { nftables } = JSON.parse(json) as { nftables: NftEntry[] };
  if (!Array.isArray(nftables)) throw new Error('Неожиданный формат nftables JSON.');
  return nftables;
}

function isOwned(entry: Nft) {
  return entry.family === 'inet' && (entry.table ?? entry.name) === table;
}

function renderValue(value: unknown): string {
  if (typeof value !== 'object' || value === null) return String(value);
  if ('prefix' in value) {
    const prefix = value.prefix as { addr: string; len: number };
    return prefix.addr + '/' + prefix.len;
  }
  if ('range' in value) return (value.range as number[]).join('-');
  if ('set' in value) return (value.set as unknown[]).map(renderValue).join(', ');
  return JSON.stringify(value);
}

type Match = { op: string; left: {
  payload?: { protocol: string; field: string }; meta?: { key: string }; fib?: { result: string; flags: string[] };
}; right: unknown };

function ownedDockerRule(row: Nft, interfaces: string[]): Rule | undefined {
  const comment = row.comment?.match(/^rcd:([0-9a-f]{24}):(list|[0-9a-fA-F.:/]+)$/);
  if (!comment) return;
  const expressions = [...row.expr ?? []];
  const next = () => {
    const expression = expressions.shift();
    return expression && Object.keys(expression).length === 1 ? expression.match as Match | undefined : undefined;
  };
  const input = next();
  if (input?.left.meta?.key !== 'iifname' || input.op !== '==' || typeof input.right !== 'string' || !input.right || input.right === 'lo') return;
  let family: 4 | 6 | undefined;
  let predicate = next();
  if (predicate?.left.meta?.key === 'nfproto') {
    if (predicate.op !== '==' || (predicate.right !== 'ipv4' && predicate.right !== 'ipv6')) return;
    family = predicate.right === 'ipv4' ? 4 : 6;
    predicate = next();
  }
  const fib = predicate?.left.fib;
  if (predicate?.op !== '==' || predicate.right !== 'local' ||
      fib?.result !== 'type' || fib.flags.length !== 1 || fib.flags[0] !== 'daddr') return;
  let addresses: string[] = [];
  let source = '';
  predicate = next();
  for (const field of ['daddr', 'saddr'] as const) {
    const payload = predicate?.left.payload;
    if (!predicate || payload?.field !== field) continue;
    if (payload.protocol !== 'ip' && payload.protocol !== 'ip6') return;
    const operandFamily = payload.protocol === 'ip' ? 4 : 6;
    if (family && family !== operandFamily) return;
    family = operandFamily;
    if (field === 'daddr') {
      if (predicate.op !== '==' && predicate.op !== 'in') return;
      addresses = renderValue(predicate.right).split(', ');
      if (addresses.some((address) => {
        const parsed = network(address);
        return parsed.family !== family || parsed.number === 0n || address.includes('/');
      })) return;
    } else {
      if (predicate.op !== '!=') return;
      source = renderValue(predicate.right);
    }
    predicate = next();
  }
  const protocol = predicate?.left.payload?.protocol;
  const port = predicate?.right;
  if (!family || predicate?.op !== '==' || predicate.left.payload?.field !== 'dport' ||
      (protocol !== 'tcp' && protocol !== 'udp') || typeof port !== 'number' || !Number.isInteger(port) ||
      expressions.length !== 1 || JSON.stringify(expressions[0]) !== '{"drop":null}') return;
  const list = comment[2] === 'list';
  const sources = list && source ? parseSources(source) : [];
  if (list) {
    if (sources.some((address) => network(address).family !== family)) return;
  } else {
    const allowed = network(comment[2]);
    if (allowed.family === family ? addressKey(source) !== addressKey(comment[2]) : Boolean(source)) return;
  }
  if (!addresses.length) addresses = [family === 4 ? '0.0.0.0' : '::'];
  return {
    ...validateDraft({
      ...emptyDraft, action: 'drop', protocol, ports: String(port), input: input.right,
      source: list ? sources[0] ?? '' : comment[2],
    }, [...interfaces, input.right], comment[1]),
    docker: { ...dockerBindings(addresses), ...(list ? { allowedSources: sources } : {}) },
  };
}

function verdict(expr: Record<string, unknown>) {
  return ['accept', 'drop', 'reject', 'jump', 'goto', 'return', 'continue', 'queue', 'dnat', 'snat',
    'masquerade', 'redirect'].find((action) => action in expr) ?? '';
}

function ownedRule(row: Nft, interfaces: string[]): Rule | undefined {
  const comment = row.comment?.match(/^rc:([0-9a-f]{24})(?::(.*))?$/u);
  if (!comment) return;
  const draft = { ...emptyDraft, direction: row.chain as Direction, protocol: 'any' as Rule['protocol'],
    comment: comment[2] ?? '' };
  let actionSeen = false;
  for (const expression of row.expr ?? []) {
    const action = verdict(expression);
    if (action) {
      if (actionSeen || !['accept', 'drop', 'reject'].includes(action)) return;
      if (expression[action] !== null &&
          (action !== 'reject' || JSON.stringify(expression.reject) !== '{"type":"icmpx","expr":"port-unreachable"}')) return;
      draft.action = action as Rule['action'];
      actionSeen = true;
      continue;
    }
    if (!('match' in expression) || actionSeen) return;
    const { left, op, right } = expression.match as Match;
    if (op !== '==' && op !== 'in') return;
    const value = renderValue(right);
    if (left.meta?.key === 'iifname' && typeof right === 'string') draft.input = value;
    else if (left.meta?.key === 'oifname' && typeof right === 'string') draft.output = value;
    else if (left.meta?.key === 'l4proto' && (value === 'tcp' || value === 'udp' || value === '6' || value === '17')) {
      draft.protocol = value === 'tcp' || value === '6' ? 'tcp' : 'udp';
    } else if (left.meta?.key === 'l4proto' && /^(?:(?:icmp|1), (?:ipv6-icmp|icmpv6|58)|(?:ipv6-icmp|icmpv6|58), (?:icmp|1))$/.test(value)) {
      draft.protocol = 'icmp';
    } else if (left.payload?.field === 'dport' && (left.payload.protocol === 'tcp' || left.payload.protocol === 'udp')) {
      draft.protocol = left.payload.protocol;
      draft.ports = value;
    } else if (left.payload?.protocol === 'ip' || left.payload?.protocol === 'ip6') {
      if (left.payload.field === 'saddr') draft.source = value;
      else if (left.payload.field === 'daddr') draft.destination = value;
      else return;
    } else return;
  }
  if (!actionSeen) return;
  // Keep the rule visible when a host has removed an interface. Preflight checks it again.
  return validateDraft(draft, [...interfaces, draft.input, draft.output], comment[1]);
}

function nftRow(row: Nft, managed?: Rule): RuleRow {
  const protocol = new Set<string>();
  const ports: string[] = [];
  const addresses: string[] = [];
  for (const expression of row.expr ?? []) {
    if (!('match' in expression)) continue;
    const { left, right } = expression.match as Match;
    if (left.payload?.field.endsWith('port')) {
      protocol.add(left.payload.protocol);
      ports.push(renderValue(right));
    }
    if (left.meta?.key === 'l4proto' || left.payload?.field === 'protocol') protocol.add(renderValue(right));
    if (left.payload?.field.endsWith('addr')) addresses.push(renderValue(right));
  }
  return {
    id: [row.family, row.table, row.chain, row.handle].join('/'),
    chain: row.family + ' ' + row.table + '/' + row.chain,
    protocol: managed?.protocol ?? ([...protocol].join(', ') || '—'),
    port: managed ? portText(managed.ports) : ports.join(', '),
    address: managed?.docker ? dockerSources(managed).join(', ') :
      managed ? [managed.source, managed.destination].filter(Boolean).join(' → ') : addresses.join(', '),
    action: (row.expr ?? []).map(verdict).filter(Boolean).join(', ') || '—',
    expression: managed?.docker ? ruleExpression(managed) : JSON.stringify(row.expr) + (row.comment ? ' ' + row.comment : ''),
    managed,
  };
}

export function parseNft(json: string, raw: string, interfaces: string[], foreignChains: NftEntry[] = []): Firewall {
  const nftables = [...decodeNft(json), ...foreignChains];
  const owned = nftables.filter((entry) => Object.values(entry).some((value) => value && isOwned(value)));
  const chains = nftables.flatMap(({ chain }) => chain ? [chain] : []);
  const ownChains = chains.filter(isOwned);
  const dockerChains = ownChains.filter(({ name }) => name === dockerChain);
  let safe = !owned.length || (
    owned.filter(({ table: found }) => found).length === 1 &&
    ownChains.length === directions.length + dockerChains.length && dockerChains.length <= 1 &&
    dockerChains.every(({ hook, type, prio, policy }) =>
      hook === 'prerouting' && type === 'filter' && prio === -110 && policy === 'accept') &&
    directions.every((direction) => ownChains.some((chain) =>
      chain.name === direction && chain.hook === direction && chain.type === 'filter' &&
      chain.prio === 10 && chain.policy === 'accept')) &&
    owned.every((entry) => entry.table || entry.chain || entry.rule)
  );
  const dockerRules = new Map<string, { first: Nft; rule: Rule }>();
  const rules = nftables.flatMap(({ rule }) => {
    if (!rule) return [];
    let managed: Rule | undefined;
    if (isOwned(rule)) {
      if (rule.chain === dockerChain) {
        try { managed = ownedDockerRule(rule, interfaces); } catch { /* foreign expression in the reserved table */ }
        if (managed?.docker) {
          const entry = dockerRules.get(managed.id);
          if (!entry) dockerRules.set(managed.id, { first: rule, rule: managed });
          else {
            const current = entry.rule.docker!;
            if (managed.input !== entry.rule.input || managed.protocol !== entry.rule.protocol ||
              managed.ports[0][0] !== entry.rule.ports[0][0] ||
              Boolean(current.allowedSources) !== Boolean(managed.docker.allowedSources) ||
              (!current.allowedSources && addressKey(managed.source) !== addressKey(entry.rule.source)) ||
              (current.ipv4.length && managed.docker.ipv4.length) || (current.ipv6.length && managed.docker.ipv6.length)) safe = false;
            current.ipv4.push(...managed.docker.ipv4);
            current.ipv6.push(...managed.docker.ipv6);
            current.allowedSources?.push(...managed.docker.allowedSources ?? []);
          }
          return [];
        }
      } else {
        try { managed = ownedRule(rule, interfaces); } catch { /* foreign expression in the reserved table */ }
      }
      if (!managed) safe = false;
    }
    return [nftRow(rule, managed)];
  });
  if (Boolean(dockerRules.size) !== Boolean(dockerChains.length)) safe = false;
  for (const { first, rule } of dockerRules.values()) {
    const sources = dockerSources(rule);
    if (!sources.length || sources.some((source) =>
      !(network(source).family === 4 ? rule.docker!.ipv4 : rule.docker!.ipv6).length)) {
      safe = false;
      continue;
    }
    rule.source = sources[0];
    rules.push(nftRow(first, rule));
  }
  const managed = rules.flatMap(({ managed }) => managed ? [managed] : []);
  if (new Set(managed.map(({ id }) => id)).size !== managed.length) safe = false;
  return {
    backend: 'nftables',
    status: chains.some(({ hook }) => hook) ? 'active' : 'inactive',
    raw,
    rules,
    policies: chains.flatMap((chain) => chain.hook ? [{
      hook: chain.hook, chain: chain.family + ' ' + chain.table + '/' + chain.name,
      policy: chain.policy ?? '—', priority: chain.prio,
    }] : []),
    managed: safe ? managed : undefined,
    error: safe ? undefined : 'В таблице FWMan обнаружены неподдерживаемые объекты. Запись заблокирована.',
  };
}

export const nftables = {
  name: 'nftables',
  async read(ssh: Ssh, interfaces: string[], details = true) {
    const snapshot = await ssh.run([
      'set -eu', 'tmp=$(mktemp)', 'trap \'rm -f -- "$tmp"\' EXIT',
      nftSnapshot + ' > "$tmp"',
      'sum=$(sha256sum "$tmp"); fingerprint=${sum%% *}',
      'printf "%s\\n" "$fingerprint"',
      'if [ "$(wc -c < "$tmp")" -le ' + viewBytes + ' ]; then',
      '  printf "full\\n"; cat "$tmp"',
      'else',
      '  printf "compact\\n"; nft -j -s list chains',
      '  printf "\\n__FWMAN_NFT_TABLE__\\n"',
      '  tables=$(nft list tables)',
      '  if printf "%s\\n" "$tables" | grep -Fxq "table inet ' + table + '"; then',
      '    nft -j -a -s list table inet ' + table,
      '  else printf \'{"nftables":[]}\\n\'; fi',
      '  ' + nftSnapshot + ' > "$tmp"',
      '  sum=$(sha256sum "$tmp")',
      '  test "${sum%% *}" = "$fingerprint" || { echo "Ruleset changed while reading" >&2; exit 1; }',
      'fi',
    ].join('\n'), true);
    const header = snapshot.stdout.match(/^([0-9a-f]{64})\n(full|compact)\n/);
    if (!header) throw new Error('Нет проверенного снимка nftables.');
    const [, fingerprint, format] = header;
    const body = snapshot.stdout.slice(header[0].length);
    const partialRules = format === 'compact';
    const marker = partialRules ? body.indexOf(chainMarker) : -1;
    if (partialRules && marker < 0) throw new Error('Нет полного описания цепочек nftables.');
    const json = partialRules ? body.slice(marker + chainMarker.length) : body;
    const foreignChains = partialRules ? decodeNft(body.slice(0, marker))
      .filter(({ chain }) => chain && !isOwned(chain)) : [];
    const firewall = { ...parseNft(json, '', interfaces, foreignChains), fingerprint, partialRules };
    if (!details) return firewall;
    const rawScript = [
      'set -eu', 'tmp=$(mktemp)', 'trap \'rm -f -- "$tmp"\' EXIT',
      'nft -n -s list ruleset > "$tmp"',
      'if [ "$(wc -c < "$tmp")" -le ' + viewBytes + ' ]; then',
      '  printf "full\\n"; cat "$tmp"',
      'else',
      '  printf "compact\\n"; head -c ' + viewBytes + ' "$tmp"',
      'fi',
    ].join('\n');
    try {
      const raw = await ssh.run(rawScript, true);
      const header = raw.stdout.match(/^(full|compact)\n/);
      if (!header) throw new Error('Нет вывода исходной конфигурации nftables.');
      return { ...firewall, raw: raw.stdout.slice(header[0].length), partialRaw: header[1] === 'compact' };
    } catch (error) {
      return { ...firewall, partialRaw: true, rawError: errorText(error) };
    }
  },
} as const;
