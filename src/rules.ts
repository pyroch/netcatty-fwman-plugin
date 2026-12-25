import { actions, directions, protocols } from './types';
import type { Direction, Draft, PortRange, Rule, Snapshot } from './types';
import { shellQuote } from './ssh';

export const table = 'fwman';
export const dockerChain = 'docker_ingress';

export const emptyDraft: Draft = {
  direction: 'input', action: 'accept', protocol: 'tcp', ports: '', source: '',
  destination: '', input: '', output: '', comment: '', position: '',
};

function ipv4(value: string) {
  const parts = value.split('.');
  if (parts.length !== 4 || parts.some((part) => !/^(?:0|[1-9][0-9]{0,2})$/.test(part) || +part > 255)) {
    throw new Error('Некорректный IPv4: ' + value);
  }
  return parts.reduce((result, part) => (result << 8n) | BigInt(part), 0n);
}

function ipv6(value: string) {
  let address = value;
  if (address.includes('.')) {
    const start = address.lastIndexOf(':') + 1;
    const tail = ipv4(address.slice(start));
    address = address.slice(0, start) + (tail >> 16n).toString(16) + ':' + (tail & 65535n).toString(16);
  }
  const sides = address.split('::');
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides[1] ? sides[1].split(':') : [];
  const gap = 8 - left.length - right.length;
  if (sides.length > 2 || (sides.length === 2 ? gap < 1 : gap !== 0) ||
      [...left, ...right].some((part) => !/^[0-9a-f]{1,4}$/i.test(part))) {
    throw new Error('Некорректный IPv6: ' + value);
  }
  return [...left, ...Array<string>(gap).fill('0'), ...right]
    .reduce((result, part) => (result << 16n) | BigInt('0x' + part), 0n);
}

export function network(value: string) {
  const [address, prefix, extra] = value.split('/');
  const family = address.includes(':') ? 6 : 4;
  const bits = family === 6 ? 128 : 32;
  if (extra !== undefined || (prefix !== undefined && (!/^(?:0|[1-9][0-9]{0,2})$/.test(prefix) || +prefix > bits))) {
    throw new Error('Некорректный CIDR: ' + value);
  }
  const length = prefix === undefined ? bits : +prefix;
  const number = family === 6 ? ipv6(address) : ipv4(address);
  // Use one representation for IPv4-mapped addresses reported by SSH.
  if (family === 6 && length >= 96 && number >> 32n === 65535n) {
    return { family: 4, length: length - 96, number: number & 0xffffffffn, bits: 32 };
  }
  return { family, length, number, bits };
}

type Network = ReturnType<typeof network>;

function networksOverlap(a: Network | undefined, b: Network | undefined) {
  if (!a || !b) return true;
  if (a.family !== b.family) return false;
  const shift = BigInt(a.bits - Math.min(a.length, b.length));
  return a.number >> shift === b.number >> shift;
}

export function portText(ports: PortRange[]) {
  return ports.map(([low, high]) => low === high ? String(low) : low + '-' + high).join(', ');
}

export function matchesPort(expression: string, query: string) {
  const search = query.trim().toLowerCase();
  if (!/^\d+$/.test(search)) return expression.toLowerCase().includes(search);
  const port = Number(search);
  if (port < 1 || port > 65_535) return false;
  return [...expression.matchAll(/\b(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?\b/g)]
    .some(([, low, high]) => +low <= port && port <= +(high ?? low));
}

export function parsePorts(value: string): PortRange[] {
  if (!value.trim()) return [];
  const parts = value.split(',').map((part): PortRange => {
    const match = part.trim().match(/^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/);
    if (!match) throw new Error('Введите порты через запятую, диапазон через дефис.');
    const low = +match[1];
    const high = +(match[2] ?? match[1]);
    if (low < 1 || high > 65535 || high < low) throw new Error('Недопустимый порт или диапазон.');
    return [low, high];
  });
  if (parts.length > 32) throw new Error('Допустимо до 32 портов и диапазонов на правило.');
  const merged: PortRange[] = [];
  for (const [low, high] of parts.sort(([a], [b]) => a - b)) {
    const last = merged.at(-1);
    if (last && low <= last[1] + 1) last[1] = Math.max(last[1], high);
    else merged.push([low, high]);
  }
  return merged;
}

export function draftOf(rule: Rule, position = ''): Draft {
  return { direction: rule.direction, action: rule.action, protocol: rule.protocol,
    ports: portText(rule.ports), source: rule.docker ? dockerSources(rule).join('\n') : rule.source, destination: rule.destination,
    input: rule.input, output: rule.output, comment: rule.comment, position };
}

export function validateDraft(draft: Draft, interfaces: string[], id: string): Rule {
  if (!/^[0-9a-f]{24}$/.test(id)) throw new Error('Некорректный идентификатор правила.');
  const { direction, action, protocol } = draft;
  if (!directions.includes(direction) || !actions.includes(action) || !protocols.includes(protocol)) {
    throw new Error('Недопустимое направление, действие или протокол.');
  }
  const ports = parsePorts(draft.ports);
  if (ports.length && protocol !== 'tcp' && protocol !== 'udp') throw new Error('Порты доступны для TCP и UDP.');
  const source = draft.source.trim();
  const destination = draft.destination.trim();
  const addresses = [source, destination].filter(Boolean).map(network);
  if (addresses.some((address, i) => i > 0 && address.family !== addresses[0].family) ||
      (source && destination && source.includes(':') !== destination.includes(':'))) {
    throw new Error('Адреса источника и назначения должны быть одного семейства.');
  }
  const input = draft.input.trim();
  const output = draft.output.trim();
  if ((direction === 'input' && output) || (direction === 'output' && input)) {
    throw new Error('Интерфейс несовместим с выбранным направлением.');
  }
  for (const name of [input, output].filter(Boolean)) {
    if (!/^[a-zA-Z0-9_.:-]{1,15}$/.test(name) || !interfaces.includes(name)) {
      throw new Error('Интерфейс не найден или содержит неподдерживаемые символы: ' + name);
    }
  }
  const comment = draft.comment.trim();
  if (/[\u0000-\u001f\u007f"\\]/u.test(comment) || new TextEncoder().encode(comment).length > 96) {
    throw new Error('До 96 байт в комментарии. Кавычки, обратные слеши и управляющие символы не допускаются.');
  }
  return { id, direction, action, protocol, ports, source, destination, input, output, comment };
}

export function insertAt(rules: Rule[], rule: Rule, position: string): Rule[] {
  const remaining = rules.filter(({ id }) => id !== rule.id);
  const sameChain = remaining.filter((entry) => !entry.docker && entry.direction === rule.direction);
  if (!position.trim()) return [...remaining, rule];
  if (!/^[1-9][0-9]*$/.test(position) || Number(position) > sameChain.length + 1) {
    throw new Error('Позиция в цепочке должна быть от 1 до ' + (sameChain.length + 1) + '.');
  }
  sameChain.splice(Number(position) - 1, 0, rule);
  return [...remaining.filter((entry) => entry.docker || entry.direction !== rule.direction), ...sameChain];
}

export function newId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(12)), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function addressKey(value: string) {
  if (!value) return '';
  const { family, length, number, bits } = network(value);
  return [family, length, (number >> BigInt(bits - length)).toString(16)].join('/');
}

export function parseSources(value: string) {
  const entries = value.trim().split(/[\s,]+/).filter(Boolean);
  if (!entries.length) throw new Error('Укажите хотя бы один разрешённый IP или CIDR.');
  if (entries.length > 32) throw new Error('Допустимо до 32 адресов и подсетей за операцию.');
  const unique = new Map<string, { address: string; scope: ReturnType<typeof network> }>();
  for (const address of entries) {
    const scope = network(address);
    if (address.includes(':') && scope.family === 4) {
      throw new Error('Введите IPv4 напрямую, без представления IPv4-mapped IPv6: ' + address);
    }
    const key = addressKey(address);
    if (!unique.has(key)) unique.set(key, { address, scope });
  }
  const sources = [...unique.values()];
  return sources.filter(({ scope }) => !sources.some(({ scope: other }) => {
    if (other.family !== scope.family || other.length >= scope.length) return false;
    const shift = BigInt(scope.bits - other.length);
    return scope.number >> shift === other.number >> shift;
  })).map(({ address }) => address);
}

export function dockerSources(rule: Rule) {
  return rule.docker?.allowedSources ?? [rule.source];
}

export function ruleKey(rule: Rule) {
  return JSON.stringify([rule.direction, rule.action, rule.protocol, rule.ports,
    rule.docker ? dockerSources(rule).map(addressKey).sort() : addressKey(rule.source),
    addressKey(rule.destination), rule.input, rule.output,
    rule.docker && [rule.docker.ipv4.map(addressKey).sort(), rule.docker.ipv6.map(addressKey).sort()]]);
}

function overlaps(a: Rule, b: Rule, address: (value: string) => Network | undefined) {
  if (!(a.protocol === 'any' || b.protocol === 'any' || a.protocol === b.protocol) ||
      (a.input && b.input && a.input !== b.input) || (a.output && b.output && a.output !== b.output) ||
      (a.ports.length && b.ports.length &&
        !a.ports.some(([a1, a2]) => b.ports.some(([b1, b2]) => a1 <= b2 && b1 <= a2)))) return false;
  const family = (rule: Rule) => {
    return address(rule.source || rule.destination)?.family;
  };
  const leftFamily = family(a);
  const rightFamily = family(b);
  return (!leftFamily || !rightFamily || leftFamily === rightFamily) &&
    networksOverlap(address(a.source), address(b.source)) && networksOverlap(address(a.destination), address(b.destination));
}

export function checkPolicy(rules: Rule[], snapshot: Snapshot, changed: Rule[], orderedGroup?: ReadonlySet<string>) {
  const { ssh } = snapshot;
  if (!ssh.peer || !ssh.local || !ssh.port) throw new Error('SSH_CONNECTION недоступен. Изменение заблокировано.');
  const peer = network(ssh.peer);
  const local = network(ssh.local);
  if (peer.length !== peer.bits || local.length !== local.bits || peer.family !== local.family) {
    throw new Error('В SSH_CONNECTION указаны некорректные адреса подключения.');
  }
  const parsed = new Map<string, Network>();
  const address = (value: string) => {
    if (!value) return undefined;
    let entry = parsed.get(value);
    if (!entry) {
      entry = network(value);
      parsed.set(value, entry);
    }
    return entry;
  };
  const matchesInboundAddress = (value: string, endpoint: Network) =>
    !value || (value.includes(':') === (peer.family === 6) && networksOverlap(address(value), endpoint));
  const inboundAccepted = new Set<string>();
  for (const rule of rules) {
    if (rule.docker) {
      if (rule.protocol === 'tcp' && rule.ports[0]?.[0] === ssh.port) {
        throw new Error('Порт Docker совпадает с портом текущего SSH.');
      }
      continue;
    }
    if (rule.protocol !== 'tcp' && rule.protocol !== 'any') continue;
    const inbound = rule.direction === 'input' && matchesInboundAddress(rule.source, peer) &&
      matchesInboundAddress(rule.destination, local) &&
      (!rule.ports.length || rule.ports.some(([low, high]) => low <= ssh.port && ssh.port <= high));
    if (inbound && rule.action === 'accept') inboundAccepted.add(rule.input);
    if (rule.action === 'accept') continue;
    // SSH_CONNECTION does not identify the ingress interface. An unscoped deny needs an unscoped allow.
    const inboundDenied = inbound && !inboundAccepted.has('') && !inboundAccepted.has(rule.input);
    const outbound = rule.direction === 'output' && networksOverlap(address(rule.source), local) &&
      networksOverlap(address(rule.destination), peer);
    if (inboundDenied || outbound) throw new Error('Правило может заблокировать SSH для ' + ssh.peer + ':' + ssh.port + '.');
  }
  const ids = new Set(changed.map(({ id }) => id));
  const warnings = new Set<string>();
  const policies = snapshot.firewalls.find(({ backend }) => backend === 'nftables')?.policies ?? [];
  const foreignHooks = new Set(policies.filter(({ chain }) => !chain.startsWith('inet ' + table + '/')).map(({ hook }) => hook));
  for (const rule of changed) {
    if (rule.action === 'accept' && foreignHooks.has(rule.direction)) {
      warnings.add('Сторонние цепочки ' + rule.direction + ' могут отклонить трафик после Accept.');
    }
  }
  const previous = new Map<string, { all: Rule[]; changed: Rule[] }>();
  const keys = new Map<Rule, string>();
  const keyOf = (rule: Rule) => {
    const key = keys.get(rule) ?? ruleKey(rule);
    keys.set(rule, key);
    return key;
  };
  for (const rule of rules) {
    const chain = rule.docker ? dockerChain : rule.direction;
    const group = previous.get(chain) ?? { all: [], changed: [] };
    const isChanged = ids.has(rule.id);
    for (const other of isChanged ? group.all : group.changed) {
      if (rule.docker) {
        if (rule.input === other.input && rule.protocol === other.protocol &&
          rule.ports[0]?.[0] === other.ports[0]?.[0]) {
          throw new Error('Для этого порта Docker на выбранном интерфейсе уже есть ограничение. Измените существующее правило.');
        }
        continue;
      }
      if (!overlaps(rule, other, address)) continue;
      if (rule.action === other.action && keyOf(rule) === keyOf(other)) {
        throw new Error('Все условия совпадают с другим правилом FWMan.');
      }
      if (rule.action !== other.action && !(orderedGroup?.has(rule.id) && orderedGroup.has(other.id))) {
        warnings.add('Пересечение правил ' + other.id.slice(0, 7) + ' и ' +
        rule.id.slice(0, 7) + '. В цепочке срабатывает первое совпадение.');
      }
    }
    group.all.push(rule);
    if (isChanged) group.changed.push(rule);
    previous.set(chain, group);
  }
  return [...warnings];
}

export function ruleExpression(rule: Rule) {
  if (rule.docker) return dockerExpressions(rule).join('\n');
  const address = (value: string, key: string) => value
    ? (value.includes(':') ? 'ip6' : 'ip') + ' ' + key + ' ' + value : '';
  const ports = portText(rule.ports);
  return [rule.input && 'iifname "' + rule.input + '"', rule.output && 'oifname "' + rule.output + '"',
    address(rule.source, 'saddr'), address(rule.destination, 'daddr'),
    rule.protocol === 'icmp' && 'meta l4proto { icmp, ipv6-icmp }',
    (rule.protocol === 'tcp' || rule.protocol === 'udp') &&
      (ports ? rule.protocol + ' dport ' + (rule.ports.length === 1 ? ports : '{ ' + ports + ' }') :
        'meta l4proto ' + rule.protocol),
    rule.action, 'comment "rc:' + rule.id + (rule.comment ? ':' + rule.comment : '') + '"',
  ].filter(Boolean).join(' ');
}

function dockerExpressions(rule: Rule) {
  const bindings = rule.docker!;
  return ([4, 6] as const).flatMap((family) => {
    const addresses = bindings[family === 4 ? 'ipv4' : 'ipv6'];
    if (!addresses.length) return [];
    const ip = family === 4 ? 'ip' : 'ip6';
    const anyAddress = addresses.some((address) => network(address).number === 0n);
    const destination = anyAddress ? '' : ip + ' daddr ' +
      (addresses.length === 1 ? addresses[0] : '{ ' + addresses.join(', ') + ' }');
    const allowed = dockerSources(rule).filter((address) => network(address).family === family);
    const sources = allowed.length === 1 ? allowed[0] : '{ ' + allowed.join(', ') + ' }';
    return [[
      'iifname "' + rule.input + '"', 'meta nfproto ipv' + family, 'fib daddr type local', destination,
      allowed.length ? ip + ' saddr != ' + sources : '',
      rule.protocol + ' dport ' + rule.ports[0][0], 'drop',
      'comment "rcd:' + rule.id + ':' + (bindings.allowedSources ? 'list' : rule.source) + '"',
    ].filter(Boolean).join(' ')];
  });
}

export function nftPolicy(rules: Rule[]) {
  if (!rules.length) return '';
  const chains = directions.map((direction: Direction) => [
    ' chain ' + direction + ' {',
    '  type filter hook ' + direction + ' priority 10; policy accept;',
    ...rules.filter((rule) => !rule.docker && rule.direction === direction).map((rule) => '  ' + ruleExpression(rule)),
    ' }',
  ].join('\n'));
  const docker = rules.filter((rule) => rule.docker);
  if (docker.length) chains.push([
    ' chain ' + dockerChain + ' {',
    '  type filter hook prerouting priority -110; policy accept;',
    ...docker.flatMap((rule) => dockerExpressions(rule).map((expression) => '  ' + expression)),
    ' }',
  ].join('\n'));
  return ['table inet ' + table + ' {', ...chains, '}', ''].join('\n');
}

export function verifyInterfaces(rules: Rule[]) {
  const interfaces = new Set(rules.flatMap((rule) => [rule.input, rule.output]).filter(Boolean));
  return [...interfaces].map((name) => 'ip link show dev ' + shellQuote(name) + ' >/dev/null').join('\n');
}
