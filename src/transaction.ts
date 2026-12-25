import { checkPolicy, draftOf, insertAt, network, newId, nftPolicy, parseSources, ruleExpression, ruleKey, table, validateDraft, verifyInterfaces } from './rules';
import { shellQuote, Ssh } from './ssh';
import { inspectHost, writeAvailability } from './adapters';
import { iptablesSources } from './adapters/iptables';
import { nftSnapshot } from './adapters/nftables';
import { checkPersistence, checkResetPersistence, committed, committedMatches, provisionPersistence, removePersistence } from './persistence';
import { dockerBindings, dockerSnapshot } from './docker';
import type { Draft, Rule, Snapshot } from './types';

export type Change =
  | { kind: 'add'; draft: Draft }
  | { kind: 'allowlist'; draft: Draft; dropOthers: boolean }
  | { kind: 'edit'; draft: Draft; original: Rule }
  | { kind: 'docker'; draft: Draft; original?: Rule }
  | { kind: 'delete'; rules: Rule[]; equivalent: boolean }
  | { kind: 'reset' }
  | { kind: 'copy'; rules: Rule[] }
  | { kind: 'restore'; rules: Rule[] };

export type Plan = {
  id: string;
  before: Rule[];
  after: Rule[];
  warnings: string[];
  notes: string[];
  fingerprint: string;
  dockerFingerprint?: string;
  connection: string;
  reset?: boolean;
};

export class NoMatchingDeleteRules extends Error {
  constructor(readonly warnings: string[]) {
    super('На сервере нет совпадающих правил для удаления.');
  }
}

const timerSeconds = 180;

const shared = [
  'set -eu',
  'umask 077',
  'base=/run/fwman',
  'config=' + committed,
  'fail() { printf "%s\\n" "$*" >&2; exit 1; }',
  'if [ ! -e "$base" ] && [ ! -L "$base" ]; then mkdir -m 700 "$base" || test -d "$base"; fi',
  'test ! -L "$base" && test "$(stat -c "%u:%a" "$base")" = 0:700 || fail "Invalid FWMan runtime directory"',
  'exec 9>"$base/lock"',
  'flock -w 4 9 || fail "FWMan is busy"',
  committedMatches,
  'capture() {',
  '  tables=$(nft list tables) || return 1',
  '  if printf "%s\\n" "$tables" | grep -Fxq "table inet ' + table + '"; then',
  '    nft -n -s list table inet ' + table,
  '  fi',
  '}',
  'replace_with() {',
  '  if [ -s "$1" ]; then printf "delete table inet ' + table + '\\n";',
  '  elif [ -s "$2" ]; then printf "create table inet ' + table + '\\n"; fi',
  '  cat "$2"',
  '}',
].join('\n');

const ready = [
  checkPersistence,
  'if systemctl is-active --quiet firewalld.service; then fail "firewalld is active"; fi',
  'if [ -f /etc/ufw/ufw.conf ] && grep -Eiq "^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes" /etc/ufw/ufw.conf; then fail "UFW is enabled"; fi',
  iptablesSources,
  'sources=$(iptables_sources)',
  'printf "%s\\n" "$sources" | while read -r mode bin; do',
  '  if [ -z "$bin" ] || [ "$mode" = nft ]; then continue; fi',
  '  rules=$("$bin") || fail "Could not verify $bin"',
  '  if printf "%s\\n" "$rules" | awk ' +
    shellQuote('/^-A / || (/^:/ && $2 != "ACCEPT" && $2 != "-") { active=1 } END { exit !active }') +
    '; then fail "Active legacy or unverified iptables rules: $bin"; fi',
  'done',
  'for prefix in iptables ip6tables; do',
  '  case "$prefix" in',
  '    iptables) names=/proc/net/ip_tables_names ;;',
  '    ip6tables) names=/proc/net/ip6_tables_names ;;',
  '  esac',
  '  if [ -e "$names" ] && ! printf "%s\\n" "$sources" | grep -Eq "^legacy $prefix(-legacy)?-save$"; then',
  '    legacy_tables=$(cat "$names") || fail "Could not verify $names"',
  '    test -z "$legacy_tables" || fail "Legacy iptables tables found without a verified reader"',
  '  fi',
  'done',
].join('\n');

const rollback = [
  'test "$(cat "$base/active" 2>/dev/null || true)" = "$id" || exit 0',
  'txn="$base/$id"',
  'capture > "$txn/current"',
  'if [ -f "$config" ] && [ -f "$txn/after" ] && cmp -s "$config" "$txn/after"; then',
  '  rm -f "$base/active"',
  '  printf "COMMITTED\\n"',
  '  exit 0',
  'fi',
  'committed_matches "$txn/before" || fail "Persistent FWMan configuration changed externally"',
  'if ! cmp -s "$txn/current" "$txn/before"; then',
  '  if [ -f "$txn/after" ]; then cmp -s "$txn/current" "$txn/after" || fail "Live FWMan rules changed externally"; fi',
  '  replace_with "$txn/current" "$txn/before" > "$txn/revert"',
  '  nft -f "$txn/revert"',
  'fi',
  'rm -f "$base/active"',
  'systemctl stop "fwman-$id.timer" || true',
  'printf "ROLLED_BACK\\n"',
  // These are individual files in the private directory of this one transaction.
  'rm -f "$txn/current" "$txn/before" "$txn/next" "$txn/batch" "$txn/after" "$txn/revert" "$txn/rollback.sh"',
  'rmdir "$txn"',
].join('\n');

function prepareScript(plan: Plan, apply: boolean) {
  const start = [
    'id=' + shellQuote(plan.id),
    shared,
    ready,
    ...(plan.reset ? [checkResetPersistence] : []),
    'test ! -e "$base/active" || fail "A FWMan transaction awaits confirmation or rollback"',
    'set -- $1',
    'test "$#" = 4 && test "$1 $3 $4" = ' + shellQuote(plan.connection) + ' || fail "SSH path changed"',
    verifyInterfaces(plan.after),
    'txn="$base/$id"',
    'mkdir "$txn"',
    'armed=no',
    'cleanup() { if [ "$armed" = no ]; then rm -f "$txn/"*; rmdir "$txn"; fi; }',
    'trap cleanup EXIT',
    ...verifyDockerSnapshot(plan.dockerFingerprint),
    nftSnapshot + ' > "$txn/ruleset"',
    'set -- $(sha256sum "$txn/ruleset")',
    'test "$1" = ' + shellQuote(plan.fingerprint) + ' || fail "Ruleset changed after synchronization"',
    'rm "$txn/ruleset"',
    'capture > "$txn/before"',
    'committed_matches "$txn/before" || fail "Live FWMan table differs from its committed configuration"',
    'cat > "$txn/next" <<\'FWMAN_NFT\'',
    ...(plan.after.length ? [nftPolicy(plan.after).trimEnd()] : []),
    'FWMAN_NFT',
    'replace_with "$txn/before" "$txn/next" > "$txn/batch"',
  ];
  if (!apply) return [...start, 'nft -c -f "$txn/batch"'].join('\n');
  return [...start,
    'cat > "$txn/rollback.sh" <<\'FWMAN_ROLLBACK\'',
    'id=' + shellQuote(plan.id),
    shared,
    rollback,
    'FWMAN_ROLLBACK',
    'systemd-run --quiet --on-active=' + timerSeconds + 's --timer-property=AccuracySec=1s --unit="fwman-$id" /bin/sh "$txn/rollback.sh"',
    'systemctl is-active --quiet "fwman-$id.timer" || fail "Rollback timer did not start"',
    'printf "%s\\n" "$id" > "$base/active"',
    'armed=yes',
    'nft -f "$txn/batch"',
    'capture > "$txn/current"',
    'mv "$txn/current" "$txn/after"',
    'printf "APPLIED\\n"',
  ].join('\n');
}

function verifyDockerSnapshot(fingerprint?: string) {
  if (!fingerprint) return [];
  return [
    dockerSnapshot,
    'docker_ports > "$txn/current"',
    'set -- $(sha256sum "$txn/current")',
    'test "$1" = ' + shellQuote(fingerprint) + ' || fail "Docker port bindings changed after synchronization"',
    'rm "$txn/current"',
  ];
}

function confirmScript(id: string, dockerFingerprint?: string, reset = false) {
  return [
    'id=' + shellQuote(id),
    shared,
    ready,
    'test "$(cat "$base/active" 2>/dev/null || true)" = "$id" || fail "Transaction is no longer pending"',
    'systemctl is-active --quiet "fwman-$id.timer" || fail "Rollback timer has expired"',
    'txn="$base/$id"',
    ...verifyDockerSnapshot(dockerFingerprint),
    'test -f "$txn/after" || fail "Live candidate was not recorded"',
    'capture > "$txn/current"',
    'cmp -s "$txn/current" "$txn/after" || fail "Live FWMan rules changed after preview"',
    'committed_matches "$txn/before" || fail "Persistent FWMan configuration changed during trial"',
    ...(reset ? [
      'test ! -s "$txn/after" || fail "Reset candidate still contains FWMan rules"',
      checkResetPersistence,
      'if [ ! -d "$store" ]; then mkdir -m 700 "$store"; fi',
    ] : [provisionPersistence]),
    'staged=$(mktemp /etc/fwman/.commit.XXXXXXXX)',
    'trap \'rm -f "$staged"\' EXIT',
    'cat "$txn/after" > "$staged"',
    'sync -f "$staged"',
    'mv -f "$staged" "$config"',
    'sync -f /etc/fwman',
    'rm -f "$base/active"',
    'systemctl stop "fwman-$id.timer" || true',
    'rm -f "$txn/current" "$txn/before" "$txn/next" "$txn/batch" "$txn/after" "$txn/rollback.sh"',
    'rmdir "$txn"',
    ...(reset ? [removePersistence] : []),
    'printf "COMMITTED\\n"',
  ].join('\n');
}

function dockerRule(draft: Draft, snapshot: Snapshot, id: string): Rule {
  const sources = parseSources(draft.source);
  const rule = validateDraft({
    ...draft, action: 'drop', direction: 'input', destination: '', output: '', comment: '', source: sources[0],
  }, snapshot.interfaces, id);
  if (!rule.input || rule.input === 'lo') throw new Error('Выберите входящий сетевой интерфейс для Docker.');
  if (!['tcp', 'udp'].includes(rule.protocol) ||
      rule.ports.length !== 1 || rule.ports[0][0] !== rule.ports[0][1]) {
    throw new Error('Укажите один опубликованный порт TCP или UDP.');
  }
  if (!snapshot.docker) throw new Error(snapshot.dockerError ?? 'Список опубликованных портов Docker недоступен.');
  const endpoint = snapshot.docker.ports.find(({ port, protocol }) => port === rule.ports[0][0] && protocol === rule.protocol);
  if (!endpoint) throw new Error('Docker не публикует этот порт и протокол на хосте.');
  // Loopback bindings do not accept traffic on the selected ingress interface.
  const bindings = dockerBindings(endpoint.addresses.filter((address) => {
    const parsed = network(address);
    return parsed.family === 4 ? parsed.number >> 24n !== 127n : parsed.number !== 1n;
  }));
  for (const address of sources) {
    if (!(network(address).family === 4 ? bindings.ipv4 : bindings.ipv6).length) {
      throw new Error('На этом порту нет внешней публикации Docker для семейства адреса ' + address + '.');
    }
  }
  return { ...rule, docker: sources.length > 1 ? { ...bindings, allowedSources: sources } : bindings };
}

function allowlistRules(draft: Draft, dropOthers: boolean, before: Rule[], interfaces: string[]) {
  if (draft.direction !== 'input' || draft.action !== 'accept' || !['tcp', 'udp'].includes(draft.protocol)) {
    throw new Error('Список адресов доступен для входящих правил Accept с протоколом TCP или UDP.');
  }
  const candidates = parseSources(draft.source).map((source) => validateDraft({ ...draft, source }, interfaces, newId()));
  const existing = new Map(before.map((rule) => [ruleKey(rule), rule]));
  if (!dropOthers) {
    const additions = candidates.filter((rule) => !existing.has(ruleKey(rule)));
    if (draft.position.trim()) additions.reverse();
    return { after: additions.reduce((rules, rule) => insertAt(rules, rule, draft.position), before) };
  }
  if (!candidates[0].ports.length) throw new Error('Для «DROP для остальных» укажите порты назначения.');
  candidates.push(validateDraft({ ...draft, action: 'drop', source: '' }, interfaces, newId()));
  const ordered = candidates.map((rule) => existing.get(ruleKey(rule)) ?? rule);
  const orderedGroup = new Set(ordered.map(({ id }) => id));
  return { after: [...ordered, ...before.filter(({ id }) => !orderedGroup.has(id))], orderedGroup };
}

export async function planChange(snapshot: Snapshot, change: Change): Promise<Plan> {
  const firewall = writeAvailability(snapshot);
  const before = firewall.managed ?? [];
  const beforeById = new Map(before.map((rule) => [rule.id, rule]));
  let after: Rule[];
  const reset = change.kind === 'reset';
  const missingRules: string[] = [];
  let orderedGroup: ReadonlySet<string> | undefined;
  if (change.kind === 'reset') {
    after = [];
  } else if (change.kind === 'copy') {
    const keys = new Set(before.map(ruleKey));
    const additions: Rule[] = [];
    for (const rule of change.rules) {
      const key = ruleKey(rule);
      if (keys.has(key)) continue;
      const draft = draftOf(rule);
      const id = newId();
      const candidate = rule.docker ? dockerRule(draft, snapshot, id) : validateDraft(draft, snapshot.interfaces, id);
      if (rule.docker && ruleKey(candidate) !== key) {
        throw new Error('Публикация порта Docker отличается от публикации на сервере-источнике.');
      }
      additions.push(candidate);
      keys.add(key);
    }
    after = [...before, ...additions];
  } else if (change.kind === 'restore') {
    after = change.rules.map((rule) => {
      if (!rule.docker) return validateDraft(draftOf(rule), snapshot.interfaces, rule.id);
      const restored = dockerRule(draftOf(rule), snapshot, rule.id);
      if (ruleKey(restored) !== ruleKey(rule)) throw new Error('Публикация порта Docker отличается от резервной копии.');
      return restored;
    });
    if (new Set(after.map(({ id }) => id)).size !== after.length) throw new Error('В копии есть повторяющиеся идентификаторы правил.');
  } else if (change.kind === 'delete') {
    const removedIds = new Set<string>();
    const equivalentRules = new Map<string, Rule | undefined>();
    if (change.equivalent) {
      for (const rule of before) {
        const key = ruleKey(rule);
        equivalentRules.set(key, equivalentRules.has(key) ? undefined : rule);
      }
    }
    for (const original of change.rules) {
      const key = ruleKey(original);
      if (change.equivalent) {
        const match = equivalentRules.get(key);
        if (!match || removedIds.has(match.id)) {
          const description = original.direction + ' · ' + ruleExpression(original).slice(0, 600);
          if (equivalentRules.has(key)) throw new Error('Неоднозначное совпадение для правила «' + description + '».');
          missingRules.push('На сервере нет эквивалента правила «' + description + '».');
          continue;
        }
        removedIds.add(match.id);
      } else {
        const rule = beforeById.get(original.id);
        if (!rule || ruleKey(rule) !== key) throw new Error('Правило было изменено. Обновите список правил.');
        removedIds.add(rule.id);
      }
    }
    if (missingRules.length && !removedIds.size) throw new NoMatchingDeleteRules(missingRules);
    after = before.filter(({ id }) => !removedIds.has(id));
  } else if (change.kind === 'allowlist') {
    ({ after, orderedGroup } = allowlistRules(change.draft, change.dropOthers, before, snapshot.interfaces));
  } else {
    const original = change.kind === 'add' ? undefined : change.original;
    const id = original?.id ?? newId();
    if (original && (!before.some((rule) => rule.id === id && ruleKey(rule) === ruleKey(original) &&
      rule.comment === original.comment) || Boolean(original.docker) !== (change.kind === 'docker'))) {
      throw new Error('Правило было изменено. Обновите список правил.');
    }
    if (change.kind === 'docker') {
      after = [...before.filter((rule) => rule.id !== id), dockerRule(change.draft, snapshot, id)];
    } else {
      const candidate = validateDraft(change.draft, snapshot.interfaces, id);
      after = insertAt(before, candidate, change.draft.position);
    }
  }
  if (!reset && nftPolicy(before) === nftPolicy(after)) throw new Error('Конфигурация уже содержит эти правила.');
  const foreignForwardOrNat = snapshot.firewalls.some(({ backend, policies }) =>
    (backend === 'nftables' || backend === 'iptables') &&
    policies.some(({ chain, hook }) => !chain.startsWith('inet ' + table + '/') &&
      (hook === 'forward' || hook === 'prerouting' || hook === 'postrouting')));
  const forwardPolicy = (rules: Rule[]) => nftPolicy(rules.filter(({ direction }) => direction === 'forward'));
  if (foreignForwardOrNat && forwardPolicy(before) !== forwardPolicy(after)) {
    throw new Error('На сервере обнаружены сторонние цепочки Forward или NAT. Изменение Forward заблокировано.');
  }
  const afterById = new Map(after.map((rule) => [rule.id, rule]));
  const differs = (rule: Rule, other?: Rule) => rule !== other && (!other || ruleKey(rule) !== ruleKey(other));
  const removed = before.filter((rule) => differs(rule, afterById.get(rule.id)));
  const changed = after.filter((rule) => differs(rule, beforeById.get(rule.id)));
  const editCandidates = change.kind === 'edit' ? after.filter(({ id }) => id === change.original.id) : [];
  const moved = orderedGroup ? after.filter(({ id }, index) => orderedGroup.has(id) && before[index]?.id !== id) : [];
  const warnings = checkPolicy(after, snapshot, [...changed, ...removed, ...editCandidates, ...moved], orderedGroup);
  const notes: string[] = [];
  if (reset) warnings.push('Сброс удалит все правила FWMan. Порты, которые они ограничивали, могут стать доступны. При сохранении будут удалены конфигурация и служба загрузки FWMan.');
  const addsDocker = changed.some((rule) => rule.docker);
  if (addsDocker) {
    notes.push('Docker продолжит проверять разрешённые источники. Остальные источники будут заблокированы на выбранном интерфейсе для всех семейств, в которых опубликован порт.');
  } else if (foreignForwardOrNat && snapshot.firewalls.some(({ iptablesActivity }) => iptablesActivity === 'nft-only') &&
    !removed.some((rule) => rule.docker)) {
    notes.push('Правила применятся к трафику хоста. Транзит к опубликованным портам Docker обрабатывают цепочки Docker.');
  }
  const { fingerprint } = firewall;
  if (!fingerprint || !/^[0-9a-f]{64}$/.test(fingerprint)) throw new Error('Нет проверенного снимка nftables. Синхронизируйте сервер.');
  const { peer, local, port } = snapshot.ssh;
  const dockerFingerprint = addsDocker ? snapshot.docker?.fingerprint : undefined;
  if (addsDocker && (!dockerFingerprint || !/^[0-9a-f]{64}$/.test(dockerFingerprint))) {
    throw new Error('Нет проверенного снимка опубликованных портов Docker.');
  }
  warnings.push(...missingRules);
  return { id: newId(), before, after, warnings, notes, fingerprint, dockerFingerprint, connection: [peer, local, port].join(' '), reset };
}

async function checkCandidate(ssh: Ssh, plan: Plan) {
  // Test the SSH size limit with the full apply command before offering the trial.
  const { compressed } = await ssh.prepareCommand(prepareScript(plan, true), true);
  await ssh.run(prepareScript(plan, false), true, 16_384, compressed);
}

export const transaction = {
  async preview(ssh: Ssh, change: Change) {
    const docker = change.kind === 'docker' ||
      ((change.kind === 'restore' || change.kind === 'copy') && change.rules.some((rule) => rule.docker));
    const [snapshot, probe] = await Promise.allSettled([inspectHost(ssh, '', docker ? 'docker' : 'write'), ssh.probe()]);
    if (snapshot.status === 'rejected') throw snapshot.reason;
    if (probe.status === 'rejected') throw probe.reason;
    const plan = await planChange(snapshot.value, change);
    await checkCandidate(ssh, plan);
    return plan;
  },
  async check(ssh: Ssh, plan: Plan) {
    await ssh.probe();
    await checkCandidate(ssh, plan);
  },
  async apply(ssh: Ssh, plan: Plan) {
    const deadline = Date.now() + timerSeconds * 1000;
    await ssh.probe();
    const result = await ssh.run(prepareScript(plan, true), true, 16_384);
    if (result.stdout.trim() !== 'APPLIED') throw new Error('Сервер не подтвердил запуск пробного применения.');
    await ssh.probe();
    return deadline;
  },
  async confirm(ssh: Ssh, id: string, dockerFingerprint?: string, reset = false) {
    await ssh.probe();
    const result = await ssh.run(confirmScript(id, dockerFingerprint, reset), true, 16_384);
    if (result.stdout.trim() !== 'COMMITTED') throw new Error('Сервер не подтвердил сохранение. Проверьте конфигурацию.');
  },
  async cancel(ssh: Ssh, id: string) {
    const result = await ssh.run('id=' + shellQuote(id) + '\n' + shared + '\n' + rollback, true, 16_384);
    if (result.stdout.trim() === 'COMMITTED') throw new Error('Изменение уже сохранено.');
    if (result.stdout.trim() !== 'ROLLED_BACK') throw new Error('Активная транзакция не найдена. Обновите конфигурацию.');
  },
};
