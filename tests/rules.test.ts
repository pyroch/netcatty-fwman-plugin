import assert from 'node:assert/strict';
import test from 'node:test';
import { gunzipSync } from 'node:zlib';
import { nftables, parseNft } from '../src/adapters/nftables';
import { parseUfw } from '../src/adapters/ufw';
import { parseFirewalld } from '../src/adapters/firewalld';
import { iptables, parseIptables } from '../src/adapters/iptables';
import { inspectHost, parseListeners, writeAvailability } from '../src/adapters';
import { checkPolicy, draftOf, emptyDraft, insertAt, matchesPort, network, nftPolicy, parsePorts, parseSources, ruleKey, table, validateDraft } from '../src/rules';
import { createSshScheduler, fleet, shellCommand, Ssh } from '../src/ssh';
import { NoMatchingDeleteRules, planChange, transaction } from '../src/transaction';
import type { Rule, Snapshot } from '../src/types';
import { hostIdentity, uniqueHosts } from '../src/hosts';
import { parseDockerPorts } from '../src/docker';

const id = '1'.repeat(24);
const base: Snapshot = {
  os: 'Debian', ssh: { peer: '192.0.2.12', local: '192.0.2.1', port: 2222 },
  interfaces: ['eth0'], addresses: [], listeners: [], issues: [], at: 1,
  firewalls: [{ backend: 'nftables', status: 'active', rules: [], policies: [], managed: [], raw: '', fingerprint: '0'.repeat(64) }],
};

test('Очередь SSH ограничивает параллельность и пропускает интерактивные команды вперёд', async () => {
  const schedule = createSshScheduler(1);
  const order: string[] = [];
  let release = () => {};
  const first = new Promise<void>((resolve) => { release = resolve; });
  const active = schedule(async () => {
    order.push('active');
    await first;
    throw new Error('test failure');
  }, true);
  const background = schedule(async () => { order.push('background'); }, true);
  const interactive = schedule(async () => { order.push('interactive'); });
  assert.deepEqual(order, ['active']);
  const rejected = assert.rejects(active, /test failure/);
  release();
  await Promise.all([rejected, background, interactive]);
  assert.deepEqual(order, ['active', 'interactive', 'background']);
});

test('IPv4, IPv6, CIDR и IP с внедрённым IPv4', () => {
  assert.equal(network('2001:DB8::/32').length, 32);
  assert.equal(network('::ffff:192.0.2.12').family, 4);
  for (const address of ['010.0.0.1', '1.2.3.4/33', '::/129', '2001::a::1', '::1/1/1', '::1%eth0', '1.2.3.4;id']) {
    assert.throws(() => network(address), address);
  }
});

test('Диапазоны нормализуются, неподдерживаемые параметры блокируются', () => {
  assert.deepEqual(parsePorts('443, 8000-8010, 8005-8030, 442'), [[442, 443], [8000, 8030]]);
  assert.equal(matchesPort('443, 8000-8010', '8005'), true);
  assert.equal(matchesPort('443, 8000:8010', '8011'), false);
  assert.equal(matchesPort('443', '44'), false);
  for (const input of ['0', '65536', '5-1', '12,']) assert.throws(() => parsePorts(input));
  assert.throws(() => validateDraft({ ...emptyDraft, protocol: 'icmp', ports: '443' }, [], id));
  assert.throws(() => validateDraft({ ...emptyDraft, input: 'eth9' }, ['eth0'], id));
  assert.throws(() => validateDraft({ ...emptyDraft, comment: '"; flush ruleset' }, [], id));
  const rule = validateDraft({ ...emptyDraft, comment: "name's ssh", source: '2001:db8::/32', ports: '53, 443' }, [], id);
  assert.match(nftPolicy([rule]), /ip6 saddr 2001:db8::\/32 tcp dport \{ 53, 443 \}/);
  assert.match(shellCommand(nftPolicy([rule]), true), /<<'FWMAN_SSH_SCRIPT'[\s\S]+name's ssh/);
});

test('Защита нестандартного SSH-порта и обратного трафика', () => {
  const inbound = validateDraft({ ...emptyDraft, action: 'drop', ports: '2200-2300', source: '192.0.2.0/24' }, [], id);
  assert.throws(() => checkPolicy([inbound], base, [inbound]), /SSH/);
  const outbound = validateDraft({ ...emptyDraft, direction: 'output', action: 'reject', destination: '192.0.2.12' }, [], id);
  assert.throws(() => checkPolicy([outbound], base, [outbound]), /SSH/);
  const otherPeer = { ...outbound, destination: '198.51.100.0/24' };
  assert.deepEqual(checkPolicy([otherPeer], base, [otherPeer]), []);
});

test('Предшествующий входящий Accept защищает SSH в той же области действия', () => {
  const allow = validateDraft({ ...emptyDraft, ports: '2222', source: '192.0.2.12', input: 'eth0' }, base.interfaces, id);
  const deny = { ...allow, action: 'drop' as const, source: '', id: '2'.repeat(24) };
  assert.doesNotThrow(() => checkPolicy([allow, deny], base, [allow, deny]));
  assert.throws(() => checkPolicy([deny, allow], base, [allow, deny]), /SSH/);
  assert.throws(() => checkPolicy([deny], base, [allow]), /SSH/);
  assert.throws(() => checkPolicy([allow, { ...deny, input: '' }], base, [deny]), /SSH/);
  for (const candidate of [
    { ...allow, source: '192.0.2.13' },
    { ...allow, source: '::ffff:192.0.2.12' },
    { ...allow, destination: '192.0.2.2' },
    { ...allow, ports: [[22, 22]] as Rule['ports'] },
    { ...allow, input: 'eth1' },
  ]) {
    assert.throws(() => checkPolicy([candidate, deny], base, [candidate, deny]), /SSH/);
  }
});

test('Порядок цепочки, дубликаты и конфликты', () => {
  const allow = validateDraft({ ...emptyDraft, ports: '443' }, [], id);
  const drop = { ...allow, action: 'drop' as const, id: '2'.repeat(24) };
  assert.deepEqual(insertAt([allow], drop, '1'), [drop, allow]);
  assert.throws(() => insertAt([allow], drop, '3'));
  assert.match(checkPolicy([allow, drop], base, [drop])[0], /Пересечение/);
  assert.throws(() => checkPolicy([allow, { ...allow, id: drop.id }], base, [allow]), /совпадают/);
});

test('Список источников исключает дубликаты и адреса, уже покрытые подсетями', () => {
  assert.deepEqual(parseSources('203.0.113.1, 2001:0db8::1\n203.0.113.0/24, 2001:db8::1/128'),
    ['2001:0db8::1', '203.0.113.0/24']);
  assert.throws(() => parseSources(' , \n '), /хотя бы один/);
  assert.throws(() => parseSources('203.0.113.1;invalid'));
});

test('Длинная SSH-команда укладывается в лимит и передаёт исходный сценарий с аргументами', async () => {
  const ssh = new Ssh({
    async execHostCommand() { throw new Error('В тесте нужен только сценарий'); },
    async probeHost() { throw new Error('В тесте нужен только сценарий'); },
  }, 'lab');
  const script = ['set -eu', 'printf "%s\\n" "$1"', ...Array(400).fill('# Строка сценария')].join('\n');
  const { command, compressed } = await ssh.prepareCommand(script, true);
  assert.ok(compressed);
  assert.ok(Buffer.byteLength(command) <= 8192);
  const encoded = command.match(/printf %s '([\w+/=]+)' \| base64/)?.[1];
  assert.ok(encoded);
  assert.equal(gunzipSync(Buffer.from(encoded, 'base64')).toString(), script);
  assert.match(command, /sh -s -- "\$SSH_CONNECTION"/);
  assert.match(command, /exec sh -c "\$script" sh "\$@"/);
  assert.equal((await ssh.prepareCommand('printf OK', true, true)).compressed, true);
  assert.deepEqual(await ssh.prepareCommand('printf OK', true), {
    command: shellCommand('printf OK', true), compressed: false,
  });
});

test('Входной список разрешений и DROP ставятся перед прежним общим Accept', async () => {
  const broad = validateDraft({ ...emptyDraft, ports: '443', input: 'eth0' }, base.interfaces, id);
  const saved = { ...broad, source: '203.0.113.1', id: '2'.repeat(24) };
  const snapshot = { ...base, firewalls: [{ ...base.firewalls[0], managed: [broad, saved] }] };
  const draft = { ...emptyDraft, ports: '443', input: 'eth0', destination: '192.0.2.1',
    source: '203.0.113.1,203.0.113.2\n203.0.113.3,203.0.113.4,203.0.113.5' };
  const plan = await planChange(snapshot, { kind: 'allowlist', draft, dropOthers: true });
  assert.deepEqual(plan.after.map(({ action }) => action), [...Array(5).fill('accept'), 'drop', 'accept', 'accept']);
  assert.deepEqual(plan.after.slice(0, 5).map(({ source }) => source), draft.source.split(/[,\n]/));
  assert.deepEqual(plan.after.slice(0, 6).map(({ destination, input, ports }) => [destination, input, ports]),
    Array(6).fill(['192.0.2.1', 'eth0', [[443, 443]]]));
  assert.equal(plan.after[5].source, '');
  assert.equal(plan.warnings.length, 2);

  const reused = await planChange(snapshot, { kind: 'allowlist', draft: { ...draft, destination: '' }, dropOthers: true });
  assert.equal(reused.after[0].id, saved.id);
  assert.equal(reused.after.length, 7);
  const onlyAllow = await planChange(snapshot, { kind: 'allowlist',
    draft: { ...draft, destination: '', position: '2' }, dropOthers: false });
  assert.deepEqual(onlyAllow.after.map(({ source }) => source), ['', '203.0.113.2', '203.0.113.3',
    '203.0.113.4', '203.0.113.5', '203.0.113.1']);
  await assert.rejects(planChange(snapshot, { kind: 'allowlist', draft: { ...draft, ports: '' }, dropOthers: true }), /порты/);
  await assert.rejects(planChange(snapshot, { kind: 'allowlist', draft: { ...draft, ports: '2222' }, dropOthers: true }), /SSH/);
  const sshPlan = await planChange(snapshot, { kind: 'allowlist', draft: {
    ...draft, source: '192.0.2.12, 203.0.113.1', ports: '2222',
  }, dropOthers: true });
  assert.deepEqual(sshPlan.after.slice(0, 3).map(({ action }) => action), ['accept', 'accept', 'drop']);
});

test('Активные дополнительные механизмы блокируют запись', () => {
  const ufw = parseUfw('Status: active\nDefault: deny (incoming), allow (outgoing)\n[ 1] 22/tcp  ALLOW IN  Anywhere\n');
  assert.equal(ufw.rules.length, 1);
  assert.equal(ufw.policies[0].hook, 'input');
  assert.throws(() => writeAvailability({ ...base, firewalls: [...base.firewalls, ufw] }), /ufw/);
  assert.doesNotThrow(() => writeAvailability({ ...base, firewalls: [...base.firewalls, { ...ufw, status: 'inactive' }] }));
  const firewall = parseFirewalld('running\npublic (active)\n  target: default\n  rich rules:\n    rule family="ipv4" source address="192.0.2.0/24" port port="53" protocol="udp" accept\n');
  assert.equal(firewall.rules[0].port, '53');
  assert.throws(() => writeAvailability({ ...base, firewalls: [...base.firewalls, firewall] }), /firewalld/);
});

test('Предпросмотр читает свежий firewall и проверяет прямой SSH без полной диагностики', async () => {
  const stages: string[] = [];
  let ufwStatus = 'inactive';
  const ssh = new Ssh({
    async execHostCommand({ command }) {
      let stdout = '';
      if (command.includes('printf "__SSH__')) {
        stages.push('interfaces');
        stdout = [
          '__SSH__', '192.0.2.12 12345 192.0.2.1 2222', '__OS__', 'Debian', '__INTERFACES__',
          '[{"ifname":"eth0"}]', '__FIREWALLS__', 'nft', 'ufw', 'firewall-cmd', 'iptables-nft-save', 'docker',
        ].join('\n');
      } else if (command.includes('nft -c -f')) {
        stages.push('check');
      } else if (command.includes('nft -j -a -s list ruleset')) {
        stages.push('nftables');
        stdout = '0'.repeat(64) + '\nfull\n{"nftables":[]}';
      } else if (command.includes('\nufw status\n')) {
        stages.push('ufw');
        stdout = 'Status: ' + ufwStatus;
      } else if (command.includes('firewall-cmd --state') && !command.includes('--list-all-zones')) {
        stages.push('firewalld');
        stdout = 'not running';
      } else if (command.includes('iptables_sources')) {
        stages.push('iptables');
        stdout = 'full\n';
      } else {
        stages.push('unexpected');
        throw new Error('В предпросмотре запущена полная диагностика');
      }
      return { stdout, stderr: '', exitCode: 0, truncated: false, durationMs: 0 };
    },
    async probeHost() {
      stages.push('probe');
      return { checkedAt: 1, port: 2222, protocol: 'ssh', reachable: true, bannerVerified: true };
    },
  }, 'lab');
  const change = { kind: 'add' as const, draft: { ...emptyDraft, ports: '443', input: 'eth0' } };
  const plan = await transaction.preview(ssh, change);
  assert.equal(plan.after[0].input, 'eth0');
  assert.equal(stages.at(-1), 'check');
  assert.deepEqual(stages.sort(), ['check', 'firewalld', 'interfaces', 'iptables', 'nftables', 'probe', 'ufw']);
  stages.length = 0;
  const summary = await inspectHost(ssh, '', 'summary');
  assert.equal(summary.detailsPending, true);
  assert.deepEqual(summary.listeners, []);
  assert.deepEqual(summary.interfaces, ['eth0']);
  assert.equal(writeAvailability(summary).fingerprint, plan.fingerprint);
  assert.deepEqual(stages.sort(), ['firewalld', 'interfaces', 'iptables', 'nftables', 'ufw']);
  stages.length = 0;
  ufwStatus = 'active';
  await assert.rejects(transaction.preview(ssh, change), /ufw/);
  assert.ok(!stages.includes('check'));
});

test('Полная проверка читает сокеты, пока firewall ещё загружается', async () => {
  let releaseFirewall = () => {};
  const pendingFirewall = new Promise<void>((resolve) => { releaseFirewall = resolve; });
  let listenersStarted = false;
  const ssh = new Ssh({
    async execHostCommand({ command }) {
      let stdout = '';
      if (command.includes('printf "__SSH__')) {
        stdout = '__SSH__\n192.0.2.12 12345 192.0.2.1 2222\n__OS__\nDebian\n__INTERFACES__\n[]\n__FIREWALLS__\nnft\n';
      } else if (command.includes('nft -j -a -s list ruleset')) {
        await pendingFirewall;
        stdout = '0'.repeat(64) + '\nfull\n{"nftables":[]}';
      } else if (command.includes('nft -n -s list ruleset')) {
        stdout = 'full\n';
      } else if (command.includes('ss -H -l -n -t -u -p -e')) {
        listenersStarted = true;
        stdout = 'tcp LISTEN 0 128 192.0.2.1:2222 0.0.0.0:* users:(("sshd",pid=123,fd=3))\n__FWMAN_PS__\n123 root\n';
      } else {
        assert.fail('Unexpected SSH command');
      }
      return { stdout, stderr: '', exitCode: 0, truncated: false, durationMs: 0 };
    },
    async probeHost() {
      assert.fail('Проверка снимка не должна отдельно проверять SSH');
    },
  }, 'lab');

  const pending = inspectHost(ssh);
  await new Promise<void>((resolve) => setImmediate(resolve));
  const readInParallel = listenersStarted;
  releaseFirewall();
  const snapshot = await pending;
  assert.ok(readInParallel);
  assert.deepEqual(snapshot.listeners.map(({ port, user }) => [port, user]), [['2222', 'root']]);
  assert.equal(snapshot.firewalls[0].backend, 'nftables');
});

test('Быстрая проверка сервера определяет наличие службы FWMan', async () => {
  for (const [status, installed] of [['installed', true], ['absent', false], ['', undefined]] as const) {
    const ssh = new Ssh({
      async execHostCommand({ command }) {
        assert.match(command, /\[ -f \/etc\/systemd\/system\/fwman\.service \]/);
        const stdout = '__SSH__\n\n__OS__\nDebian\n__INTERFACES__\n[]\n__FIREWALLS__\n' +
          (status ? '__FWMAN_SERVICE__\n' + status + '\n' : '');
        return { stdout, stderr: '', exitCode: 0, truncated: false, durationMs: 0 };
      },
      async probeHost() {
        assert.fail('Быстрая проверка не должна запускать отдельный SSH-пробник');
      },
    }, 'lab');
    const snapshot = await inspectHost(ssh, '', 'summary');
    assert.equal(snapshot.fwmanServiceInstalled, installed);
    assert.equal(snapshot.os, 'Debian');
  }
});

const dockerIptables = [
  '## iptables-nft-save', '*filter', ':FORWARD DROP [0:0]', '-A FORWARD -j DOCKER-FORWARD', 'COMMIT',
  '## iptables-legacy-save', '## ip6tables-save (nft)', '*nat', ':PREROUTING ACCEPT [0:0]',
  '-A PREROUTING -p tcp --dport 443 -j DOCKER', 'COMMIT',
].join('\n');

test('Docker через iptables-nft допускает правила хоста для IPv4 и IPv6', async () => {
  const iptables = parseIptables(dockerIptables);
  assert.equal(iptables.rules[1].port, '443');
  assert.equal(iptables.status, 'active');
  assert.equal(iptables.iptablesActivity, 'nft-only');
  const snapshot = { ...base, firewalls: [...base.firewalls, iptables] };
  for (const direction of ['input', 'output'] as const) {
    const plan = await planChange(snapshot, { kind: 'add', draft: { ...emptyDraft, direction, ports: '8443' } });
    assert.equal(plan.after[0].direction, direction);
    assert.match(plan.warnings.join(' '), /Docker/);
  }
  await assert.rejects(planChange(snapshot, { kind: 'add', draft: { ...emptyDraft, action: 'drop', ports: '2222' } }), /SSH/);
  await assert.rejects(planChange(snapshot, { kind: 'add', draft: { ...emptyDraft, direction: 'forward' } }), /Forward/);
});

test('Сброс удаляет набор правил и допускает очистку службы при пустой таблице', async () => {
  const rule = validateDraft({ ...emptyDraft, ports: '8443' }, base.interfaces, id);
  const snapshot = { ...base, firewalls: [{ ...base.firewalls[0], managed: [rule] }] };
  const plan = await planChange(snapshot, { kind: 'reset' });
  assert.equal(plan.reset, true);
  assert.deepEqual(plan.before, [rule]);
  assert.deepEqual(plan.after, []);
  assert.match(plan.warnings.join(' '), /служба загрузки FWMan/);
  assert.equal((await planChange(base, { kind: 'reset' })).reset, true);
});

test('Копирование добавляет новые правила в порядке источника и пропускает совпадения', async () => {
  const existing = validateDraft({ ...emptyDraft, ports: '80', comment: 'Целевой сервер' }, base.interfaces, id);
  const allow = validateDraft({ ...emptyDraft, ports: '443', source: '203.0.113.1', input: 'eth0' }, base.interfaces, id);
  const deny = { ...allow, id: '2'.repeat(24), source: '', action: 'drop' as const };
  const snapshot = { ...base, firewalls: [{ ...base.firewalls[0], managed: [existing] }] };
  const change = { kind: 'copy' as const, rules: [{ ...existing, comment: 'Источник' }, allow, deny] };
  const plan = await planChange(snapshot, change);
  assert.deepEqual(plan.before, [existing]);
  assert.equal(plan.after[0], existing);
  assert.deepEqual(plan.after.map(ruleKey), [existing, allow, deny].map(ruleKey));
  assert.equal(new Set(plan.after.map(({ id }) => id)).size, 3);

  const copied = { ...snapshot, firewalls: [{ ...base.firewalls[0], managed: plan.after }] };
  await assert.rejects(planChange(copied, change), /уже содержит/);
  await assert.rejects(planChange({ ...snapshot, interfaces: ['ens3'] }, change), /Интерфейс.*eth0/);
  await assert.rejects(planChange({ ...snapshot, ssh: { ...base.ssh, port: 443 } }, change), /заблокировать SSH/);
});

test('Можно скопировать выбранные правила, исключив ограничение SSH источника', async () => {
  const snapshot = { ...base, ssh: { ...base.ssh, peer: '10.10.1.88', port: 22 } };
  const rules = [
    validateDraft({ ...emptyDraft, ports: '443', source: '203.0.113.1' }, base.interfaces, id),
    validateDraft({ ...emptyDraft, ports: '443', action: 'drop' }, base.interfaces, '2'.repeat(24)),
    validateDraft({ ...emptyDraft, ports: '22', source: '203.0.113.1' }, base.interfaces, '3'.repeat(24)),
    validateDraft({ ...emptyDraft, ports: '22', action: 'drop' }, base.interfaces, '4'.repeat(24)),
  ];
  await assert.rejects(planChange(snapshot, { kind: 'copy', rules }), /SSH.*10\.10\.1\.88:22/);
  const selected = rules.slice(0, 2);
  const plan = await planChange(snapshot, { kind: 'copy', rules: selected });
  assert.deepEqual(plan.after.map(ruleKey), selected.map(ruleKey));
});

test('Пакетное удаление проверяет все выбранные правила и сохраняет порядок остальных', async () => {
  const managed = ['443', '8443', '9443', '10443'].map((ports, index) =>
    validateDraft({ ...emptyDraft, ports }, base.interfaces, String(index + 1).repeat(24)));
  const snapshot = { ...base, firewalls: [{ ...base.firewalls[0], managed }] };
  const change = { kind: 'delete' as const, equivalent: false, rules: [managed[2], managed[0]] };
  const plan = await planChange(snapshot, change);
  assert.deepEqual(plan.before, managed);
  assert.deepEqual(plan.after, [managed[1], managed[3]]);
  assert.equal(plan.reset, false);
  await assert.rejects(planChange(snapshot, { ...change, rules: [managed[2], { ...managed[0], action: 'drop' }] }),
    /Правило было изменено/);
  await assert.rejects(planChange(snapshot, { ...change, rules: [...change.rules, { ...managed[0], id: '5'.repeat(24) }] }),
    /Правило было изменено/);
  const equivalent = await planChange(snapshot, { ...change, equivalent: true, rules: [{ ...managed[1], id: '5'.repeat(24) }] });
  assert.deepEqual(equivalent.after, [managed[0], managed[2], managed[3]]);
});

test('Многосерверное удаление пропускает отсутствующие правила и блокирует неоднозначные совпадения', async () => {
  const source = ['443', '8443'].map((ports, index) =>
    validateDraft({ ...emptyDraft, ports }, base.interfaces, String(index + 1).repeat(24)));
  const target = source.map((rule, index) => ({ ...rule, id: String(index + 3).repeat(24) }));
  const retained = validateDraft({ ...emptyDraft, ports: '9443' }, base.interfaces, '5'.repeat(24));
  const snapshot = (managed: Rule[]) => ({ ...base, firewalls: [{ ...base.firewalls[0], managed }] });
  const change = { kind: 'delete' as const, equivalent: true, rules: source };
  const [matched, partial, missing, ambiguous] = await fleet([
    snapshot([target[0], retained, target[1]]),
    snapshot([target[0], retained]),
    snapshot([retained]),
    snapshot([...target, { ...target[1], id: '6'.repeat(24) }]),
  ], (host) => planChange(host, change));
  assert.equal(matched.status, 'fulfilled');
  assert.deepEqual(matched.value.after, [retained]);
  assert.equal(partial.status, 'fulfilled');
  assert.deepEqual(partial.value.after, [retained]);
  assert.equal(partial.value.warnings.length, 1);
  assert.match(partial.value.warnings[0], /нет эквивалента правила.*dport 8443/);
  assert.equal(missing.status, 'rejected');
  assert.ok(missing.reason instanceof NoMatchingDeleteRules);
  assert.equal(missing.reason.warnings.length, 2);
  assert.equal(ambiguous.status, 'rejected');
  assert.match(String(ambiguous.reason), /Неоднозначное совпадение.*dport 8443/);
});

test('Активный legacy и непроверенный iptables блокируют запись при наличии iptables-nft', () => {
  const nft = parseIptables(dockerIptables);
  const variants = [
    parseIptables(dockerIptables + '\n## ip6tables-legacy-save\n*filter\n:FORWARD DROP [0:0]\nCOMMIT\n'),
    parseIptables(dockerIptables + '\n## iptables-save (legacy)\n*filter\n-A INPUT -j DROP\nCOMMIT\n'),
    parseIptables(dockerIptables + '\n## iptables-save (unknown)\n*filter\n-A INPUT -j DROP\nCOMMIT\n'),
    { ...nft, status: 'unknown' as const, error: 'Permission denied' },
  ];
  for (const iptables of variants) {
    assert.throws(() => writeAvailability({ ...base, firewalls: [...base.firewalls, iptables] }), /iptables/);
  }
  assert.doesNotThrow(() => writeAvailability({ ...base, firewalls: [...base.firewalls,
    parseIptables(dockerIptables + '\n## ip6tables-legacy-save\n*filter\n:FORWARD ACCEPT [0:0]\nCOMMIT\n')] }));
});

test('Восстановление не меняет порядок правил Forward на хосте с Docker NAT', async () => {
  const first = validateDraft({ ...emptyDraft, direction: 'forward', ports: '443' }, [], id);
  const second = { ...first, id: '2'.repeat(24), action: 'drop' as const };
  const snapshot = { ...base, firewalls: [
    { ...base.firewalls[0], managed: [first, second] }, parseIptables(dockerIptables),
  ] };
  await assert.rejects(planChange(snapshot, { kind: 'restore', rules: [second, first] }), /Forward/);
});

const publishedDockerPort = parseDockerPorts(JSON.stringify({
  '8080/tcp': [{ HostIp: '0.0.0.0', HostPort: '1242' }, { HostIp: '::', HostPort: '1242' }],
  '8081/tcp': [{ HostIp: '::', HostPort: '' }],
  '53/udp': null,
}));

test('Ограничение Docker использует опубликованный порт хоста и обе опубликованные семьи', async () => {
  assert.deepEqual(publishedDockerPort, [{ protocol: 'tcp', port: 1242, addresses: ['0.0.0.0', '::'] }]);
  const snapshot = { ...base, docker: { ports: publishedDockerPort, fingerprint: 'a'.repeat(64) } };
  const draft = { ...emptyDraft, ports: '1242', input: 'eth0', source: '203.0.113.7/32' };
  const plan = await planChange(snapshot, { kind: 'docker', draft });
  const policy = nftPolicy(plan.after);
  assert.equal(plan.dockerFingerprint, snapshot.docker.fingerprint);
  assert.match(policy, /hook prerouting priority -110/);
  assert.match(policy, /ip saddr != 203\.0\.113\.7\/32 tcp dport 1242 drop/);
  assert.match(policy, /meta nfproto ipv6 fib daddr type local tcp dport 1242 drop/);
  assert.doesNotMatch(policy, /tcp dport 8080/);
  await assert.rejects(planChange(snapshot, { kind: 'docker', draft: { ...draft, ports: '8080' } }), /не публикует/);
  await assert.rejects(planChange({ ...snapshot, ssh: { ...base.ssh, port: 1242 } }, { kind: 'docker', draft }), /SSH/);
  const duplicate = { ...snapshot, firewalls: [{ ...base.firewalls[0], managed: plan.after }] };
  await assert.rejects(planChange(duplicate, { kind: 'docker', draft: { ...draft, source: '203.0.113.8' } }), /уже есть/);
  const multi = await planChange(duplicate, {
    kind: 'docker', original: plan.after[0], draft: { ...draft, source: '203.0.113.7, 203.0.113.8\n2001:db8::/32' },
  });
  assert.equal(multi.after[0].id, plan.after[0].id);
  assert.match(nftPolicy(multi.after), /ip saddr != \{ 203\.0\.113\.7, 203\.0\.113\.8 \}/);
  assert.match(nftPolicy(multi.after), /ip6 saddr != 2001:db8::\/32/);
  const restored = await planChange(snapshot, { kind: 'restore', rules: multi.after });
  assert.equal(ruleKey(restored.after[0]), ruleKey(multi.after[0]));
});

test('Копирование Docker проверяет публикацию и сохраняет отпечаток целевого хоста', async () => {
  const snapshot = { ...base, docker: { ports: publishedDockerPort, fingerprint: 'a'.repeat(64) } };
  const { after } = await planChange(snapshot, {
    kind: 'docker', draft: { ...emptyDraft, ports: '1242', input: 'eth0', source: '203.0.113.7' },
  });
  const change = { kind: 'copy' as const, rules: after };
  const copied = await planChange(snapshot, change);
  assert.equal(ruleKey(copied.after[0]), ruleKey(after[0]));
  assert.equal(copied.dockerFingerprint, snapshot.docker.fingerprint);
  const ipv4Only = { ...snapshot, docker: { ...snapshot.docker, ports: [
    { ...publishedDockerPort[0], addresses: ['0.0.0.0'] },
  ] } };
  await assert.rejects(planChange(ipv4Only, change), /публикация порта Docker отличается/i);
});

test('Парсер восстанавливает одно правило Docker из двух ограничений nftables', () => {
  const match = (left: object, right: unknown, op = '==') => ({ match: { op, left, right } });
  const iface = match({ meta: { key: 'iifname' } }, 'eth0');
  const fib = match({ fib: { result: 'type', flags: ['daddr'] } }, 'local');
  const dport = match({ payload: { protocol: 'tcp', field: 'dport' } }, 1242);
  const source = match({ payload: { protocol: 'ip', field: 'saddr' } }, '203.0.113.7', '!=');
  const baseRule = { family: 'inet', table, chain: 'docker_ingress', comment: 'rcd:' + id + ':203.0.113.7/32' };
  const v4 = { ...baseRule, handle: 10, expr: [iface, fib, source, dport, { drop: null }] };
  const v6 = { ...baseRule, handle: 11,
    expr: [iface, match({ meta: { key: 'nfproto' } }, 'ipv6'), fib, dport, { drop: null }] };
  const entries = [
    { table: { family: 'inet', name: table } },
    ...['input', 'output', 'forward'].map((name) => ({
      chain: { family: 'inet', table, name, hook: name, prio: 10, type: 'filter', policy: 'accept' },
    })),
    { chain: { family: 'inet', table, name: 'docker_ingress', hook: 'prerouting', prio: -110, type: 'filter', policy: 'accept' } },
  ];
  const scan = (left: object, right: object) =>
    parseNft(JSON.stringify({ nftables: [...entries, { rule: left }, { rule: right }] }), '', []);
  const managed = scan(v4, v6).managed;
  assert.equal(managed?.length, 1);
  assert.deepEqual(managed?.[0].docker, { ipv4: ['0.0.0.0'], ipv6: ['::'] });
  assert.equal(managed?.[0].source, '203.0.113.7/32');
  assert.equal(scan({ ...v4, expr: [iface, source, dport, { drop: null }] }, v6).managed, undefined);
  const comment = 'rcd:' + id + ':list';
  const v4List = { ...v4, comment, expr: [iface, fib, match(source.match.left,
    { set: ['203.0.113.7', { prefix: { addr: '198.51.100.0', len: 24 } }] }, '!='), dport, { drop: null }] };
  const v6List = { ...v6, comment };
  const list = scan(v4List, v6List).managed;
  assert.ok(list);
  assert.equal(draftOf(list[0]).source, '203.0.113.7\n198.51.100.0/24');
  assert.equal(scan(v4List, v6).managed, undefined);
});

test('nftables с неподдерживаемой инструкцией в зарезервированной таблице доступен для чтения', () => {
  const objects = [
    { table: { family: 'inet', name: table } },
    ...['input', 'output', 'forward'].map((name) => ({
      chain: { family: 'inet', table, name, hook: name, prio: 10, type: 'filter', policy: 'accept' },
    })),
    { rule: { family: 'inet', table, chain: 'input', handle: 9, comment: 'rc:' + id,
      expr: [{ counter: null }, { accept: null }] } },
  ];
  assert.equal(parseNft(JSON.stringify({ nftables: objects }), '', []).managed, undefined);
  assert.equal(parseNft(JSON.stringify({ nftables: objects.slice(0, -1) }), '', []).managed?.length, 0);
});

test('Сокращённый снимок nftables сохраняет точные правила FWMan и сторонние hooks', async () => {
  const chains = [
    { chain: { family: 'ip', table: 'nat', name: 'PREROUTING', hook: 'prerouting', policy: 'accept' } },
    ...['input', 'output', 'forward'].map((name) => ({
      chain: { family: 'inet', table, name, hook: name, prio: 10, type: 'filter', policy: 'accept' },
    })),
  ];
  const owned = [{ table: { family: 'inet', name: table } }, ...chains.slice(1)];
  const fingerprint = 'a'.repeat(64);
  const output = [
    fingerprint + '\ncompact\n' + JSON.stringify({ nftables: chains }) +
      '\n__FWMAN_NFT_TABLE__\n' + JSON.stringify({ nftables: owned }),
    'compact\ntable ip nat {\n',
  ];
  const ssh = new Ssh({
    async execHostCommand() {
      return { stdout: output.shift()!, stderr: '', exitCode: 0, truncated: false, durationMs: 0 };
    },
    async probeHost() { throw new Error('Проверка SSH не требуется при чтении'); },
  }, 'lab');
  const firewall = await nftables.read(ssh, []);
  assert.equal(firewall.fingerprint, fingerprint);
  assert.ok(firewall.partialRules && firewall.partialRaw);
  assert.equal(firewall.policies.length, 4);
  assert.deepEqual(firewall.managed, []);
  const snapshot = { ...base, firewalls: [firewall] };
  assert.equal((await planChange(snapshot, { kind: 'add', draft: emptyDraft })).fingerprint, fingerprint);
  await assert.rejects(planChange(snapshot, { kind: 'add', draft: { ...emptyDraft, direction: 'forward' } }), /Forward/);
});

test('Сокращённый снимок iptables учитывает источник активного правила', async () => {
  const ssh = new Ssh({
    async execHostCommand() {
      return { stdout: 'compact\n' + dockerIptables, stderr: '', exitCode: 0, truncated: false, durationMs: 0 };
    },
    async probeHost() { throw new Error('Проверка SSH не требуется при чтении'); },
  }, 'lab');
  const firewall = await iptables.read(ssh);
  assert.equal(firewall.iptablesActivity, 'nft-only');
  assert.ok(firewall.partialRules && firewall.partialRaw);
});

test('ss связывает порты, IPv6-адреса, PID и пользователя', () => {
  const entries = parseListeners('tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=100,fd=5)) ino:49\n' +
    'udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:* uid:109 ino:20\n', new Map([['100', 'root']]));
  assert.equal(entries.length, 2);
  assert.equal(entries[0].address, '[::]');
  assert.equal(entries[0].user, 'root');
  assert.equal(entries[1].user, '109');
});

test('Подготовка массовой операции изолирует несовместимый сервер', async () => {
  const incompatible = { ...base, interfaces: [] };
  const outcomes = await fleet([base, incompatible, base], (snapshot) => planChange(snapshot, {
    kind: 'add', draft: { ...emptyDraft, input: 'eth0', ports: '443' },
  }));
  assert.deepEqual(outcomes.map(({ status }) => status), ['fulfilled', 'rejected', 'fulfilled']);
  const item = outcomes[0];
  assert.equal(item.status === 'fulfilled' && item.value.after[0].input, 'eth0');
});

test('Массовое копирование готовит независимый план для каждого совместимого получателя', async () => {
  const rule = validateDraft({ ...emptyDraft, input: 'eth0', ports: '443' }, base.interfaces, id);
  const incompatible = { ...base, interfaces: ['ens3'] };
  const outcomes = await fleet([base, incompatible, base, base, base],
    (snapshot) => planChange(snapshot, { kind: 'copy', rules: [rule] }));
  assert.deepEqual(outcomes.map(({ status }) => status),
    ['fulfilled', 'rejected', 'fulfilled', 'fulfilled', 'fulfilled']);
  const plans = outcomes.flatMap((outcome) => outcome.status === 'fulfilled' ? [outcome.value] : []);
  assert.equal(new Set(plans.map(({ id }) => id)).size, 4);
  assert.deepEqual(plans.map(({ after }) => after.map(ruleKey)), Array(4).fill([ruleKey(rule)]));
});

test('Повторная привязка Vault не создаёт вторую строку для той же записи', () => {
  const metadata = { label: 'Lab', hostname: 'LAB.EXAMPLE', group: 'Test', port: 22,
    username: 'admin', tags: [], protocol: 'ssh' };
  const first = hostIdentity({ token: 'first', metadata });
  assert.equal(first, hostIdentity({ token: 'second', metadata: { ...metadata, hostname: 'lab.example', port: undefined } }));
  assert.notEqual(first, hostIdentity({ token: 'second', metadata: { ...metadata, label: 'Lab via bastion' } }));
  assert.deepEqual(uniqueHosts([{ token: 'first', metadata }, { token: 'second', metadata }]).map(({ token }) => token), ['second']);
});
