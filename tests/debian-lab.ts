import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createConnection, createServer } from 'node:net';
import type { AddressInfo, Socket } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import type { PluginContext } from '@netcatty/plugin-sdk';
import { inspectHost } from '../src/adapters';
import { draftOf, emptyDraft, table } from '../src/rules';
import { Ssh } from '../src/ssh';
import { planChange, transaction } from '../src/transaction';

const exec = promisify(execFile);
const [key, knownHosts, inputPort, ...flags] = process.argv.slice(2);
const port = Number(inputPort);
assert.ok(key && knownHosts && Number.isInteger(port) && port > 1024 && port <= 65535,
  'Usage: node --import tsx tests/debian-lab.ts KEY KNOWN_HOSTS PORT [--watchdog] [--reboot]');

let endpoint = port;
const command = (script: string, destination = endpoint) => exec('ssh', ['-p', String(destination), '-i', key, '-o', 'BatchMode=yes',
  '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + knownHosts,
  '-o', 'HostKeyAlias=[127.0.0.1]:' + port,
  'fwman@127.0.0.1', script], { maxBuffer: 2 * 1024 * 1024, timeout: 25_000 });

const vault: Pick<PluginContext['vault'], 'execHostCommand' | 'probeHost'> = {
  async execHostCommand({ command: script }) {
    try {
      const { stdout, stderr } = await command(script);
      return { stdout, stderr, exitCode: 0, truncated: false, durationMs: 0 };
    } catch (error) {
      const result = error as { stdout?: string; stderr?: string; code?: number };
      return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', exitCode: result.code ?? null, truncated: false, durationMs: 0 };
    }
  },
  async probeHost() {
    const bannerVerified = await new Promise<boolean>((resolve) => {
      const socket = createConnection({ port: endpoint, host: '127.0.0.1' });
      const finish = (verified: boolean) => { socket.destroy(); resolve(verified); };
      socket.setTimeout(4000);
      socket.on('error', () => finish(false));
      socket.on('timeout', () => finish(false));
      socket.on('close', () => finish(false));
      socket.once('data', (data) => finish(data.toString('utf8').startsWith('SSH-')));
    });
    return { checkedAt: Date.now(), port, protocol: 'ssh', reachable: bannerVerified, bannerVerified };
  },
};
const ssh = new Ssh(vault, 'lab');
const read = () => inspectHost(ssh);
const current = (snapshot: Awaited<ReturnType<typeof read>>) => snapshot.firewalls.find(({ backend }) => backend === 'nftables')?.managed;
const fixture = 'sudo nft list table inet fwman_lab_fixture';
const savedBytes = async () => (await command(
  'if sudo test -e /etc/fwman/nftables.conf; then sudo wc -c /etc/fwman/nftables.conf; else echo 0; fi',
)).stdout.trim().split(/\s+/)[0];

assert.equal((await command('hostname')).stdout.trim(), 'fwman-lab');
assert.match((await command('cat /etc/os-release')).stdout, /VERSION_ID="13"/);
assert.equal(await savedBytes(), '0',
  'Use a fresh lab without existing managed rules.');
await command("sudo nft -f - <<'EOF'\ntable inet fwman_lab_fixture {\n chain input { type filter hook input priority 0; policy accept; }\n chain postrouting { type nat hook postrouting priority srcnat; policy accept; }\n}\nEOF");
const foreign = (await command(fixture)).stdout;
let snapshot = await read();
assert.equal(current(snapshot)?.length, 0, JSON.stringify(snapshot.firewalls.map(({ backend, error }) => [backend, error])));
assert.ok(snapshot.listeners.some(({ port, process, user }) => port === '22' && process === 'sshd' && user !== '—'));
await assert.rejects(planChange(snapshot, { kind: 'add', draft: { ...emptyDraft, action: 'drop', ports: '22' } }), /SSH/);
await assert.rejects(planChange(snapshot, { kind: 'add', draft: { ...emptyDraft, direction: 'forward', action: 'drop' } }), /NAT/);
console.log('PASS detection, listening socket ownership, SSH and NAT preflight');

const first = await planChange(snapshot, { kind: 'add', draft: {
  ...emptyDraft, source: '2001:db8::/32', ports: '443, 8000-8005', comment: "FWMan's IPv6 test",
} });
await transaction.check(ssh, first);
await transaction.apply(ssh, first);
assert.equal(await savedBytes(), '0');
snapshot = await read();
assert.equal(current(snapshot)?.[0].comment, first.after[0].comment, JSON.stringify(snapshot.firewalls.map(({ backend, error }) => [backend, error])));
assert.deepEqual(current(snapshot)?.[0].ports, [[443, 443], [8000, 8005]]);
await transaction.confirm(ssh, first.id);
assert.equal((await command(fixture)).stdout, foreign);
console.log('PASS add, check, apply, IPv6/port round trip, confirm, foreign chain preservation');

const original = current(await read())![0];
const edit = await planChange(await read(), { kind: 'edit', original, draft: {
  ...draftOf(original), protocol: 'icmp', ports: '', source: '', action: 'reject',
} });
await transaction.check(ssh, edit);
await transaction.apply(ssh, edit);
snapshot = await read();
assert.equal(current(snapshot)?.[0].protocol, 'icmp',
  JSON.stringify(snapshot.firewalls.find(({ backend }) => backend === 'nftables')));
assert.equal(current(snapshot)?.[0].action, 'reject');
await transaction.cancel(ssh, edit.id);
assert.deepEqual(current(await read()), [original]);
console.log('PASS edit, dual-stack ICMP and manual rollback');

if (flags.includes('--watchdog')) {
  const trial = await planChange(await read(), { kind: 'delete', rules: [original], equivalent: false });
  const sockets = new Set<Socket>();
  const relay = createServer((client) => {
    const guest = createConnection({ port, host: '127.0.0.1' });
    for (const [source, target] of [[client, guest], [guest, client]] as const) {
      sockets.add(source);
      source.on('error', () => target.destroy());
      source.on('close', () => { sockets.delete(source); target.destroy(); });
      source.pipe(target);
    }
  });
  await new Promise<void>((resolve) => relay.listen(0, '127.0.0.1', resolve));
  endpoint = (relay.address() as AddressInfo).port;
  try {
    await transaction.apply(ssh, trial);
    assert.equal(current(await read())?.length, 0);
    const connected = command('sleep 20');
    const interrupted = assert.rejects(connected);
    await delay(1250);
    relay.close();
    for (const socket of sockets) socket.destroy();
    await interrupted;
    await assert.rejects(ssh.probe());
  } finally {
    if (relay.listening) relay.close();
    for (const socket of sockets) socket.destroy();
    endpoint = port;
  }
  for (let count = 0; count < 42; count++) {
    await delay(5000);
    const status = await command('sudo journalctl --no-pager -u fwman-' + trial.id + '.service', port);
    if (status.stdout.includes('ROLLED_BACK')) break;
  }
  assert.deepEqual(current(await read()), [original]);
  const journal = await command('sudo journalctl --no-pager -u fwman-' + trial.id + '.service');
  assert.match(journal.stdout, /ROLLED_BACK/);
  assert.equal((await command(fixture)).stdout, foreign);
  console.log('PASS independent timed rollback during real SSH outage');
}

if (flags.includes('--reboot')) {
  const oldBoot = (await command('cat /proc/sys/kernel/random/boot_id')).stdout;
  await command('sudo systemctl reboot').catch(() => undefined);
  let rebooted = false;
  for (let count = 0; count < 42; count++) {
    await delay(2500);
    const boot = await command('cat /proc/sys/kernel/random/boot_id').catch(() => undefined);
    if (boot?.stdout && boot.stdout !== oldBoot) { rebooted = true; break; }
  }
  assert.ok(rebooted);
  assert.deepEqual(current(await read()), [original]);
  console.log('PASS rules reload after reboot');
}

const deletion = await planChange(await read(), { kind: 'delete', rules: [original], equivalent: true });
await transaction.check(ssh, deletion);
await transaction.apply(ssh, deletion);
await transaction.confirm(ssh, deletion.id);
assert.deepEqual(current(await read()), []);
assert.equal((await command('sudo nft list tables')).stdout.split(/\r?\n/).includes('table inet ' + table), false);
const recovery = await planChange(await read(), { kind: 'restore', rules: [original] });
await transaction.check(ssh, recovery);
await transaction.apply(ssh, recovery);
await transaction.confirm(ssh, recovery.id);
assert.deepEqual(current(await read()), [original]);
const cleanup = await planChange(await read(), { kind: 'delete', rules: [original], equivalent: false });
await transaction.apply(ssh, cleanup);
await transaction.confirm(ssh, cleanup.id);
console.log('PASS delete and managed backup restore');
