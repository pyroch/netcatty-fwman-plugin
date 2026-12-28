import assert from 'node:assert/strict';
import test from 'node:test';
import { build } from 'esbuild';
import type { HostDrawnViewEvent, HostUiUpdateV2, JsonValue, SemanticNode } from '@netcatty/plugin-contract';
import type { NetcattyPlugin, PluginContext, PluginViews } from '@netcatty/plugin-sdk';
import { registerHostReactView } from '@netcatty/plugin-sdk/semantic-gpui';
import { createElement } from 'react';
import { RawText } from '../src/ui/parts';

test('GPUI renders the Vault workflow and accepts native filter and rule editor events', async () => {
  const { outputFiles } = await build({
    entryPoints: ['src/index.tsx'], bundle: true, write: false, format: 'esm', platform: 'browser',
    define: { 'process.env.NODE_ENV': '"production"' },
  });
  const { default: plugin }: { default: NetcattyPlugin } = await import(
    `data:text/javascript;base64,${Buffer.from(outputFiles[0].contents).toString('base64')}`
  );
  const nodes = new Map<string, SemanticNode>();
  const children = new Map<string, string[]>([['~', []]]);
  function insert(node: SemanticNode, parent: string, index: number) {
    nodes.set(node.id, node);
    children.get(parent)!.splice(index, 0, node.id);
    children.set(node.id, []);
    if ('children' in node) node.children?.forEach((child, index) => insert(child, node.id, index));
  }
  function remove(id: string) {
    for (const child of children.get(id) ?? []) remove(child);
    children.delete(id);
    nodes.delete(id);
  }
  let receive = (_message: unknown) => {};
  const subscriptions: { dispose: () => void }[] = [];
  const saved = new Map<string, unknown>();
  const hostBindingToken = 'hb_test';
  const host = { hostBindingToken, metadata: { protocol: 'ssh', hostname: 'example.test', label: 'Test server' } };
  const context = {
    subscriptions: { add: (subscription: { dispose: () => void }) => subscriptions.push(subscription) },
    environment: { locale: 'en', onDidChange: () => ({ dispose() {} }) },
    clipboard: {},
    storage: { get: async (key: string) => saved.get(key), set: async (key: string, value: unknown) => saved.set(key, value) },
    vault: {
      selectHosts: async () => ({ hosts: [host], cancelled: false }),
      execHostCommand: async () => { throw new Error('SSH intentionally unavailable in fixture'); },
    },
    views: {
      onDidReceiveMessage(id: string, listener: typeof receive) {
        assert.equal(id, 'io.github.fwman.page');
        receive = listener;
        return { dispose() {} };
      },
      postMessage(_id: string, message: HostUiUpdateV2) {
        assert.equal(message.kind, 'host-ui.v2.update');
        for (const op of message.ops) {
          if (op.op === 'insert') insert(op.node, op.parentId, op.index);
          if (op.op === 'remove') {
            const [id] = children.get(op.parentId)!.splice(op.index, 1);
            remove(id);
          }
          if (op.op === 'setText') nodes.set(op.nodeId, { id: op.nodeId, kind: 'text', text: op.text });
          if (op.op === 'replaceProps') {
            const node = nodes.get(op.nodeId);
            if (node && node.kind !== 'text') nodes.set(node.id, { ...node, props: op.props, events: op.events });
          }
        }
      },
    },
  } as unknown as PluginContext;
  const instanceId = 'fwman-test';
  const send = (event: HostDrawnViewEvent) => receive({ kind: 'host-ui.event', instanceId, event });
  const textOf = (id: string): string => {
    const node = nodes.get(id);
    return node?.kind === 'text' ? node.text : (children.get(id) ?? []).map(textOf).join('');
  };
  const find = (kind: SemanticNode['kind'], label: string) => {
    const node = [...nodes.values()].find((node) => {
      if (node.kind !== kind || node.kind === 'text') return false;
      const layout = node.props.layout as { ariaLabel?: string } | undefined;
      return layout?.ariaLabel === label || textOf(node.id) === label;
    });
    assert.ok(node, `${kind} ${label} is rendered`);
    return node.id;
  };
  const click = (label: string) => send({ type: 'click', nodeId: find('Button', label) });
  function layoutOf(id: string) {
    const node = nodes.get(id);
    assert.ok(node && node.kind !== 'text');
    return node.props.layout;
  }
  const settle = async () => {
    for (let turn = 0; turn < 3; turn++) await new Promise<void>((resolve) => setImmediate(resolve));
  };

  await plugin.activate(context);
  try {
    receive({ kind: 'host-ui.open', instanceId });
    await settle();
    click('Select from Vault');
    await settle();
    assert.deepEqual(saved.get('hosts-v1'), [hostBindingToken]);
    const filter = find('Input', 'Find servers');
    const search = layoutOf(filter) as { width: number; height: number; radiusPx: number };
    assert.equal(search.width, 190);
    assert.equal(search.height, 32);
    assert.equal(search.radiusPx, 6);
    const status = layoutOf(find('Select', 'Firewall status')) as { height: number; borderRgba: number };
    assert.equal(status.height, 32);
    assert.equal(status.borderRgba, 0x85858545);
    assert.equal((layoutOf(find('Button', 'Test server')) as { alignSelf: string }).alignSelf, 'start');
    send({ type: 'input', nodeId: filter, value: 'absent' });
    assert.ok([...nodes.values()].some((node) => node.kind === 'text' && node.text === 'No servers found.'));
    send({ type: 'input', nodeId: filter, value: '' });
    send({ type: 'change', nodeId: find('Checkbox', 'Select Test server'), checked: true });
    click('Add to selected servers');
    click('Create rule');
    send({ type: 'change', nodeId: find('Select', 'Protocol'), value: 'tcp' });
    const sources = find('Textarea', 'Allowed IPs / CIDRs');
    const sourceLayout = layoutOf(sources) as { height: number; radiusPx: number; clip: boolean };
    assert.equal(sourceLayout.height, 74);
    assert.equal(sourceLayout.radiusPx, 6);
    assert.equal(sourceLayout.clip, true);
    const sourceList = '192.0.2.10\n198.51.100.0/24\n203.0.113.24\n2001:db8::/32';
    send({ type: 'input', nodeId: sources, value: sourceList });
    const sourceField = nodes.get(sources);
    assert.equal(sourceField?.kind !== 'text' && sourceField?.props.value, sourceList);
    send({ type: 'input', nodeId: find('Input', 'Destination ports'), value: '443' });
    const ports = nodes.get(find('Input', 'Destination ports'));
    assert.equal(ports?.kind !== 'text' && ports?.props.value, '443');
    click('Cancel');
    click('Test server');
    await settle();
    const back = find('Button', '← All servers');
    assert.equal((layoutOf(back) as { alignSelf: string }).alignSelf, 'start');
  } finally {
    receive({ kind: 'host-ui.close', instanceId });
    subscriptions.forEach((subscription) => subscription.dispose());
  }
});

test('raw configuration preserves the GPUI scroll extent and resets the viewport on the next page', () => {
  const instanceId = 'raw-config';
  const updates: HostUiUpdateV2[] = [];
  let receive = (_message: JsonValue) => {};
  const views: Pick<PluginViews, 'onDidReceiveMessage' | 'postMessage'> = {
    onDidReceiveMessage(_id, listener) {
      receive = listener;
      return { dispose() {} };
    },
    postMessage(_id, message) { updates.push(message as HostUiUpdateV2); },
  };
  const text = '# example firewall configuration\n'.repeat(450) + '# end of configuration';
  const registration = registerHostReactView(views as PluginViews, 'test.raw', () => createElement(RawText, { text }));

  function inserted(kind: SemanticNode['kind'], since = 0) {
    const found: SemanticNode[] = [];
    function collect(node: SemanticNode) {
      if (node.kind === kind) found.push(node);
      if ('children' in node) node.children?.forEach(collect);
    }
    for (const update of updates.slice(since)) {
      for (const op of update.ops) if (op.op === 'insert') collect(op.node);
    }
    return found;
  }

  try {
    receive({ kind: 'host-ui.open', instanceId });
    const [viewport] = inserted('ScrollArea');
    assert.ok(viewport?.kind === 'ScrollArea');
    assert.equal(viewport.props.axis, 'both');
    const code = viewport.children?.[0];
    assert.ok(code?.kind === 'Text');
    assert.equal((code.props.layout as { flexShrink: number }).flexShrink, 0);
    assert.equal(code.children?.[0]?.kind === 'text' && code.children[0].text, text.slice(0, 14_000));

    const next = inserted('Button').find((node) => node.kind !== 'text' &&
      node.children?.some((child) => child.kind === 'text' && child.text === 'Далее'));
    assert.ok(next);
    const since = updates.length;
    receive({ kind: 'host-ui.event', instanceId, event: { type: 'click', nodeId: next.id } });
    const [nextViewport] = inserted('ScrollArea', since);
    assert.ok(nextViewport?.kind === 'ScrollArea' && nextViewport.id !== viewport.id);
    const tail = nextViewport.children?.[0];
    assert.equal(tail?.kind === 'Text' && tail.children?.[0]?.kind === 'text' && tail.children[0].text, text.slice(14_000));
  } finally {
    registration.dispose();
  }
});
