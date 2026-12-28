import assert from 'node:assert/strict';
import test from 'node:test';
import { build } from 'esbuild';
import type { HostDrawnViewEvent, HostUiUpdateV2, SemanticNode } from '@netcatty/plugin-contract';
import type { NetcattyPlugin, PluginContext } from '@netcatty/plugin-sdk';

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
    assert.equal((layoutOf(filter) as { width: number }).width, 190);
    assert.equal((layoutOf(find('Button', 'Test server')) as { alignSelf: string }).alignSelf, 'start');
    send({ type: 'input', nodeId: filter, value: 'absent' });
    assert.ok([...nodes.values()].some((node) => node.kind === 'text' && node.text === 'No servers found.'));
    send({ type: 'input', nodeId: filter, value: '' });
    send({ type: 'change', nodeId: find('Checkbox', 'Select Test server'), checked: true });
    click('Add to selected servers');
    click('Create rule');
    send({ type: 'change', nodeId: find('Select', 'Protocol'), value: 'tcp' });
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
