import type { PluginContext } from '@netcatty/plugin-sdk';

export function shellQuote(value: string) {
  return "'" + value.replaceAll("'", "'\"'\"'") + "'";
}

export function shellCommand(script: string, root = false) {
  const command = 'sh -c ' + shellQuote('export LC_ALL=C\n' + script);
  if (!root) return command;
  return [
    'if [ "$(id -u)" = 0 ]; then set --; else set -- sudo -n --; fi',
    'exec "$@" sh -s -- "$SSH_CONNECTION" <<\'FWMAN_SSH_SCRIPT\'',
    'export LC_ALL=C',
    script,
    'FWMAN_SSH_SCRIPT',
  ].join('\n');
}

export function errorText(error: unknown) {
  return (error instanceof Error ? error.message : String(error))
    .replace(/hb_[a-z\d_-]+/gi, '[binding]')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .slice(0, 1000);
}

type SshTaskRunner = <T>(task: () => Promise<T>) => Promise<T>;

export function createSshScheduler(limit = 12) {
  let active = 0;
  const interactiveQueue: (() => void)[] = [];
  const backgroundQueue: (() => void)[] = [];
  return async function schedule<T>(task: () => Promise<T>, background = false): Promise<T> {
    if (active < limit) active++;
    else await new Promise<void>((resolve) => (background ? backgroundQueue : interactiveQueue).push(resolve));
    try {
      return await task();
    } finally {
      const next = interactiveQueue.shift() ?? backgroundQueue.shift();
      if (next) next();
      else active--;
    }
  };
}

export class Ssh {
  constructor(private readonly vault: Pick<PluginContext['vault'], 'execHostCommand' | 'probeHost'>,
    readonly token: string, private readonly runTask: SshTaskRunner = (task) => task()) {}

  async prepareCommand(script: string, root: boolean, compress = false) {
    const limit = 8192;
    const encoder = new TextEncoder();
    const plain = shellCommand(script, root);
    if (!compress && encoder.encode(plain).length <= limit) return { command: plain, compressed: false };

    const stream = new Blob([script]).stream().pipeThrough(new CompressionStream('gzip'));
    const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
    if (bytes.length <= limit) {
      const payload = btoa(String.fromCharCode(...bytes));
      const command = shellCommand([
        'set -eu',
        'command -v gzip >/dev/null && command -v base64 >/dev/null || {',
        '  printf "%s\\n" "gzip and base64 are required for long FWMan commands" >&2',
        '  exit 1',
        '}',
        'script=$(printf %s ' + shellQuote(payload) + ' | base64 -d | gzip -dc)',
        'exec sh -c "$script" sh "$@"',
      ].join('\n'), root);
      if (encoder.encode(command).length <= limit) return { command, compressed: true };
    }
    throw new Error('Даже сжатая команда превышает лимит SSH API (8 КиБ). Уменьшите число правил или длину комментариев.');
  }

  async run(script: string, root = false, maxOutputBytes = 1_048_576, compress = false) {
    const { command } = await this.prepareCommand(script, root, compress);
    const result = await this.runTask(() => this.vault.execHostCommand({
      hostBindingToken: this.token, command, timeoutMs: 18_000, maxOutputBytes,
    }));
    if (result.truncated) throw new Error('Netcatty обрезал вывод SSH. Данные не использованы.');
    if (result.exitCode !== 0) {
      throw new Error('SSH (' + (result.exitCode ?? 'соединение прервано') + '): ' +
        errorText(result.stderr.trim() || result.stdout.trim() || 'команда завершилась без сообщения'));
    }
    return result;
  }

  async probe() {
    const result = await this.runTask(() =>
      this.vault.probeHost({ hostBindingToken: this.token, protocol: 'ssh', timeoutMs: 5000 }));
    if (!result.reachable || !result.bannerVerified) {
      throw new Error('Новое прямое SSH-подключение не подтверждено' + (result.error ? ': ' + errorText(result.error) : '.'));
    }
  }
}

export async function fleet<T, R>(items: readonly T[], task: (item: T) => Promise<R>) {
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(3, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      try {
        results[index] = { status: 'fulfilled', value: await task(items[index]) };
      } catch (reason) {
        results[index] = { status: 'rejected', reason };
      }
    }
  }));
  return results;
}
