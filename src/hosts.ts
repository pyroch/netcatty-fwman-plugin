import type { PluginContext } from '@netcatty/plugin-sdk';
import type { Host } from './types';

// Vault exposes a new token per pick and does not expose a persistent host ID.
export function hostIdentity({ metadata }: Host) {
  return JSON.stringify([metadata.protocol, metadata.hostname.toLowerCase(), metadata.port ?? 22,
    metadata.username, metadata.group, metadata.label]);
}

export function uniqueHosts(hosts: Host[]) {
  // A new selection replaces any older binding for that Vault entry.
  return [...new Map(hosts.map((host) => [hostIdentity(host), host])).values()];
}

export async function resolveHosts(vault: Pick<PluginContext['vault'], 'resolveHostBindings'>, tokens: string[]) {
  const found: Host[] = [];
  let missing = 0;
  for (let offset = 0; offset < tokens.length; offset += 32) {
    const resolved = await vault.resolveHostBindings({ hostBindingTokens: tokens.slice(offset, offset + 32) });
    for (const host of resolved.hosts) {
      if (host.status === 'available' && host.metadata) found.push({ token: host.hostBindingToken, metadata: host.metadata });
      else missing++;
    }
  }
  return { hosts: uniqueHosts(found), missing };
}
