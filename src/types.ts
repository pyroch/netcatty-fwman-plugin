import type { VaultHostMetadata } from '@netcatty/plugin-contract';

export const directions = ['input', 'output', 'forward'] as const;
export const actions = ['accept', 'drop', 'reject'] as const;
export const protocols = ['any', 'tcp', 'udp', 'icmp'] as const;
export type Direction = typeof directions[number];
export type Action = typeof actions[number];
export type Protocol = typeof protocols[number];
export type Backend = 'nftables' | 'ufw' | 'firewalld' | 'iptables';
export type PortRange = [number, number];
export type DockerBindings = { ipv4: string[]; ipv6: string[] };
export type DockerPort = { protocol: 'tcp' | 'udp'; port: number; addresses: string[] };

export type Rule = {
  id: string;
  direction: Direction;
  action: Action;
  protocol: Protocol;
  ports: PortRange[];
  source: string;
  destination: string;
  input: string;
  output: string;
  comment: string;
  docker?: DockerBindings & { allowedSources?: string[] };
};

export type Draft = Omit<Rule, 'id' | 'ports' | 'docker'> & { ports: string; position: string };
export type RuleRow = {
  id: string;
  chain: string;
  protocol: string;
  port: string;
  address: string;
  action: string;
  expression: string;
  managed?: Rule;
};

export type Policy = { chain: string; hook: string; policy: string; priority?: number };
export type Firewall = {
  backend: Backend;
  status: 'active' | 'inactive' | 'unknown';
  rules: RuleRow[];
  policies: Policy[];
  raw: string;
  fingerprint?: string;
  partialRules?: boolean;
  partialRaw?: boolean;
  rawError?: string;
  error?: string;
  managed?: Rule[];
  iptablesActivity?: 'nft-only' | 'legacy-or-unknown';
};

export type Listener = {
  protocol: string;
  address: string;
  port: string;
  process: string;
  pid: string;
  user: string;
};
export type Host = { token: string; metadata: VaultHostMetadata };
export type SnapshotIssue = { message: string; tone: 'warning' | 'error' };
export type Snapshot = {
  os: string;
  ssh: { peer: string; local: string; port: number };
  interfaces: string[];
  addresses: string[];
  listeners: Listener[];
  detailsPending?: boolean;
  firewalls: Firewall[];
  fwmanServiceInstalled?: boolean;
  docker?: { ports: DockerPort[]; fingerprint: string };
  dockerError?: string;
  issues: SnapshotIssue[];
  at: number;
};

export type Backup = { id: string; at: number; host: string; rules: Rule[]; raw: string };
export type EventRecord = { at: number; host: string; message: string };
