import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { z } from 'zod';
import { config } from '../config/index.js';

type Settings = typeof config.jellyfin.managedWireGuard;
export type WireGuardIdentity = {
  uuid: string;
  userId: string;
  deviceId: string;
};
const hash = (...parts: string[]) =>
  createHash('sha256').update(JSON.stringify(parts)).digest('hex');

export function wireGuardIdentity(identity: WireGuardIdentity) {
  const owner = hash(identity.uuid, identity.userId);
  return { owner, device: hash(owner, identity.deviceId) };
}

export function managedWireGuardPolicy(
  userId: string,
  settings: Settings = config.jellyfin.managedWireGuard
) {
  return settings.enabled &&
    (!settings.users.length || settings.users.includes(userId))
    ? settings.provider
    : null;
}

export function validWireGuardKey(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value))
    return false;
  const bytes = Buffer.from(value, 'base64');
  return (
    bytes.length === 32 &&
    bytes.some((v) => v !== 0) &&
    bytes.toString('base64') === value
  );
}

const endpoint = z.string().refine((v) => {
  const match = /^(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})$/.exec(v);
  return !!match && Number(match[1]) > 0 && Number(match[1]) <= 65535;
});
const peerSchema = z.object({
  publicKey: z.string().refine(validWireGuardKey),
  address: z
    .string()
    .refine((v) => v.endsWith('/32') && isIP(v.slice(0, -3)) === 4),
  endpoint,
  dns: z.string().refine((v) => isIP(v) === 4),
});
export type WireGuardPeer = z.infer<typeof peerSchema>;
export type WireGuardProvision =
  ({ kind: 'gateway' } & WireGuardPeer) | { kind: 'static'; config: string };

export class WireGuardProvisionError extends Error {
  constructor(
    readonly status: 400 | 403 | 503,
    message: string
  ) {
    super(message);
  }
}
const unavailable = () =>
  new WireGuardProvisionError(503, 'WireGuard provisioning unavailable');
const denied = () =>
  new WireGuardProvisionError(403, 'WireGuard device not authorised');

export interface WireGuardProvider {
  provision(
    identity: WireGuardIdentity,
    publicKey?: unknown
  ): Promise<WireGuardProvision>;
}

/** A gateway can be self-hosted or an adapter for another provider. */
export function gatewayWireGuardProvider(
  settings: Settings,
  request = fetch
): WireGuardProvider {
  return {
    async provision(identity, publicKey) {
      if (!validWireGuardKey(publicKey))
        throw new WireGuardProvisionError(400, 'Invalid WireGuard public key');
      try {
        const url = new URL(settings.url ?? '');
        if (
          (url.protocol !== 'https:' &&
            !(url.protocol === 'http:' && settings.allowInsecureGateway)) ||
          url.username ||
          url.password ||
          url.search ||
          url.hash ||
          settings.secret.length < 32
        )
          throw unavailable();
        const response = await request(new URL('/v1/peers', url), {
          method: 'POST',
          redirect: 'error',
          signal: AbortSignal.timeout(12000),
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer ' + settings.secret,
          },
          body: JSON.stringify({ ...wireGuardIdentity(identity), publicKey }),
        });
        if (response.status === 403) throw denied();
        if (!response.ok) throw unavailable();
        const text = await response.text();
        if (text.length > 8192) throw unavailable();
        return { kind: 'gateway', ...peerSchema.parse(JSON.parse(text)) };
      } catch (error) {
        if (error instanceof WireGuardProvisionError) throw error;
        throw unavailable();
      }
    },
  };
}

/** Only the fields the native WireGuard engine needs. Never execute wg-quick hooks. */
export function staticWireGuardKey(text: string): string {
  if (text.length > 16384) throw unavailable();
  const sections = new Map<string, Map<string, string>>();
  let section: Map<string, string> | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.split('#', 1)[0].trim();
    if (!line) continue;
    if (line === '[Interface]' || line === '[Peer]') {
      if (sections.has(line)) throw unavailable();
      section = new Map();
      sections.set(line, section);
      continue;
    }
    const match = /^(\w+)\s*=\s*(.+)$/.exec(line);
    if (!section || !match || section.has(match[1])) throw unavailable();
    section.set(match[1], match[2]);
  }
  const own = sections.get('[Interface]');
  const peer = sections.get('[Peer]');
  if (
    !own ||
    !peer ||
    [...own.keys()].some(
      (k) => !['PrivateKey', 'Address', 'DNS', 'MTU'].includes(k)
    ) ||
    [...peer.keys()].some(
      (k) =>
        ![
          'PublicKey',
          'PresharedKey',
          'Endpoint',
          'AllowedIPs',
          'PersistentKeepalive',
        ].includes(k)
    )
  )
    throw unavailable();
  const key = own.get('PrivateKey');
  const peerKey = peer.get('PublicKey');
  const addresses =
    own
      .get('Address')
      ?.split(',')
      .map((v) => v.trim()) ?? [];
  const routes =
    peer
      .get('AllowedIPs')
      ?.split(',')
      .map((v) => v.trim()) ?? [];
  if (
    !validWireGuardKey(key) ||
    !validWireGuardKey(peerKey) ||
    (peer.has('PresharedKey') &&
      !validWireGuardKey(peer.get('PresharedKey'))) ||
    !endpoint.safeParse(peer.get('Endpoint')).success ||
    !addresses.some(
      (v) =>
        /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(v) &&
        isIP(v.split('/')[0]) === 4 &&
        Number(v.split('/')[1]) <= 32
    ) ||
    !routes.includes('0.0.0.0/0') ||
    !own
      .get('DNS')
      ?.split(',')
      .some((v) => isIP(v.trim()) === 4)
  )
    throw unavailable();
  return key;
}

export function staticWireGuardProvider(settings: Settings): WireGuardProvider {
  return {
    async provision(identity) {
      try {
        if (!settings.staticManifest) throw unavailable();
        const raw = await readFile(settings.staticManifest, 'utf8');
        if (raw.length > 4 * 1024 * 1024) throw unavailable();
        const entries = z
          .record(z.string().regex(/^[a-f0-9]{64}$/), z.string())
          .parse(JSON.parse(raw));
        // A private key must never be handed out to more than one device.
        const seen = new Set<string>();
        for (const value of Object.values(entries)) {
          const key = staticWireGuardKey(value);
          if (seen.has(key)) throw unavailable();
          seen.add(key);
        }
        const selected = entries[wireGuardIdentity(identity).device];
        if (!selected) throw denied();
        return { kind: 'static', config: selected };
      } catch (error) {
        if (error instanceof WireGuardProvisionError) throw error;
        throw unavailable();
      }
    },
  };
}

export async function provisionWireGuard(
  identity: WireGuardIdentity,
  publicKey?: unknown
) {
  const settings = config.jellyfin.managedWireGuard;
  const provider = managedWireGuardPolicy(identity.userId, settings);
  if (!provider) throw denied();
  return (
    provider === 'gateway'
      ? gatewayWireGuardProvider(settings)
      : staticWireGuardProvider(settings)
  ).provision(identity, publicKey);
}
