/* eslint-disable lingui/no-unlocalized-strings -- WireGuard protocol fields and internal errors, not UI text. */
import React from 'react';
import type { JellyfinClient } from '@/lib/jellyfin/client';
import { storage } from '@/lib/storage';
import { appBridge } from './bridge';

type State =
  | { kind: 'checking' | 'manual' }
  | { kind: 'blocked'; device?: string }
  | { kind: 'ready'; config: string; device: string };

let state: State = { kind: 'checking' };
const listeners = new Set<() => void>();
export function managedWireGuard() {
  return state;
}
export function onManagedWireGuardChange(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
export function useManagedWireGuard() {
  return React.useSyncExternalStore(onManagedWireGuardChange, managedWireGuard);
}
function publish(next: State) {
  if (
    state.kind === next.kind &&
    (state.kind !== 'ready' ||
      (next.kind === 'ready' &&
        state.config === next.config &&
        state.device === next.device)) &&
    (state.kind !== 'blocked' ||
      (next.kind === 'blocked' && state.device === next.device))
  )
    return;
  state = next;
  listeners.forEach((listener) => listener());
}

/** Empty is not a VPN to the native host. An invalid nonempty file fails closed. */
export const BLOCKED_WIREGUARD = '[Interface]';

export function effectiveTorrent(manual: boolean, current = state) {
  return !appBridge()
    ? manual
    : current.kind === 'ready' || (current.kind === 'manual' && manual);
}
export function effectiveUsenet(manual: boolean, current = state) {
  return !appBridge()
    ? manual
    : manual && (current.kind === 'ready' || current.kind === 'manual');
}

type Keys = { privateKey: string; publicKey: string };
const keyPattern = /^[A-Za-z0-9+/]{43}=$/;
const pending = new Map<string, Promise<Keys>>();
function base64(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes));
}
function deviceKeys(id: string): Promise<Keys> {
  const saved = storage.get<Keys>(id);
  if (
    saved &&
    keyPattern.test(saved.privateKey) &&
    keyPattern.test(saved.publicKey)
  )
    return Promise.resolve(saved);
  const existing = pending.get(id);
  if (existing) return existing;
  const creation = (async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'X25519' }, true, [
      'deriveBits',
    ])) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
    if (!jwk.d) throw new Error('X25519 private key unavailable');
    const raw = Uint8Array.from(
      atob(jwk.d.replace(/-/g, '+').replace(/_/g, '/') + '='),
      (c) => c.charCodeAt(0)
    );
    const publicRaw = new Uint8Array(
      await crypto.subtle.exportKey('raw', pair.publicKey)
    );
    if (raw.length !== 32 || publicRaw.length !== 32)
      throw new Error('Invalid key length');
    const keys = { privateKey: base64(raw), publicKey: base64(publicRaw) };
    storage.set(id, keys);
    if (storage.get<Keys>(id)?.publicKey !== keys.publicKey)
      throw new Error('Cannot persist device keys');
    return keys;
  })();
  pending.set(id, creation);
  void creation.finally(() => pending.delete(id)).catch(() => undefined);
  return creation;
}

type Peer = {
  address: string;
  publicKey: string;
  endpoint: string;
  dns: string;
};
function configFor(keys: Keys, peer: Peer) {
  if (
    !keyPattern.test(peer.publicKey) ||
    !/^\d{1,3}(?:\.\d{1,3}){3}\/32$/.test(peer.address) ||
    !/^(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}$/.test(peer.endpoint) ||
    !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(peer.dns)
  )
    throw new Error('Invalid peer configuration');
  return [
    '[Interface]',
    'PrivateKey = ' + keys.privateKey,
    'Address = ' + peer.address,
    'DNS = ' + peer.dns,
    '',
    '[Peer]',
    'PublicKey = ' + peer.publicKey,
    'Endpoint = ' + peer.endpoint,
    'AllowedIPs = 0.0.0.0/0',
    'PersistentKeepalive = 25',
    '',
  ].join('\n');
}

/** Provision once per authenticated device and periodically revalidate its peer. */
export function manageWireGuard(
  client: JellyfinClient,
  userId: string,
  advertised?: boolean,
  serverId?: string
) {
  if (!appBridge()?.torrents && !appBridge()?.usenet) return () => {};
  const key =
    'aiostreams-managed-wg:' +
    JSON.stringify([serverId || client.base, userId, client.deviceId]);
  const previous =
    'aiostreams-managed-wg:' +
    JSON.stringify([client.base, userId, client.deviceId]);
  if (previous !== key && !storage.get<Keys>(key)) {
    const saved = storage.get<Keys>(previous);
    if (saved) storage.set(key, saved);
    if (storage.get<boolean>(previous + ':required'))
      storage.set(key + ':required', true);
  }
  const marker = key + ':required';
  let live = true;
  let device: string | undefined;
  if (advertised) storage.set(marker, true);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let controller: AbortController | undefined;
  publish({ kind: 'checking' });
  const refresh = async () => {
    controller = new AbortController();
    const signal = controller.signal;
    const timeout = setTimeout(() => controller?.abort(), 20000);
    try {
      const policy = await client.get<{
        enabled: boolean;
        provider?: 'gateway' | 'static';
        device?: string;
      }>('/AIOStreams/ManagedWireGuard', undefined, signal);
      if (!live) return;
      device = policy.device;
      if (policy.enabled === false) {
        storage.remove(marker);
        publish({ kind: 'manual' });
      } else if (policy.enabled === true) {
        storage.set(marker, true);
        if (!device || !/^[a-f0-9]{64}$/.test(device))
          throw new Error('Invalid device identity');
        if (!client.base.startsWith('https://'))
          throw new Error('HTTPS required');
        if (policy.provider === 'static') {
          const result = await client.request<{
            kind: 'static';
            config: string;
          }>('POST', '/AIOStreams/ManagedWireGuard', { body: {}, signal });
          if (
            result.kind !== 'static' ||
            typeof result.config !== 'string' ||
            !result.config.trim()
          )
            throw new Error('Invalid static configuration');
          if (live) publish({ kind: 'ready', config: result.config, device });
        } else {
          const keys = await deviceKeys(key);
          if (!live || signal.aborted) return;
          const peer = await client.request<Peer>(
            'POST',
            '/AIOStreams/ManagedWireGuard',
            { body: { publicKey: keys.publicKey }, signal }
          );
          if (live)
            publish({ kind: 'ready', config: configFor(keys, peer), device });
        }
      } else {
        throw new Error('Unknown managed WireGuard policy');
      }
    } catch (error) {
      if (!live) return;
      // A genuinely older server lacks the endpoint. Never downgrade a device
      // that has already seen a managed policy to direct traffic on a 404.
      const status = (error as { status?: number })?.status;
      if (
        status === 404 &&
        !advertised &&
        !storage.get<boolean>(marker) &&
        state.kind !== 'ready'
      )
        publish({ kind: 'manual' });
      else publish({ kind: 'blocked', device });
    } finally {
      clearTimeout(timeout);
      if (live)
        timer = setTimeout(
          refresh,
          state.kind === 'blocked' || state.kind === 'checking' ? 15000 : 300000
        );
    }
  };
  void refresh();
  return () => {
    live = false;
    controller?.abort();
    clearTimeout(timer);
    publish({ kind: 'checking' });
  };
}
