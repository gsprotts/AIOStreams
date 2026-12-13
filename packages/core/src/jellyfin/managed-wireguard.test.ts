import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  gatewayWireGuardProvider,
  managedWireGuardPolicy,
  staticWireGuardKey,
  staticWireGuardProvider,
  wireGuardIdentity,
  type WireGuardIdentity,
} from './managed-wireguard.js';

const key = (n: number) => Buffer.alloc(32, n).toString('base64');
const identity: WireGuardIdentity = {
  uuid: 'config-a',
  userId: 'user-a',
  deviceId: 'device-a',
};
const settings = {
  enabled: true,
  provider: 'gateway' as const,
  url: 'https://gateway.example',
  secret: 's'.repeat(32),
  allowInsecureGateway: false,
  staticManifest: '',
  users: [] as string[],
};
const peer = {
  publicKey: key(2),
  address: '10.70.0.2/32',
  endpoint: 'vpn.example:51820',
  dns: '1.1.1.1',
};
const conf = (privateKey: string) =>
  [
    '[Interface]',
    'PrivateKey = ' + privateKey,
    'Address = 10.70.0.2/32',
    'DNS = 1.1.1.1',
    '[Peer]',
    'PublicKey = ' + key(2),
    'Endpoint = vpn.example:51820',
    'AllowedIPs = 0.0.0.0/0',
  ].join('\n');

test('policy is disabled by default and can select user IDs', () => {
  assert.equal(
    managedWireGuardPolicy(identity.userId, { ...settings, enabled: false }),
    null
  );
  assert.equal(managedWireGuardPolicy(identity.userId, settings), 'gateway');
  assert.equal(
    managedWireGuardPolicy(identity.userId, { ...settings, users: ['other'] }),
    null
  );
});
test('device identities are stable and scoped to user and configuration', () => {
  assert.deepEqual(wireGuardIdentity(identity), wireGuardIdentity(identity));
  for (const changed of [{ deviceId: 'b' }, { userId: 'b' }, { uuid: 'b' }])
    assert.notEqual(
      wireGuardIdentity(identity).device,
      wireGuardIdentity({ ...identity, ...changed }).device
    );
});
test('gateway forwards public key and opaque identity, validates response', async () => {
  const provider = gatewayWireGuardProvider(settings, async (url, init) => {
    assert.equal(String(url), 'https://gateway.example/v1/peers');
    assert.deepEqual(JSON.parse(String(init?.body)), {
      ...wireGuardIdentity(identity),
      publicKey: key(1),
    });
    assert.equal(
      new Headers(init?.headers).get('Authorization'),
      'Bearer ' + settings.secret
    );
    return Response.json(peer);
  });
  assert.deepEqual(await provider.provision(identity, key(1)), {
    kind: 'gateway',
    ...peer,
  });
  await assert.rejects(provider.provision(identity, 'invalid'), {
    status: 400,
  });
  const invalid = gatewayWireGuardProvider(settings, async () =>
    Response.json({ ...peer, dns: '999.0.0.1' })
  );
  await assert.rejects(invalid.provision(identity, key(1)), { status: 503 });
  const denied = gatewayWireGuardProvider(
    settings,
    async () => new Response(null, { status: 403 })
  );
  await assert.rejects(denied.provision(identity, key(1)), { status: 403 });
  const insecure = gatewayWireGuardProvider(
    { ...settings, url: 'http://gateway.example' },
    async () => {
      assert.fail('insecure gateway must not be called');
    }
  );
  await assert.rejects(insecure.provision(identity, key(1)), { status: 503 });
});
test('static manifest is scoped to exact device, rejects shared keys and partial routes', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'aiostreams-wg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'manifest.json');
  const provider = staticWireGuardProvider({
    ...settings,
    staticManifest: path,
  });
  const other = { ...identity, deviceId: 'other' };
  const first = wireGuardIdentity(identity).device;
  const second = wireGuardIdentity(other).device;
  await writeFile(path, JSON.stringify({ [first]: conf(key(1)) }));
  assert.deepEqual(await provider.provision(identity), {
    kind: 'static',
    config: conf(key(1)),
  });
  await assert.rejects(provider.provision(other), { status: 403 });
  await writeFile(
    path,
    JSON.stringify({ [first]: conf(key(1)), [second]: conf(key(1)) })
  );
  await assert.rejects(provider.provision(identity), { status: 503 });
  assert.throws(() =>
    staticWireGuardKey(conf(key(1)).replace('0.0.0.0/0', '10.0.0.0/8'))
  );
  assert.throws(() => staticWireGuardKey(conf(key(1)) + '\nPostUp = unsafe'));
});
