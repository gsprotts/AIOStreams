import { createHash } from 'node:crypto';
import { Router } from 'express';
import { readToken } from '@aiostreams/core';
import { jf } from './context.js';

const router: Router = Router();
const enabled = () => process.env.MANAGED_WIREGUARD_ENABLED === 'true';
const hash = (...parts: string[]) =>
  createHash('sha256').update(JSON.stringify(parts)).digest('hex');

function validKey(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value))
    return false;
  const bytes = Buffer.from(value, 'base64');
  return bytes.length === 32 && bytes.some((v) => v !== 0) &&
    bytes.toString('base64') === value;
}

router.get('/AIOStreams/ManagedWireGuard', jf((_req, res, ctx) => {
  if (ctx.apiKey) {
    res.status(403).json({ Message: 'A device session is required' });
    return;
  }
  res.json({ enabled: enabled() });
}));

router.post('/AIOStreams/ManagedWireGuard', jf(async (req, res, ctx) => {
  if (!enabled()) {
    res.status(403).json({ Message: 'Managed WireGuard is disabled' });
    return;
  }
  const token = readToken(ctx.token);
  const device = ctx.client.deviceId;
  if (ctx.apiKey || !token?.d || token.d !== device ||
      !device || device === 'unknown' || device.length > 256) {
    res.status(403).json({ Message: 'A matching device session is required' });
    return;
  }
  const publicKey: unknown = req.body?.publicKey;
  if (!validKey(publicKey)) {
    res.status(400).json({ Message: 'Invalid WireGuard public key' });
    return;
  }
  try {
    const url = new URL(process.env.MANAGED_WIREGUARD_URL ?? '');
    const secret = process.env.MANAGED_WIREGUARD_SECRET ?? '';
    // This is operator-controlled, never taken from a user or a request.
    if (!['http:', 'https:'].includes(url.protocol) || url.username ||
        url.password || url.search || url.hash || secret.length < 32)
      throw new Error('Invalid gateway settings');
    const owner = hash(ctx.uuid, ctx.userId);
    const response = await fetch(new URL('/v1/peers', url), {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + secret },
      body: JSON.stringify({ owner, device: hash(owner, device), publicKey }),
    });
    if (!response.ok) {
      res.status(response.status === 403 ? 403 : 503).json({
        Message: 'WireGuard provisioning unavailable or denied',
      });
      return;
    }
    const data = await response.json() as Record<string, unknown>;
    if (!validKey(data.publicKey) || typeof data.address !== 'string' ||
        !/^\d{1,3}(?:\.\d{1,3}){3}\/32$/.test(data.address) ||
        typeof data.endpoint !== 'string' ||
        !/^(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}$/.test(data.endpoint) ||
        typeof data.dns !== 'string' || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(data.dns))
      throw new Error('Invalid gateway response');
    res.json({ publicKey: data.publicKey, address: data.address,
      endpoint: data.endpoint, dns: data.dns });
  } catch {
    // Do not expose gateway credentials or response bodies in errors.
    res.status(503).json({ Message: 'WireGuard provisioning unavailable' });
  }
}));

export default router;
