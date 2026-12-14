import { Router } from 'express';
import {
  managedWireGuardPolicy,
  provisionWireGuard,
  readToken,
  wireGuardIdentity,
  WireGuardProvisionError,
} from '@aiostreams/core';
import { jf, type JellyfinRequestContext } from './context.js';

const router: Router = Router();
function identity(ctx: JellyfinRequestContext) {
  const token = readToken(ctx.token);
  const deviceId = ctx.client.deviceId;
  if (
    ctx.apiKey ||
    !token?.d ||
    token.d !== deviceId ||
    !deviceId ||
    deviceId === 'unknown' ||
    deviceId.length > 256
  )
    return null;
  return { uuid: ctx.uuid, userId: ctx.userId, deviceId };
}

router.get(
  '/AIOStreams/ManagedWireGuard',
  jf((_req, res, ctx) => {
    const device = identity(ctx);
    if (!device) {
      res
        .status(403)
        .json({ Message: 'A matching device session is required' });
      return;
    }
    const provider = managedWireGuardPolicy(ctx.userId);
    res.json({
      enabled: !!provider,
      provider,
      device: wireGuardIdentity(device).device,
    });
  })
);

router.post(
  '/AIOStreams/ManagedWireGuard',
  jf(async (req, res, ctx) => {
    const device = identity(ctx);
    const provider = managedWireGuardPolicy(ctx.userId);
    if (!device || !provider) {
      res
        .status(403)
        .json({ Message: 'Managed WireGuard device not authorised' });
      return;
    }
    // Both peer parameters and static private keys must be protected in transit.
    if (!req.secure) {
      res.status(403).json({ Message: 'Managed WireGuard requires HTTPS' });
      return;
    }
    try {
      res.json(await provisionWireGuard(device, req.body?.publicKey));
    } catch (error) {
      const status =
        error instanceof WireGuardProvisionError ? error.status : 503;
      res
        .status(status)
        .json({ Message: 'WireGuard provisioning unavailable or denied' });
    }
  })
);

export default router;
