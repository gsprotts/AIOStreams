# Managed WireGuard gateway

Optional provider for the native AIOStreams apps. Run it on a Linux host that
already has WireGuard and a dedicated interface for these peers. This is not a
system-wide client VPN and does not proxy HTTP playback.

## Deploy

1. Install WireGuard on the gateway host. Create a dedicated interface (for example
   `wg-managed`), assign the first usable address of an exclusive IPv4 subnet
   (for example `10.70.0.1/24`), and configure its private key and UDP listen port
   with `wg-quick`. Do not share that subnet/interface with manually allocated peers.
   Keep `SaveConfig` off: the allocator restores peers from its database.
2. Configure IPv4 forwarding, firewall forwarding and source NAT from that subnet
   to the Internet according to the host's firewall. Allow the chosen UDP port.
   Do not expose TCP 8787 to the public Internet. Verify client isolation and
   restrict access to other host services from the VPN subnet.
3. Copy `.env.example` to `.env`, set the values for your host, generate a secret
   with `openssl rand -hex 32` and run `chmod 600 .env`.
4. Run `docker compose up -d --build`. The gateway uses the host's network
   namespace and only needs NET_ADMIN. It does not need a privileged container.
   Keep its named database volume backed up.
5. In the AIOStreams admin dashboard under Settings → Media server → Managed
   WireGuard, select Gateway and enable it. Enter the gateway base URL and the
   shared secret. Use HTTPS for a remote gateway, or enable HTTP only across a
   trusted private link. The default loopback bind works for an AIOStreams process
   on the same network namespace; for a remote AIOStreams server bind to the
   private tunnel address and restrict source addresses in the firewall.

The native app must connect to AIOStreams over HTTPS for managed provisioning.

The gateway endpoint is `POST /v1/peers`, with bearer authentication and a JSON
body containing `owner`, `device` (opaque 64-character lowercase hex IDs), and
`publicKey` (base64 WireGuard public key). It returns `address` (IPv4 /32),
`publicKey` (gateway public key), `endpoint`, and `dns` (IPv4). It must be
idempotent for the same device/key, reject mismatches, enforce quotas, and never
return private keys. This contract can also be implemented by another provider's
adapter; no specific commercial provider API is assumed.

## Operations

```sh
docker compose exec wireguard-provisioner python /app/gateway.py list
docker compose exec wireguard-provisioner python /app/gateway.py revoke DEVICE_ID
docker compose exec wireguard-provisioner python /app/gateway.py reconcile
```

Revocation is permanent for that device identity and removes its peer. A fresh
device identity can enroll with a new key. Revoked addresses remain reserved;
do not reuse the pool across unrelated deployments. Reconcile after restarting
the WireGuard interface (or restart the provisioning container). Do not delete
the database while registered peers remain active.

## Pre-generated configurations instead

The Static provider reads a JSON manifest mapping the device ID shown by the
app's managed VPN status to its complete WireGuard configuration string. Each
device must have its own peer and private key. The app requests it only over
HTTPS. Keep the manifest readable only by the AIOStreams service, mount it
read-only, and never commit it or put it in an image. Use a dedicated config
file for each device and create the manifest with a local JSON tool. Remove
the entry and revoke the peer at the VPN provider to withdraw access.

## Validation

```sh
python -m unittest discover -s tools/managed-wireguard -p 'test_*.py' -v
```

The unit tests mock the kernel `wg` command. The optional Linux integration
test uses a temporary network namespace and real WireGuard interfaces; run
`sudo env WG_INTEGRATION=1 python -m unittest discover -s tools/managed-wireguard -p 'test_*.py' -v`
on a host with WireGuard and iproute2. Test the actual app's public egress,
downloads, DNS, network changes and tunnel loss before relying on it.

## Native engine dependency

The Android and desktop Cargo manifests and lockfiles pin the same immutable
revision of [the engine fork](https://github.com/gsprotts/engine/tree/feat/managed-wireguard-routing).
Its host crate handles route transitions and managed download affinity. No local
engine source override is required. CI tests the exact pinned engine revision
in a Linux network namespace before publishing the Linux build artifact.
The server-side engine in the AIOStreams Docker image remains on its original
upstream release because these changes affect only the embedded native host.
