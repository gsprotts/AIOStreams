#!/usr/bin/env python3
"""Private, single-host WireGuard peer allocator. Python 3.10+, Linux, wg."""
import argparse
import base64
import binascii
import hmac
import fcntl
from contextlib import contextmanager
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ID = re.compile(r"[0-9a-f]{64}")
LOCK = threading.Lock()

def key(value):
    if not isinstance(value, str):
        raise ValueError("invalid public key")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid public key") from None
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != value:
        raise ValueError("invalid public key")
    return value

class Denied(Exception):
    pass

class Gateway:
    def __init__(self, db, interface, pool, endpoint, dns, limit=16, runner=None):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
            raise ValueError("invalid interface")
        self.db, self.interface, self.endpoint = db, interface, endpoint
        self.pool = ipaddress.IPv4Network(pool)
        if self.pool.prefixlen < 16 or self.pool.prefixlen > 29:
            raise ValueError("use an exclusive /16 to /29 IPv4 client pool")
        if not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}", endpoint):
            raise ValueError("invalid endpoint")
        if not 1 <= int(endpoint.rsplit(":", 1)[1]) <= 65535:
            raise ValueError("invalid endpoint port")
        self.dns = str(ipaddress.IPv4Address(dns))
        if not 1 <= limit <= 1024:
            raise ValueError('invalid device limit')
        self.limit = limit
        self.run = runner or self.wg
        with self.connect() as con:
            con.execute("""CREATE TABLE IF NOT EXISTS peers (
                device TEXT PRIMARY KEY, owner TEXT NOT NULL, public_key TEXT UNIQUE NOT NULL,
                address TEXT UNIQUE NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
            )""")

    def connect(self):
        return sqlite3.connect(self.db, timeout=10)

    @contextmanager
    def locked(self):
        # Serialize the HTTP service and administrative commands across processes.
        with LOCK, open(self.db + '.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def wg(self, *args):
        return subprocess.run(["wg", *args], check=True, capture_output=True,
                              text=True, timeout=10).stdout.strip()

    def reconcile(self):
        # Restore active peers after interface restart; never restore revoked peers.
        with self.locked(), self.connect() as con:
            for pub, address, revoked in con.execute("SELECT public_key,address,revoked FROM peers"):
                if revoked:
                    self.run("set", self.interface, "peer", pub, "remove")
                else:
                    self.run("set", self.interface, "peer", pub, "allowed-ips", address + "/32")

    def register(self, owner, device, public_key):
        if not isinstance(owner, str) or not ID.fullmatch(owner) or not isinstance(device, str) or not ID.fullmatch(device):
            raise ValueError("invalid identity")
        pub = key(public_key)
        with self.locked(), self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT owner,public_key,address,revoked FROM peers WHERE device=?", (device,)).fetchone()
            if row:
                if row[0] != owner or row[1] != pub or row[3]:
                    raise Denied("device revoked or key changed")
                address = row[2]
                if ipaddress.IPv4Address(address) not in self.pool:
                    raise Denied('existing peer outside configured pool')
            else:
                if con.execute("SELECT count(*) FROM peers WHERE owner=? AND revoked=0", (owner,)).fetchone()[0] >= self.limit:
                    raise Denied("device limit reached")
                if con.execute("SELECT 1 FROM peers WHERE public_key=?", (pub,)).fetchone():
                    raise Denied("public key already registered")
                used = {r[0] for r in con.execute("SELECT address FROM peers")}
                # First usable address is reserved for the gateway.
                address = next((str(ip) for ip in self.pool.hosts()
                                if ip != self.pool.network_address + 1 and str(ip) not in used), None)
                if address is None:
                    raise Denied("address pool exhausted")
                con.execute("INSERT INTO peers(device,owner,public_key,address) VALUES(?,?,?,?)",
                            (device, owner, pub, address))
            # Commit allocation before touching wg: a failed wg call can be retried,
            # and a crash cannot leave an unrecorded allocation behind.
            con.commit()
            self.run("set", self.interface, "peer", pub, "allowed-ips", address + "/32")
            server_key = key(self.run("show", self.interface, "public-key"))
            return {"address": address + "/32", "publicKey": server_key,
                    "endpoint": self.endpoint, "dns": self.dns}

    def revoke(self, device):
        with self.locked(), self.connect() as con:
            row = con.execute("SELECT public_key FROM peers WHERE device=?", (device,)).fetchone()
            if not row:
                raise ValueError("unknown device")
            con.execute("UPDATE peers SET revoked=1 WHERE device=?", (device,))
            con.commit()
            self.run("set", self.interface, "peer", row[0], "remove")

def handler(gateway, secret):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, code, value):
            payload = json.dumps(value).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            if self.path != "/v1/peers":
                return self.reply(404, {"error": "not found"})
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + secret).encode()):
                return self.reply(401, {"error": "unauthorized"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("invalid body size")
                self.connection.settimeout(10)
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("invalid request")
                result = gateway.register(data.get("owner"), data.get("device"), data.get("publicKey"))
                return self.reply(200, result)
            except Denied:
                return self.reply(403, {"error": "peer denied"})
            except (ValueError, UnicodeError):
                return self.reply(400, {"error": "invalid request"})
            except Exception:
                return self.reply(503, {"error": "provisioning unavailable"})
    return Handler

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["serve", "list", "revoke", "reconcile"])
    parser.add_argument("device", nargs="?")
    args = parser.parse_args()
    os.umask(0o077)
    gateway = Gateway(os.environ.get("WG_DATABASE", "/var/lib/aiostreams-wg/peers.sqlite"),
                      os.environ.get("WG_INTERFACE", "wg0"), os.environ["WG_POOL"],
                      os.environ["WG_ENDPOINT"], os.environ["WG_DNS"],
                      int(os.environ.get("WG_DEVICE_LIMIT", "16")))
    if args.command == "serve":
        secret = os.environ["WG_API_SECRET"]
        if len(secret) < 32:
            raise ValueError("WG_API_SECRET must contain at least 32 characters")
        gateway.reconcile()
        ThreadingHTTPServer((os.environ.get("WG_BIND", "127.0.0.1"),
                             int(os.environ.get("WG_PORT", "8787"))), handler(gateway, secret)).serve_forever()
    elif args.command == "list":
        with gateway.connect() as con:
            for row in con.execute("SELECT device,owner,address,revoked FROM peers"):
                print(*row)
    elif args.command == "revoke":
        gateway.revoke(args.device)
    else:
        gateway.reconcile()

if __name__ == "__main__":
    main()
