"""Opt-in real Linux WireGuard enrollment, tunnel and revocation smoke test."""
import base64
import os
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from gateway import Gateway

@unittest.skipUnless(os.environ.get("WG_INTEGRATION") == "1", "requires Linux network namespaces and NET_ADMIN")
class IntegrationTests(unittest.TestCase):
    def test_real_peer(self):
        suffix = uuid.uuid4().hex[:8]
        server, client = "wgs-" + suffix, "wgc-" + suffix
        def run(*args, input=None, check=True):
            return subprocess.run(args, input=input, text=True, capture_output=True, check=check, timeout=25)
        def ns(name, *args, **kwargs):
            return run("ip", "netns", "exec", name, *args, **kwargs)
        run("ip", "netns", "add", server)
        self.addCleanup(run, "ip", "netns", "delete", server, check=False)
        run("ip", "netns", "add", client)
        self.addCleanup(run, "ip", "netns", "delete", client, check=False)
        run("ip", "-n", server, "link", "add", "veth0", "type", "veth", "peer", "name", "veth1", "netns", client)
        for name, link, address in [(server, "veth0", "192.0.2.1/30"), (client, "veth1", "192.0.2.2/30")]:
            run("ip", "-n", name, "addr", "add", address, "dev", link)
            run("ip", "-n", name, "link", "set", link, "up")
            run("ip", "-n", name, "link", "set", "lo", "up")
            run("ip", "-n", name, "link", "add", "wg0", "type", "wireguard")
        with tempfile.TemporaryDirectory() as tmp:
            def keys(label):
                private = run("wg", "genkey").stdout.strip()
                path = Path(tmp) / label
                path.write_text(private)
                path.chmod(0o600)
                public = run("wg", "pubkey", input=private + "\n").stdout.strip()
                return private, str(path), public
            _, server_path, server_public = keys("server")
            private, client_path, public = keys("client")
            ns(server, "wg", "set", "wg0", "private-key", server_path, "listen-port", "51820")
            run("ip", "-n", server, "addr", "add", "10.70.0.1/24", "dev", "wg0")
            run("ip", "-n", server, "link", "set", "wg0", "up")
            gateway = Gateway(str(Path(tmp) / "peers.sqlite"), "wg0", "10.70.0.0/24",
                              "192.0.2.1:51820", "10.70.0.1",
                              runner=lambda *args: ns(server, "wg", *args).stdout.strip())
            result = gateway.register("a"*64, "b"*64, public)
            self.assertEqual(result["publicKey"], server_public)
            self.assertEqual(result["address"], "10.70.0.2/32")
            # If a compiled native route test is supplied, exercise the same
            # userspace WireGuard implementation that the apps use.
            probe = os.environ.get("WG_NATIVE_TEST")
            if probe:
                http = subprocess.Popen(["ip", "netns", "exec", server, "python3", "-u", "-c",
                    "from http.server import BaseHTTPRequestHandler,HTTPServer\n"
                    "class H(BaseHTTPRequestHandler):\n"
                    " def do_GET(self):\n"
                    "  self.send_response(200); self.end_headers(); self.wfile.write(self.client_address[0].encode())\n"
                    "HTTPServer(('0.0.0.0', 8080), H).serve_forever()"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                def stop_http():
                    http.terminate()
                    http.wait(timeout=5)
                self.addCleanup(stop_http)
                import time
                time.sleep(1)
                config = "\n".join(["[Interface]", "PrivateKey = " + private, "Address = " + result["address"],
                    "DNS = 10.70.0.1", "[Peer]", "PublicKey = " + server_public,
                    "Endpoint = 192.0.2.1:51820", "AllowedIPs = 0.0.0.0/0", "PersistentKeepalive = 25"])
                def native(expect):
                    env = dict(os.environ, WG_TEST_CONFIG=config, WG_TEST_EXPECT=expect, WG_TEST_URL="http://192.0.2.1:8080/")
                    response = subprocess.run(["ip", "netns", "exec", client, probe, "worker::managed_route_tests::wireguard_egress", "--exact", "--ignored", "--nocapture"],
                                              env=env, capture_output=True, text=True, timeout=35)
                    self.assertEqual(response.returncode, 0, response.stdout + response.stderr)
                    self.assertIn("1 passed", response.stdout)
                native("connected")
                gateway.revoke("b"*64)
                native("blocked")
                return
            ns(client, "wg", "set", "wg0", "private-key", client_path, "peer", server_public,
               "endpoint", "192.0.2.1:51820", "allowed-ips", "10.70.0.0/24")
            run("ip", "-n", client, "addr", "add", result["address"], "dev", "wg0")
            run("ip", "-n", client, "link", "set", "wg0", "up")
            run("ip", "-n", client, "route", "add", "10.70.0.1/32", "dev", "wg0")
            self.assertEqual(ns(client, "ping", "-c", "1", "-W", "5", "10.70.0.1").returncode, 0)
            gateway.revoke("b"*64)
            self.assertNotEqual(ns(client, "ping", "-c", "1", "-W", "2", "10.70.0.1", check=False).returncode, 0)
