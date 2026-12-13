import base64
import tempfile
import unittest
from pathlib import Path
from gateway import Gateway, Denied, key

def pub(n):
    return base64.b64encode(bytes([n]) * 32).decode()

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.calls = []
        self.db = str(Path(self.temp.name) / "db.sqlite")
        self.gateway = Gateway(self.db, "wg0", "10.70.0.0/29", "vpn.example:51820",
                               "10.70.0.1", limit=2, runner=self.wg)
    def wg(self, *args):
        self.calls.append(args)
        return pub(99) if args[0] == "show" else ""
    def test_distinct_and_idempotent(self):
        first = self.gateway.register("a"*64, "b"*64, pub(1))
        self.assertEqual(first["address"], "10.70.0.2/32")
        self.assertEqual(first, self.gateway.register("a"*64, "b"*64, pub(1)))
        self.assertNotEqual(first["address"], self.gateway.register("a"*64, "c"*64, pub(2))["address"])
    def test_limits_and_key_reuse(self):
        self.gateway.register("a"*64, "b"*64, pub(1))
        with self.assertRaises(Denied):
            self.gateway.register("a"*64, "b"*64, pub(2))
        with self.assertRaises(Denied):
            self.gateway.register("d"*64, "c"*64, pub(1))
        self.gateway.register("a"*64, "c"*64, pub(2))
        with self.assertRaises(Denied):
            self.gateway.register("a"*64, "e"*64, pub(3))
    def test_revocation_and_reconcile(self):
        self.gateway.register("a"*64, "b"*64, pub(1))
        self.gateway.revoke("b"*64)
        with self.assertRaises(Denied):
            self.gateway.register("a"*64, "b"*64, pub(1))
        self.calls.clear()
        self.gateway.reconcile()
        self.assertEqual(self.calls, [("set", "wg0", "peer", pub(1), "remove")])
    def test_invalid_inputs(self):
        for value in (None, "", "invalid", pub(0)):
            with self.assertRaises(ValueError):
                key(value)
        with self.assertRaises(ValueError):
            self.gateway.register("invalid", "b"*64, pub(1))

if __name__ == "__main__":
    unittest.main()
