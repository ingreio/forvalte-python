import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from forvalte import AsyncForvalteClient, ForvalteClient, ForvalteError


class Handler(BaseHTTPRequestHandler):
    requests = []  # (method, path, headers, body)

    def log_message(self, *a):
        pass

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        Handler.requests.append((self.command, self.path, dict(self.headers), body))
        if self.path.startswith("/v1/customers/bad"):
            self._reply(409, {"error": {"code": "already_subscribed", "message": "Already subscribed.", "requestId": "req_1", "nextAction": "manage"}})
        elif self.path == "/v1/customers/down/entitlement":
            self._reply(503, b"upstream down", {"X-Request-Id": "req_2"})
        elif self.command == "PUT" and self.path.startswith("/v1/customers/"):
            self._reply(200, {"id": unquote(self.path.removeprefix("/v1/customers/"))})
        elif self.path == "/v1/offerings":
            self._reply(200, {"offerings": [{"id": "pro_monthly", "plan": "pro", "interval": "month", "extra": 1}]})
        elif self.path.endswith("/entitlement"):
            self._reply(200, {"plan": "pro", "status": "active", "capacity": 3, "subscriptions": []})
        elif self.path.endswith("/licenses/exchange"):
            self._reply(200, {"license": "a.b.c", "licenseKey": "lk_x", "keyId": "k1"})
        elif self.path == "/v1/licenses":
            self._reply(200, {"id": "lic/1", "license": "fixture", "licenseKey": "fixture-key", "keyId": "k1"})
        elif self.path == "/v1/licenses/lic%2F1":
            if self.command == "DELETE":
                self._reply(200, {"id": "lic/1", "revoked": True})
            else:
                self._reply(200, {"id": "lic/1", "license": "new-fixture", "keyId": "k1"})
        else:
            self._reply(200, {"provider": "stripe", "url": "https://checkout.example.test/s"})

    def _reply(self, status, payload, headers=None):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Handler.requests.clear()
        self.client = ForvalteClient(self.base, "fvt_sec_test_key", timeout=5)

    def last(self):
        return Handler.requests[-1]

    def test_offerings_sends_bearer_without_user_token(self):
        self.assertEqual(self.client.offerings()["offerings"][0]["extra"], 1)
        method, path, headers, _ = self.last()
        self.assertEqual((method, path), ("GET", "/v1/offerings"))
        self.assertEqual(headers["Authorization"], "Bearer fvt_sec_test_key")
        self.assertNotIn("X-Forvalte-User-Token", headers)
        self.assertNotIn("Idempotency-Key", headers)

    def test_publishable_key_sends_user_token(self):
        c = ForvalteClient(self.base, "fvt_pub_test_key", user_token="jwt.user.token")
        c.get_entitlement("user/1")
        _, path, headers, _ = self.last()
        self.assertEqual(path, "/v1/customers/user%2F1/entitlement")
        self.assertEqual(headers["Authorization"], "Bearer fvt_pub_test_key")
        self.assertEqual(headers["X-Forvalte-User-Token"], "jwt.user.token")

    def test_identify(self):
        self.assertEqual(self.client.identify("user/1"), {"id": "user/1"})
        method, path, headers, body = self.last()
        self.assertEqual((method, path, body), ("PUT", "/v1/customers/user%2F1", {}))
        self.assertEqual(headers["Authorization"], "Bearer fvt_sec_test_key")
        self.assertNotIn("Idempotency-Key", headers)

        self.client.identify("user/1", name="Ada")
        self.assertEqual(self.last()[3], {"name": "Ada"})

        async def pub_clear():
            c = AsyncForvalteClient(self.base, "fvt_pub_test_key", user_token="jwt.user.token")
            return await c.identify("user/1", name="", email="")

        self.assertEqual(asyncio.run(pub_clear()), {"id": "user/1"})
        _, _, headers, body = self.last()
        self.assertEqual(body, {"name": "", "email": ""})
        self.assertEqual(headers["X-Forvalte-User-Token"], "jwt.user.token")
        self.assertNotIn("Idempotency-Key", headers)

    def test_checkout_and_portal_are_idempotent_posts(self):
        self.assertEqual(self.client.create_checkout("c1", "pro_monthly", quantity=2)["provider"], "stripe")
        _, path, headers, body = self.last()
        self.assertEqual(path, "/v1/customers/c1/checkout")
        self.assertEqual(body, {"offeringId": "pro_monthly", "quantity": 2})
        first_key = headers["Idempotency-Key"]
        self.client.create_checkout("c1", "pro_monthly", quantity=2, provider="paypal")
        _, _, _, pp_body = self.last()
        self.assertEqual(pp_body, {"offeringId": "pro_monthly", "quantity": 2, "provider": "paypal"})
        for mor in ("polar", "paddle", "square"):
            self.client.create_checkout("c1", "pro_monthly", provider=mor)
            self.assertEqual(self.last()[3], {"offeringId": "pro_monthly", "provider": mor})
        self.client.create_portal("c1")
        _, path, headers, body = self.last()
        self.assertEqual((path, body), ("/v1/customers/c1/portal", {}))
        self.assertNotEqual(headers["Idempotency-Key"], first_key)

    def test_exchange_license_is_unauthenticated(self):
        evidence = {"provider": "apple", "signedTransactionInfo": "x"}
        self.assertEqual(self.client.exchange_license("my app", evidence, label="Ada")["keyId"], "k1")
        _, path, headers, body = self.last()
        self.assertEqual(path, "/v1/apps/my%20app/licenses/exchange")
        self.assertNotIn("Authorization", headers)
        self.assertEqual(body, {"evidence": evidence, "label": "Ada"})

    def test_direct_licenses(self):
        async def lifecycle():
            client = AsyncForvalteClient(self.base, "fvt_sec_test_key")
            issued = await client.issue_direct_license("pro", customer_id="buyer", capacity=3, idempotency_key="retry-key")
            extended = await client.extend_license(issued["id"], expires_at="", label="")
            self.assertEqual(extended["id"], issued["id"])
            self.assertTrue((await client.revoke_license(issued["id"]))["revoked"])

        asyncio.run(lifecycle())
        self.assertEqual([(method, path, body) for method, path, _, body in Handler.requests], [
            ("POST", "/v1/licenses", {"planId": "pro", "customerId": "buyer", "capacity": 3}),
            ("PATCH", "/v1/licenses/lic%2F1", {"expiresAt": "", "label": ""}),
            ("DELETE", "/v1/licenses/lic%2F1", None),
        ])
        self.assertEqual(Handler.requests[0][2]["Idempotency-Key"], "retry-key")
        self.assertTrue(all(headers["Authorization"] == "Bearer fvt_sec_test_key" for _, _, headers, _ in Handler.requests))

    def test_coded_error(self):
        with self.assertRaises(ForvalteError) as cm:
            self.client.create_checkout("bad", "pro_monthly")
        e = cm.exception
        self.assertEqual((e.status, e.code, e.request_id, e.next_action), (409, "already_subscribed", "req_1", "manage"))
        self.assertFalse(e.retryable)

    def test_uncoded_503_is_retryable(self):
        with self.assertRaises(ForvalteError) as cm:
            self.client.get_entitlement("down")
        e = cm.exception
        self.assertEqual((e.status, e.code, e.message, e.request_id), (503, "http_503", "upstream down", "req_2"))
        self.assertTrue(e.retryable)

    def test_network_error(self):
        with self.assertRaises(ForvalteError) as cm:
            ForvalteClient("http://127.0.0.1:1", "k", timeout=2).offerings()
        self.assertEqual((cm.exception.status, cm.exception.code), (0, "network_error"))
        self.assertTrue(cm.exception.retryable)

    def test_async_client(self):
        async def run():
            c = AsyncForvalteClient(self.base, "fvt_pub_test_key", user_token="tok")
            offerings, ent = await asyncio.gather(c.offerings(), c.get_entitlement("c1"))
            link = await c.create_checkout("c1", "pro_monthly", email="a@example.test")
            portal = await c.create_portal("c1")
            lic = await c.exchange_license("app", {"provider": "google"})
            with self.assertRaises(ForvalteError):
                await c.create_portal("bad")
            return offerings, ent, link, portal, lic

        offerings, ent, link, portal, lic = asyncio.run(run())
        self.assertEqual(offerings["offerings"][0]["id"], "pro_monthly")
        self.assertEqual(ent["capacity"], 3)
        self.assertEqual(link["provider"], portal["provider"])
        self.assertEqual(lic["licenseKey"], "lk_x")
        auth = [r for r in Handler.requests if "Authorization" in r[2]]
        self.assertTrue(all(r[2]["X-Forvalte-User-Token"] == "tok" for r in auth))


if __name__ == "__main__":
    unittest.main()
