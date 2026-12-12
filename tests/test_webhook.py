import hashlib
import hmac
import unittest

from forvalte import WebhookError, verify_webhook

SECRET, BODY, T = "whsec_test", b'{"id":"evt_1","type":"entitlement.updated"}', 1_800_000_000


def sig(secret=SECRET, body=BODY, t=T):
    return hmac.new(secret.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest()


class WebhookTest(unittest.TestCase):
    def fails(self, header, body=BODY, now=T):
        with self.assertRaises(WebhookError):
            verify_webhook(header, body, SECRET, now=now)

    def test_valid_bytes_and_str(self):
        verify_webhook(f"t={T},v1={sig()}", BODY, SECRET, now=T)
        verify_webhook(f"t={T}, v1={sig()}", BODY.decode(), SECRET, now=T + 300)

    def test_rotated_dual_v1(self):
        verify_webhook(f"t={T},v1={sig('old')},v1={sig()}", BODY, SECRET, now=T)
        verify_webhook(f"t={T},v1={sig()},v1={sig('new')}", BODY, SECRET, now=T)

    def test_tampered_body(self):
        self.fails(f"t={T},v1={sig()}", body=BODY + b" ")

    def test_wrong_secret(self):
        self.fails(f"t={T},v1={sig('other')}")

    def test_expired_and_future(self):
        self.fails(f"t={T},v1={sig()}", now=T + 301)
        self.fails(f"t={T},v1={sig()}", now=T - 301)

    def test_malformed(self):
        for h in ("", "garbage", f"v1={sig()}", f"t={T}", f"t=abc,v1={sig()}", f"t=-1,v1={sig()}",
                  f"t={T},t={T},v1={sig()}", f"t={T},v1=", f"t={T},v1={sig()},junk", f"t={T},v1=é{sig()}"):
            with self.subTest(header=h):
                self.fails(h)


if __name__ == "__main__":
    unittest.main()
