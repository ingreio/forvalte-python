import base64
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from forvalte import LicenseError, verify_license

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "testdata" / "license-vectors.json").read_text())


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign(header: dict, claims: dict, key: Ed25519PrivateKey) -> str:
    signing = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(claims).encode())
    return signing + "." + b64u(key.sign(signing.encode()))


class VectorTest(unittest.TestCase):
    def test_all_vectors(self):
        self.assertEqual(len(VECTORS["cases"]), 4)
        for case in VECTORS["cases"]:
            with self.subTest(case["name"]):
                if case["valid"]:
                    claims = verify_license(case["license"], VECTORS["publicKey"], app="vector-app", now=VECTORS["verificationTime"])
                    self.assertEqual(claims["iss"], "forvalte")
                else:
                    with self.assertRaises(LicenseError):
                        verify_license(case["license"], VECTORS["publicKey"], now=VECTORS["verificationTime"])

    def test_vector_reasons(self):
        cases = {c["name"]: c["license"] for c in VECTORS["cases"]}
        pk, now = VECTORS["publicKey"], VECTORS["verificationTime"]
        for name, reason in (("tampered", "invalid_signature"), ("expired", "expired")):
            with self.assertRaises(LicenseError) as cm:
                verify_license(cases[name], pk, now=now)
            self.assertEqual(cm.exception.reason, reason)
        with self.assertRaises(LicenseError) as cm:
            verify_license(cases["one_time"], pk, app="other-app", now=now)
        self.assertEqual(cm.exception.reason, "app_mismatch")


class LicenseTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.pk = b64u(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self.hdr = {"alg": "EdDSA", "typ": "forvalte-license+jwt", "kid": "k"}
        self.claims = {"iss": "forvalte", "app": "a", "jti": "j", "plan": "p", "entitlements": [], "iat": 1, "exp": 100}

    def reason(self, token, pk=None, now=50):
        with self.assertRaises(LicenseError) as cm:
            verify_license(token, pk or self.pk, now=now)
        return cm.exception.reason

    def test_valid_until_exp(self):
        self.assertEqual(verify_license(sign(self.hdr, self.claims, self.key), self.pk, now=99)["plan"], "p")
        self.assertEqual(self.reason(sign(self.hdr, self.claims, self.key), now=100), "expired")

    def test_header_and_issuer_checks(self):
        self.assertEqual(self.reason(sign({**self.hdr, "alg": "none"}, self.claims, self.key)), "unsupported_algorithm")
        self.assertEqual(self.reason(sign({**self.hdr, "typ": "JWT"}, self.claims, self.key)), "invalid_type")
        self.assertEqual(self.reason(sign(self.hdr, {**self.claims, "iss": "x"}, self.key)), "invalid_issuer")

    def test_wrong_key_and_bad_public_key(self):
        token = sign(self.hdr, self.claims, Ed25519PrivateKey.generate())
        self.assertEqual(self.reason(token), "invalid_signature")
        self.assertEqual(self.reason(sign(self.hdr, self.claims, self.key), pk=b64u(b"short")), "invalid_public_key")

    def test_malformed(self):
        for token in ("", "a.b", "a..c", "a.b.c.d", "!!.b.c", sign(self.hdr, self.claims, self.key) + "="):
            with self.subTest(token=token):
                self.assertEqual(self.reason(token), "malformed_token")


if __name__ == "__main__":
    unittest.main()
