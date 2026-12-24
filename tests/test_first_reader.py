"""Key material that a real verifier would read in a dangerous way."""

import unittest

from helpers import b64u, okp_key, oct_key

from pyjwkcage import (
    JwkCageError,
    audit_jwk,
    audit_jwt_header,
    select_verification_key,
    strip_private_material,
)
from pyjwkcage.netguard import audit_https_url

P25519 = 2**255 - 19
P448 = 2**448 - 2**224 - 1
Y8 = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826
# The two y coordinates of the points of order 8 on edwards25519.
ORDER_8 = (Y8, P25519 - Y8)


def okp(curve, value):
    return dict(okp_key(curve), x=b64u(value.to_bytes(32 if curve == "Ed25519" else 57, "little")))


class AlgorithmTypeTests(unittest.TestCase):
    def test_oct_key_with_an_algorithm_that_is_not_text(self):
        for algorithm in ([], {}, ["HS256"], {"a": 1}):
            with self.subTest(algorithm=algorithm):
                key = dict(oct_key(), alg=algorithm)
                self.assertFalse(audit_jwk(key, public=False).ok)
                self.assertFalse(audit_jwt_header({"alg": "ECDH-ES", "enc": "A256GCM", "epk": key}).ok)
                with self.assertRaises(JwkCageError):
                    select_verification_key({"keys": [key]}, {"alg": "HS256", "kid": "oct-test"}, allowed_algs=["HS256"])


class SmallOrderTests(unittest.TestCase):
    def test_edwards_points_that_verify_forged_signatures(self):
        for curve, prime, bits, values in (
            ("Ed25519", P25519, 255, (0, 1, P25519 - 1) + ORDER_8),
            ("Ed448", P448, 455, (0, 1, P448 - 1)),
        ):
            for value in values + (prime, prime + 1, 2**bits - 1):
                for sign in (0, 1 << bits):
                    with self.subTest(curve=curve, value=value, sign=sign):
                        report = audit_jwk(okp(curve, value | sign))
                        self.assertIn("KEY_PARAMETER_INVALID", report.error_codes)

    def test_published_public_keys_pass(self):
        # RFC 8037 appendix A.2 and RFC 8032 section 7.4, first test.
        ed25519 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        ed448 = bytes.fromhex(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
            "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
        )
        self.assertTrue(audit_jwk(dict(okp_key(), x=b64u(ed25519))).ok)
        self.assertTrue(audit_jwk(dict(okp_key("Ed448"), x=b64u(ed448))).ok)


class PrivateFieldTests(unittest.TestCase):
    def test_rfc_9964_private_key_is_removed_and_reported(self):
        self.assertEqual(strip_private_material({"kty": "AKP", "pub": "AA", "priv": "AA"}), {"kty": "AKP", "pub": "AA"})
        self.assertIn("PRIVATE_MATERIAL", audit_jwk(dict(okp_key(), priv="AA")).error_codes)


class PortTests(unittest.TestCase):
    def test_port_digits_are_ascii(self):
        self.assertIsNone(audit_https_url("https://example.com:443/x"))
        self.assertIsNotNone(audit_https_url("https://example.com:\uff14\uff14\uff13/x"))


if __name__ == "__main__":
    unittest.main()
