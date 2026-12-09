"""Primitive checks against values published independently of BIP 362."""
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from bip362check import crypto  # noqa: E402

G_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
G_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


class Ripemd160(unittest.TestCase):
    # Test vectors from the RIPEMD-160 home page (Bosselaers).
    VECTORS = [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
        (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
         "b0e20b6e3116640286ed3a87a5713079b21f5189"),
        (b"1234567890" * 8, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
        (b"a" * 1000000, "52783243c1697bdbe16d37f97f68f08325dc1528"),
    ]

    def test_vectors(self):
        for msg, want in self.VECTORS:
            self.assertEqual(crypto.ripemd160(msg).hex(), want, msg[:20])

    def test_matches_hashlib_when_available(self):
        try:
            hashlib.new("ripemd160")
        except ValueError:
            self.skipTest("hashlib has no ripemd160 on this build")
        for n in range(0, 200):
            m = bytes(range(256))[:n] * 3
            self.assertEqual(crypto.ripemd160(m), hashlib.new("ripemd160", m).digest())

    def test_hash160_of_generator(self):
        # HASH160 of the compressed generator: the well-known 751e76e8... key hash.
        g = b"\x02" + G_X.to_bytes(32, "big")
        self.assertEqual(crypto.hash160(g).hex(), "751e76e8199196d454941c45d1b3a323f1433bd6")


class Secp256k1(unittest.TestCase):
    def test_generator(self):
        self.assertEqual(crypto.lift_x(G_X), (G_X, G_Y))
        self.assertTrue(crypto.on_curve(G_X, G_Y))

    def test_not_on_curve(self):
        self.assertIsNone(crypto.lift_x(5))  # 5^3 + 7 = 132 is not a square mod p
        self.assertIsNone(crypto.lift_x(crypto.P))

    def test_key_x_encodings(self):
        xb = G_X.to_bytes(32, "big")
        yb = G_Y.to_bytes(32, "big")  # G's y is even
        self.assertEqual(crypto.key_x(b"\x02" + xb), G_X)
        self.assertEqual(crypto.key_x(b"\x04" + xb + yb), G_X)
        self.assertEqual(crypto.key_x(b"\x06" + xb + yb), G_X)
        self.assertIsNone(crypto.key_x(b"\x07" + xb + yb))  # wrong parity for a hybrid key
        self.assertEqual(crypto.key_x(xb), G_X)
        self.assertIsNone(crypto.sec_key_x(xb))

    def test_six_encodings(self):
        encs = crypto.six_encodings(G_X)
        self.assertEqual(len(set(encs)), 6)
        self.assertTrue(all(crypto.key_x(e) == G_X for e in encs))

    def test_tagged_hash(self):
        # BIP 340: tagged_hash(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)
        t = hashlib.sha256(b"TapLeaf").digest()
        self.assertEqual(crypto.tagged_hash("TapLeaf", b"\xc0\x01\x51"),
                         hashlib.sha256(t + t + b"\xc0\x01\x51").digest())


if __name__ == "__main__":
    unittest.main()
