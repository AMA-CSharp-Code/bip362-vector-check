"""Cases written from the BIP 362 0.8.1 and BIP 360 texts that the published vectors do not reach."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from bip362check.extract import _reveal_leaf  # noqa: E402

LEAF = bytes.fromhex("20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac")
NODE = b"\x11" * 32


class ControlBlockLength(unittest.TestCase):
    """Terminology: m is an integer from 0 to 128 (BIP 341 33+32m; BIP 360 1+32m)."""

    def test_p2mr_m128_accepted_m129_refused(self):
        ok = _reveal_leaf([LEAF, b"\xc1" + NODE * 128], "P2MR")
        self.assertIsNotNone(ok)
        self.assertEqual(len(ok[0].path), 128)
        self.assertIsNone(_reveal_leaf([LEAF, b"\xc1" + NODE * 129], "P2MR"))

    def test_p2tr_m128_accepted_m129_refused(self):
        ik = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
        self.assertIsNotNone(_reveal_leaf([LEAF, b"\xc0" + ik + NODE * 128], "P2TR"))
        self.assertIsNone(_reveal_leaf([LEAF, b"\xc0" + ik + NODE * 129], "P2TR"))


class P2mrAnnexThreshold(unittest.TestCase):
    """BIP 362 sets the annex aside when the witness has at least TWO items (for P2TR and P2MR);
    BIP 360's Script Validation does so for P2MR only with at least THREE. The two readings differ
    only for a two-item P2MR witness whose last item starts with 0x50. Under BIP 360's reading
    that item is the control block, and 0x50 has its lowest bit clear, so the control-byte rule
    refuses it. Under BIP 362's reading one item remains. Both reveal nothing, for every such
    witness: the wording differs, the outcome cannot."""

    def bip360_reading(self, witness):
        w = list(witness)
        if len(w) >= 3 and w[-1][:1] == b"\x50":
            w = w[:-1]
        if len(w) < 2:
            return None
        cb = w[-1]
        if len(cb) < 1 or (len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128 or not cb[0] & 1:
            return None
        return cb

    def test_two_item_witness_with_0x50_reveals_nothing_either_way(self):
        for tail_len in (0, 1, 32, 33, 64, 65):
            for second in (b"\x50", b"\x50\x00", b"\x51"):
                w = [LEAF, (b"\x50" + b"\x00" * tail_len)]
                w2 = [second, b"\x50" + NODE * (tail_len // 32)]
                for wit in (w, w2):
                    self.assertIsNone(_reveal_leaf(wit, "P2MR"))
                    self.assertIsNone(self.bip360_reading(wit))


if __name__ == "__main__":
    unittest.main()
