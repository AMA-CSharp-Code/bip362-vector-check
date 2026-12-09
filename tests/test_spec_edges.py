"""Cases written from the BIP 362 0.8.1 and BIP 360 texts that the published vectors do not reach."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from bip362check import classify  # noqa: E402
from bip362check.classify import AT_REST, ON_SPEND, UNDETERMINED, Evidence, Leaf, assign_level, leaf_hashes  # noqa: E402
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


class PostQuantumLeafException(unittest.TestCase):
    """EXPOSED_AT_REST, post-quantum leaf exception. Under today's rules no leaf can require a
    post-quantum signature, so no published vector reaches these branches; here the answer to
    'does this leaf require one' is supplied by the test."""

    def setUp(self):
        self.leaf = Leaf(0xC0, LEAF, [NODE])
        k0, root = leaf_hashes(self.leaf)
        self.depth1 = b"\x52\x20" + root   # P2MR output whose root is one step above the leaf
        self.depth0 = b"\x52\x20" + k0     # P2MR output whose root is the leaf hash itself
        self.ev = Evidence(revealed_leaves=[self.leaf], own_spend_count=0, complete=True, bip360_active=True)
        self.orig = classify.leaf_requires_pq_signature

    def tearDown(self):
        classify.leaf_requires_pq_signature = self.orig

    def level(self, spk, answer, ev=None):
        classify.leaf_requires_pq_signature = lambda leaf: answer
        return assign_level(spk, ev or self.ev)

    def test_leaf_without_pq_requirement_discloses(self):
        self.assertEqual(self.level(self.depth1, False), AT_REST)

    def test_leaf_requiring_pq_signature_does_not_disclose(self):
        self.assertEqual(self.level(self.depth1, True), ON_SPEND)

    def test_cannot_tell_is_undetermined(self):
        self.assertEqual(self.level(self.depth1, None), UNDETERMINED)

    def test_depth_zero_discloses_whatever_the_leaf_requires(self):
        for answer in (False, True, None):
            self.assertEqual(self.level(self.depth0, answer), AT_REST)

    def test_another_leaf_of_the_same_tree_can_still_disclose(self):
        ka = leaf_hashes(Leaf(0xC0, LEAF, []))[0]
        kb = leaf_hashes(Leaf(0xC0, b"\x51", []))[0]
        leaf_a, leaf_b = Leaf(0xC0, LEAF, [kb]), Leaf(0xC0, b"\x51", [ka])
        root = leaf_hashes(leaf_a)[1]
        self.assertEqual(root, leaf_hashes(leaf_b)[1])  # both leaves give the same root
        spk = b"\x52\x20" + root
        answers = {LEAF: None, b"\x51": False}
        classify.leaf_requires_pq_signature = lambda leaf: answers[leaf.script]
        only_a = Evidence(revealed_leaves=[leaf_a], own_spend_count=0, complete=True, bip360_active=True)
        both = Evidence(revealed_leaves=[leaf_a, leaf_b], own_spend_count=0, complete=True, bip360_active=True)
        self.assertEqual(assign_level(spk, only_a), UNDETERMINED)
        self.assertEqual(assign_level(spk, both), AT_REST)

    def test_exception_does_not_survive_incomplete_history(self):
        ev = Evidence(revealed_leaves=[self.leaf], own_spend_count=0, complete=False, bip360_active=True)
        self.assertEqual(self.level(self.depth1, True, ev), UNDETERMINED)


if __name__ == "__main__":
    unittest.main()
