"""Evidence from one transaction: published keys, revealed scripts and revealed leaves.

From the BIP 362 text (0.8.1, Terminology):
* Revealed redeem script (P2SH), revealed witness script (P2WSH, nested P2SH-P2WSH) and revealed
  leaf (P2TR / P2MR script path, annex, control-block rules) are implemented as written.
* "Published: included in a confirmed transaction, in a scriptPubKey, a scriptSig or a witness."

The text does not say which byte strings in a transaction count as public keys that are
"included" in it. This checker's reading, labelled R1-R4 so a mismatch can be traced to it:
  R1  The unit is the item: a data push of a decoded script (scriptPubKey, scriptSig, revealed
      script, leaf script) or a witness stack item. Bytes nested inside a pushed item are not
      rescanned unless that item is itself a revealed script or leaf.
  R2  A SEC encoding (33/65 bytes, valid point; Terminology's compressed, uncompressed, hybrid)
      counts as a public key in every such item.
  R3  A 32-byte x-only encoding counts only where consensus reads 32-byte keys (BIP 340-342): the
      program of a P2TR output, the internal key of a valid P2TR control block, a push in a
      revealed leaf script, and a stack item of a P2TR/P2MR script-path spend.
  R4  Scripts are decoded up to the first push that runs past the end; earlier pushes count.
      OP_SUCCESSx and unknown leaf versions do not stop decoding.
  R5  A classifier treats the keys carried by a revealed script or leaf in its evidence as
      published (keys_in_revealed), even when the evidence lists no published key.
R1-R5 are inferred from BIP 340-342 and the vectors' descriptions and expected results, not from
BIP 362 itself; ablate.py shows which vectors depend on each.
"""
from dataclasses import dataclass, field
from typing import List, Optional

from . import crypto
from .evidence import Evidence, Leaf
from .script import decode, pushed_items, witness_program


@dataclass
class TxIn:
    prevout: bytes
    script_sig: bytes
    witness: List[bytes] = field(default_factory=list)


@dataclass
class Tx:
    vin: List[TxIn]
    vout: List[bytes]  # scriptPubKeys


class ParseError(Exception):
    pass


class _Reader:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.b):
            raise ParseError("truncated")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def varint(self) -> int:
        f = self.take(1)[0]
        if f < 0xFD:
            return f
        return int.from_bytes(self.take({0xFD: 2, 0xFE: 4, 0xFF: 8}[f]), "little")


def parse_tx(raw: bytes) -> Tx:
    """BIP 144 serialization (marker 0x00, flag 0x01) or the legacy form."""
    r = _Reader(raw)
    r.take(4)
    segwit = len(raw) > 6 and raw[4] == 0 and raw[5] == 1
    if segwit:
        r.take(2)
    vin = []
    for _ in range(r.varint()):
        prev = r.take(36)
        ss = r.take(r.varint())
        r.take(4)
        vin.append(TxIn(prev, ss))
    vout = []
    for _ in range(r.varint()):
        r.take(8)
        vout.append(r.take(r.varint()))
    if segwit:
        for txin in vin:
            txin.witness = [r.take(r.varint()) for _ in range(r.varint())]
    r.take(4)
    if r.i != len(raw):
        raise ParseError("trailing bytes")
    return Tx(vin, vout)


def _script_pushes(script: bytes) -> List[bytes]:
    ops, _complete = decode(script)  # R4: keep pushes decoded before a truncated push
    return [o.data for o in ops if o.data is not None]


class _Keys:
    def __init__(self):
        self.xs = []

    def add_x(self, x: Optional[int]):
        if x is not None and x not in self.xs:
            self.xs.append(x)

    def sec_items(self, items):        # R2
        for it in items:
            self.add_x(crypto.sec_key_x(it))

    def leaf_pushes(self, items):      # R2 + R3: pushes of a revealed leaf script
        for it in items:
            self.add_x(crypto.key_x(it))

    def stack_items(self, items):      # R2 + R3: stack items of a P2TR/P2MR script-path spend
        for it in items:
            self.add_x(crypto.key_x(it))

    def internal_key(self, cb):        # R3: internal key of a valid P2TR control block
        self.add_x(crypto.key_x(cb[1:33]))


def _reveal_leaf(witness: List[bytes], kind: str):
    """Terminology, P2TR/P2MR bullet. Returns (leaf, control_block, stack) or None."""
    w = list(witness)
    if len(w) >= 2 and w[-1][:1] == b"\x50":
        w = w[:-1]  # annex set aside
    if len(w) < 2:
        return None
    script, cb = w[-2], w[-1]
    if kind == "P2TR":
        if len(cb) < 33 or (len(cb) - 33) % 32 or (len(cb) - 33) // 32 > 128:
            return None
        path_bytes = cb[33:]
    else:
        if len(cb) < 1 or (len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128 or not cb[0] & 1:
            return None
        path_bytes = cb[1:]
    path = [path_bytes[i:i + 32] for i in range(0, len(path_bytes), 32)]
    return Leaf(cb[0] & 0xFE, script, path), cb, w[:-2]


def extract(tx: Tx, prevout_scripts: List[bytes], bip360_active: bool) -> Evidence:
    keys, scripts, leaves = _Keys(), [], []
    for spk in tx.vout:
        keys.sec_items(_script_pushes(spk))
        wp = witness_program(spk)
        if wp and wp[0] == 1 and len(wp[1]) == 32:            # R3: P2TR output key
            keys.add_x(crypto.key_x(wp[1]))
    for txin, prev in zip(tx.vin, prevout_scripts + [b""] * (len(tx.vin) - len(prevout_scripts))):
        ss_ops, _ = decode(txin.script_sig)
        keys.sec_items([o.data for o in ss_ops if o.data is not None])
        keys.sec_items(txin.witness)
        wp = witness_program(prev)
        p2sh = len(prev) == 23 and prev[:2] == b"\xa9\x14" and prev[22] == 0x87
        wsh_program = None
        if p2sh:
            match = [it for it in pushed_items(ss_ops) if crypto.hash160(it) == prev[2:22]]
            if match:
                redeem = match[-1]
                scripts.append(redeem)
                keys.sec_items(_script_pushes(redeem))
                if len(redeem) == 34 and redeem[:2] == b"\x00\x20":
                    wsh_program = redeem[2:]
        elif wp and wp[0] == 0 and len(wp[1]) == 32:
            wsh_program = wp[1]
        if wsh_program is not None and txin.witness and crypto.sha256(txin.witness[-1]) == wsh_program:
            scripts.append(txin.witness[-1])
            keys.sec_items(_script_pushes(txin.witness[-1]))
        kind = None
        if wp and len(wp[1]) == 32 and wp[0] in (1, 2):
            kind = "P2TR" if wp[0] == 1 else "P2MR"
        if kind:
            rv = _reveal_leaf(txin.witness, kind)
            if rv:
                leaf, cb, stack = rv
                leaves.append(leaf)
                keys.leaf_pushes(_script_pushes(leaf.script))
                keys.stack_items(stack)
                if kind == "P2TR":
                    keys.internal_key(cb)
    ev = Evidence([x.to_bytes(32, "big") for x in keys.xs], scripts, leaves, None, False, bip360_active)
    return ev


def keys_in_revealed(ev: Evidence) -> List[bytes]:
    """Keys that a revealed script or leaf carries (R1-R3). A revealed script is itself an item."""
    out = []
    for s in ev.revealed_scripts:
        out += [p for p in _script_pushes(s) if crypto.sec_key_x(p) is not None]
        if crypto.sec_key_x(s) is not None:
            out.append(s)
    for leaf in ev.revealed_leaves:
        out += [p for p in _script_pushes(leaf.script) if crypto.key_x(p) is not None]
        if crypto.sec_key_x(leaf.script) is not None:  # the leaf script is a witness item (R2)
            out.append(leaf.script)
    return out
