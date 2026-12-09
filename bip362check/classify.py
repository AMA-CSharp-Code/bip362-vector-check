"""Level assignment from evidence, following BIP 362 (version 0.8.1) section by section.

Evidence is what an implementation has gathered from the chain, in the shape the published
test_vectors.json uses:
  published_keys   public keys published anywhere (any encoding, including x-only)
  revealed_scripts revealed redeem scripts and witness scripts
  revealed_leaves  revealed leaves: {version, script, path}
  own_spend_count  confirmed spends of outputs with this scriptPubKey, or None if unknown
  complete         the derived condition was checked against every confirmed transaction
  bip360_active    whether BIP 360 is in force (affects no level; see note in assign_level)
"""
from typing import List, Optional

from . import crypto, extract
from .evidence import Evidence, Leaf
from .script import classify_type

AT_REST, ON_SPEND, NOT_EXPOSED, UNDETERMINED = (
    "EXPOSED_AT_REST", "EXPOSED_ON_SPEND", "NOT_EXPOSED", "UNDETERMINED")


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def leaf_hashes(leaf: Leaf) -> List[bytes]:
    """BIP 360 Script Validation: k0 = hash_TapLeaf(v || compact_size(len s) || s); each step
    hashes the sorted pair with hash_TapBranch. Returns k0 and every k_j along the path."""
    k = crypto.tagged_hash("TapLeaf", bytes([leaf.version]) + compact_size(len(leaf.script)) + leaf.script)
    out = [k]
    for e in leaf.path:
        k = crypto.tagged_hash("TapBranch", k + e if k < e else e + k)
        out.append(k)
    return out


def published_key_hashes(ev: Evidence) -> set:
    """HASH160 of the six encodings of every published key (Derived condition, first bullet)."""
    hs = set()
    # R5: keys carried by revealed scripts and leaves count as published.
    for k in list(ev.published_keys) + extract.keys_in_revealed(ev):
        x = crypto.key_x(k)
        if x is None:
            continue  # not a public key under Terminology
        for enc in crypto.six_encodings(x):
            hs.add(crypto.hash160(enc))
    return hs


def leaf_requires_pq_signature(leaf: Leaf) -> Optional[bool]:
    """Whether spending through this leaf requires a post-quantum signature: True, False, or None
    if the implementation cannot tell. BIP 362 (EXPOSED_AT_REST): 'BIP 360 defines no post-quantum
    signature check, and at the time of writing the consensus rules give a leaf no other way to
    require one, so under those rules every revealed leaf discloses the outputs it matches.'
    So the answer under today's rules is always False. No published vector exercises True or None;
    tests/test_spec_edges.py does, by replacing this function."""
    return False


def derived(t, ev: Evidence) -> Optional[bool]:
    """The derived condition. True: met. False: not met by this evidence. None (P2MR only): a
    revealed leaf matches but the implementation cannot tell whether the post-quantum leaf
    exception applies, and no other revealed leaf discloses the output."""
    if t.kind in ("P2PKH", "P2WPKH"):
        return t.payload in published_key_hashes(ev)
    if t.kind == "P2SH":
        for s in ev.revealed_scripts:
            if t.payload in (crypto.hash160(s), crypto.hash160(b"\x00\x20" + crypto.sha256(s))):
                return True
        return any(t.payload == crypto.hash160(b"\x00\x14" + h) for h in published_key_hashes(ev))
    if t.kind == "P2WSH":
        return any(t.payload == crypto.sha256(s) for s in ev.revealed_scripts)
    if t.kind == "P2MR":
        cannot_tell = False
        for leaf in ev.revealed_leaves:
            hashes = leaf_hashes(leaf)
            if t.payload not in hashes:
                continue
            if t.payload == hashes[0]:
                return True  # depth zero: BIP 360 lets anyone spend it, so the exception is off
            pq = leaf_requires_pq_signature(leaf)
            if pq is False:
                return True
            if pq is None:
                cannot_tell = True
            # pq is True: the exception applies and this leaf does not disclose the output.
        return None if cannot_tell else False
    return False


def assign_level(spk: bytes, ev: Evidence) -> str:
    # ev.bip360_active changes no level: Limitations bullet 1 classifies a v2/32 output as P2MR
    # before activation, and the count rule for P2MR does not depend on it.
    t = classify_type(spk)
    # Structural condition and the P2PK/P2MS/P2TR rows: classified from the scriptPubKey alone.
    if t.kind in ("P2PK", "P2MS"):
        has_key = any(crypto.sec_key_x(p) is not None for p in t.pushes)
        return AT_REST if has_key else UNDETERMINED
    if t.kind == "P2TR":
        return AT_REST if crypto.key_x(t.payload) is not None else UNDETERMINED
    if t.kind not in ("P2PKH", "P2WPKH", "P2SH", "P2WSH", "P2MR"):
        return UNDETERMINED  # unrecognized, other witness version/program, non-standard
    # Hash-committed types (Classification Under Partial History).
    d = derived(t, ev)
    if d:
        return AT_REST
    if d is None:
        return UNDETERMINED  # 'it cannot use that leaf to disclose the output ... UNDETERMINED'
    if t.kind != "P2MR" and ev.own_spend_count is not None and ev.own_spend_count > 0:
        return AT_REST
    if ev.complete:
        return ON_SPEND
    return UNDETERMINED
