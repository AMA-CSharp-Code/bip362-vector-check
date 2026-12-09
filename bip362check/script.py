"""Script decoding and output-type recognition.

BIP 362 names output types (P2PK, P2MS, P2PKH, P2SH, P2WPKH, P2WSH, P2TR, P2MR) but does not define
their templates. The templates below are this checker's reading, recorded so that any disagreement
with the vectors can be traced to it:

* P2PK: one push of 33 or 65 bytes, then OP_CHECKSIG; nothing else.
* P2MS: OP_m, n pushes, OP_n, OP_CHECKMULTISIG, with 1 <= m <= n <= 16 and n equal to the number of
  pushes. The pushes need not be public keys (BIP 362, Limitations, bullet 4).
* P2PKH, P2SH: the usual exact byte templates.
* Witness program (BIP 141 / BIP 350): a version opcode (OP_0, OP_1..OP_16) followed by one direct
  push of 2 to 40 bytes and nothing else. v0/20 = P2WPKH, v0/32 = P2WSH, v1/32 = P2TR,
  v2/32 = P2MR (BIP 360); every other version/length is "other witness version / program".
"""
from dataclasses import dataclass
from typing import List, Optional, Tuple

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_1NEGATE = 0x00, 0x4C, 0x4D, 0x4E, 0x4F
OP_1, OP_16 = 0x51, 0x60
OP_CHECKSIG, OP_CHECKMULTISIG = 0xAC, 0xAE


@dataclass
class Op:
    opcode: int
    data: Optional[bytes]  # the pushed bytes for a data push (OP_0..OP_PUSHDATA4), else None


def decode(script: bytes) -> Tuple[List[Op], bool]:
    """Decode a script into operations. Returns (ops, complete); complete is False if a push
    runs past the end of the script, in which case ops holds what was decoded before it."""
    ops, i, n = [], 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if op <= 0x4B:
            size = op
        elif op == OP_PUSHDATA1:
            if i + 1 > n:
                return ops, False
            size = script[i]
            i += 1
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                return ops, False
            size = int.from_bytes(script[i:i + 2], "little")
            i += 2
        elif op == OP_PUSHDATA4:
            if i + 4 > n:
                return ops, False
            size = int.from_bytes(script[i:i + 4], "little")
            i += 4
        else:
            ops.append(Op(op, None))
            continue
        if i + size > n:
            return ops, False
        ops.append(Op(op, script[i:i + size]))
        i += size
    return ops, True


def small_int(op: Op) -> Optional[int]:
    if op.opcode == OP_0:
        return 0
    if OP_1 <= op.opcode <= OP_16:
        return op.opcode - OP_1 + 1
    return None


def pushed_items(ops: List[Op]) -> List[bytes]:
    """BIP 362 Terminology, P2SH bullet: data pushes plus OP_0 (empty), OP_1NEGATE (0x81) and
    OP_1..OP_16 (0x01..0x10); all other opcodes ignored."""
    out = []
    for op in ops:
        if op.data is not None:
            out.append(op.data)
        elif op.opcode == OP_1NEGATE:
            out.append(b"\x81")
        elif OP_1 <= op.opcode <= OP_16:
            out.append(bytes([op.opcode - OP_1 + 1]))
    return out


@dataclass
class OutputType:
    kind: str            # P2PK P2MS P2PKH P2SH P2WPKH P2WSH P2TR P2MR OTHER_WITNESS NONSTANDARD
    payload: bytes = b""  # key hash / script hash / witness program
    pushes: Tuple[bytes, ...] = ()  # P2PK / P2MS pushed values


def witness_program(spk: bytes) -> Optional[Tuple[int, bytes]]:
    if not 4 <= len(spk) <= 42:
        return None
    v = spk[0]
    if v != OP_0 and not OP_1 <= v <= OP_16:
        return None
    if spk[1] != len(spk) - 2 or not 2 <= spk[1] <= 40:
        return None
    return (0 if v == OP_0 else v - OP_1 + 1), spk[2:]


def classify_type(spk: bytes) -> OutputType:
    wp = witness_program(spk)
    if wp is not None:
        ver, prog = wp
        if ver == 0 and len(prog) == 20:
            return OutputType("P2WPKH", prog)
        if ver == 0 and len(prog) == 32:
            return OutputType("P2WSH", prog)
        if ver == 1 and len(prog) == 32:
            return OutputType("P2TR", prog)
        if ver == 2 and len(prog) == 32:
            return OutputType("P2MR", prog)
        return OutputType("OTHER_WITNESS", prog)
    if len(spk) == 25 and spk[:3] == b"\x76\xa9\x14" and spk[23:] == b"\x88\xac":
        return OutputType("P2PKH", spk[3:23])
    if len(spk) == 23 and spk[:2] == b"\xa9\x14" and spk[22] == 0x87:
        return OutputType("P2SH", spk[2:22])
    ops, ok = decode(spk)
    if not ok:
        return OutputType("NONSTANDARD")
    if (len(ops) == 2 and ops[0].data is not None and ops[0].opcode in (33, 65)
            and ops[1].opcode == OP_CHECKSIG):
        return OutputType("P2PK", pushes=(ops[0].data,))
    if len(ops) >= 4 and ops[-1].opcode == OP_CHECKMULTISIG:
        m, n = small_int(ops[0]), small_int(ops[-2])
        middle = ops[1:-2]
        if (m is not None and n is not None and 1 <= m <= n <= 16 and len(middle) == n
                and all(o.data is not None and o.opcode not in (OP_0,) for o in middle)):
            return OutputType("P2MS", pushes=tuple(o.data for o in middle))
    return OutputType("NONSTANDARD")
