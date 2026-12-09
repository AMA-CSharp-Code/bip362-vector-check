"""Hashes and secp256k1 point checks needed by BIP 362. Standard library only.

RIPEMD-160 is implemented here from the published algorithm (Dobbertin, Bosselaers, Preneel 1996)
because hashlib's ripemd160 depends on the OpenSSL build. It is checked against the algorithm's own
test vectors in tests/test_crypto.py.
"""
import hashlib
import struct

# secp256k1 field prime; the curve is y^2 = x^3 + 7.
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


# ---- RIPEMD-160 -----------------------------------------------------------------------------
_RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
       7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
       3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
       1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
       4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
       6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
       15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
       8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
       12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
       7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
       11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
       11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
       9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
       9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
       9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
       15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
       8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
_M = 0xFFFFFFFF


def _f(j, x, y, z):
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rol(x, n):
    x &= _M
    return ((x << n) | (x >> (32 - n))) & _M


def ripemd160(msg: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    ml = len(msg) * 8
    msg = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            r = j // 16
            t = _rol(al + (_f(j, bl, cl, dl) & _M) + x[_RL[j]] + _KL[r], _SL[j]) + el
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t & _M
            t = _rol(ar + (_f(79 - j, br, cr, dr) & _M) + x[_RR[j]] + _KR[r], _SR[j]) + er
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t & _M
        t = (h[1] + cl + dr) & _M
        h[1] = (h[2] + dl + er) & _M
        h[2] = (h[3] + el + ar) & _M
        h[3] = (h[4] + al + br) & _M
        h[4] = (h[0] + bl + cr) & _M
        h[0] = t
    return struct.pack("<5I", *h)


def hash160(b: bytes) -> bytes:
    return ripemd160(sha256(b))


# ---- secp256k1 ------------------------------------------------------------------------------
def lift_x(x: int):
    """Return the even-y point with this x, or None if x is not the x-coordinate of a curve point."""
    if not 0 <= x < P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return (x, y if y % 2 == 0 else P - y)


def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - pow(x, 3, P) - 7) % P == 0


def key_x(data: bytes):
    """BIP 362 Terminology: the x-coordinate of `data` if it is a public-key encoding
    (compressed 02/03, uncompressed 04, hybrid 06/07, or x-only), else None.

    Hybrid keys must have the y parity their prefix states, as a hybrid encoding does by definition.
    """
    n = len(data)
    if n == 32:
        x = int.from_bytes(data, "big")
        return x if lift_x(x) else None
    if n == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        return x if lift_x(x) else None
    if n == 65 and data[0] in (4, 6, 7):
        x = int.from_bytes(data[1:33], "big")
        y = int.from_bytes(data[33:], "big")
        if not on_curve(x, y):
            return None
        if data[0] in (6, 7) and (y & 1) != (data[0] & 1):
            return None
        return x
    return None


def sec_key_x(data: bytes):
    """As key_x, but only the SEC encodings (33 or 65 bytes), not x-only."""
    return key_x(data) if len(data) in (33, 65) else None


def six_encodings(x: int):
    """The compressed, uncompressed and hybrid encodings of both points with x-coordinate x."""
    pt = lift_x(x)
    if pt is None:
        return []
    out = []
    for y in (pt[1], P - pt[1]):
        xb, yb = x.to_bytes(32, "big"), y.to_bytes(32, "big")
        par = y & 1
        out += [bytes([2 + par]) + xb, b"\x04" + xb + yb, bytes([6 + par]) + xb + yb]
    return out
