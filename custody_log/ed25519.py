"""Ed25519 signatures, written out here so the tool stays dependency-free.

This follows RFC 8032 (EdDSA with Curve25519 and SHA-512) with the reference
formulas: extended twisted Edwards coordinates, a fixed base point, and the
standard sign and verify steps. It is checked against the RFC 8032 test
vectors in tests/test_ed25519.py.

Honest limits, also in the README: this is a small implementation written for
this project, not an audited crypto library. The maths is short enough to read
and it passes the RFC vectors, but for anything that matters to a court or a
client, sign with a reviewed library and verify with that library's
implementation.
"""
import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x, P - 2, P)


def _sha512(data):
    return hashlib.sha512(data).digest()


# Points are tuples (X, Y, Z, T) in extended coordinates.


def _identity():
    return (0, 1, 1, 0)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _double(p):
    x1, y1, z1, _t1 = p
    a = x1 * x1 % P
    b = y1 * y1 % P
    c = 2 * z1 * z1 % P
    d = -a
    e = (x1 + y1) * (x1 + y1) - a - b
    g = d + b
    f = g - c
    h = d - b
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar, point):
    result = _identity()
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _compress(point):
    x, y, z, _t = point
    zinv = _inv(z)
    x = x * zinv % P
    y = y * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(data):
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _base_point():
    y = 4 * _inv(5) % P
    x = _recover_x(y, 0)
    return (x, y, 1, x * y % P)


BASE = _base_point()


def _expand(secret):
    if len(secret) != 32:
        raise ValueError("an Ed25519 secret key is 32 bytes")
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(secret):
    a, _prefix = _expand(secret)
    return _compress(_mul(a, BASE))


def sign(secret, message):
    a, prefix = _expand(secret)
    public = _compress(_mul(a, BASE))
    r = int.from_bytes(_sha512(prefix + message), "little") % L
    r_point = _compress(_mul(r, BASE))
    k = int.from_bytes(_sha512(r_point + public + message), "little") % L
    s = (r + k * a) % L
    return r_point + int.to_bytes(s, 32, "little")


def verify(public, message, signature):
    """True when the signature is valid for this public key and message."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a_point = _decompress(public)
    if a_point is None:
        return False
    r_bytes = signature[:32]
    r_point = _decompress(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(_sha512(r_bytes + public + message), "little") % L
    left = _mul(s, BASE)
    right = _add(r_point, _mul(k, a_point))
    return _compress(left) == _compress(right)
