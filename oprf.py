"""Curve maths for the key nodes: a 2-of-3 verifiable OPRF on edwards25519.

libsodium does the curve operations; only the protocol around them is ours. Unaudited.
"""

import hashlib
import secrets

import nacl.bindings as sodium

L = 2**252 + 27742317777372353535851937790883648493  # order of the group
NODES = (1, 2, 3)
THRESHOLD = 2


def random_scalar():
    return secrets.randbelow(L - 1) + 1


def to_bytes(n):
    return (n % L).to_bytes(32, "little")


def base(n):
    return sodium.crypto_scalarmult_ed25519_base_noclamp(to_bytes(n))


def mul(n, point):
    return sodium.crypto_scalarmult_ed25519_noclamp(to_bytes(n), point)


add = sodium.crypto_core_ed25519_add
sub = sodium.crypto_core_ed25519_sub


def is_point(point):
    return len(point) == 32 and sodium.crypto_core_ed25519_is_valid_point(point)


def hash_point(data):
    h = hashlib.sha512(b"llunchat point:" + data).digest()
    return add(
        sodium.crypto_core_ed25519_from_uniform(h[:32]),
        sodium.crypto_core_ed25519_from_uniform(h[32:]),
    )


# Secret sharing. A secret is f(0) for a random line f; node i holds f(i).


def split(secret):
    slope = random_scalar()
    return {i: (secret + slope * i) % L for i in NODES}


def weights(ids, at=0):
    """What to multiply each share by so that they add up to f(at)."""
    out = {}
    for i in ids:
        out[i] = 1
        for j in ids:
            if j != i:
                out[i] = out[i] * (j - at) * pow(j - i, -1, L) % L
    return out


def join(shares, at=0):
    return sum(w * shares[i] for i, w in weights(shares, at).items()) % L


def join_points(points):
    first, *rest = (mul(w, points[i]) for i, w in weights(points).items())
    for point in rest:
        first = add(first, point)
    return first


# Proof that a node used its real share: log_G(key) == log_point(result).


def challenge(*points):
    return int.from_bytes(hashlib.sha512(b"llunchat dleq:" + b"".join(points)).digest(), "little") % L


def prove(share, point):
    r, result = random_scalar(), mul(share, point)
    c = challenge(base(share), point, result, base(r), mul(r, point))
    return result, c, (r + c * share) % L


def verify(key, point, result, c, s):
    if type(c) is not int or type(s) is not int:
        return False
    if not (0 < c < L and 0 < s < L and is_point(result)):
        return False
    commit_base = sub(base(s), mul(c, key))
    commit_point = sub(mul(s, point), mul(c, result))
    return c == challenge(key, point, result, commit_base, commit_point)
