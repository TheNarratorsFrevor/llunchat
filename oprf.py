"""Curve maths for the key node: a verifiable OPRF on edwards25519.

libsodium does the curve operations; only the protocol around them is ours. Unaudited.
"""

import hashlib
import secrets

import nacl.bindings as sodium

L = 2**252 + 27742317777372353535851937790883648493  # order of the group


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


# Proof that the node used its real key: log_G(key) == log_point(result).


def challenge(*points):
    return int.from_bytes(hashlib.sha512(b"llunchat dleq:" + b"".join(points)).digest(), "little") % L


def prove(secret, point):
    r, result = random_scalar(), mul(secret, point)
    c = challenge(base(secret), point, result, base(r), mul(r, point))
    return result, c, (r + c * secret) % L


def verify(key, point, result, c, s):
    if type(c) is not int or type(s) is not int:
        return False
    if not (0 < c < L and 0 < s < L and is_point(result)):
        return False
    commit_base = sub(base(s), mul(c, key))
    commit_point = sub(mul(s, point), mul(c, result))
    return c == challenge(key, point, result, commit_base, commit_point)
