"""Генерира граничните Ed25519 вектори в CryptoConformance.ED25519_EDGE_CASES.

Чист Python по референтния код на RFC 8032 (без външни зависимости), за да е независим от провайдърите, които
тестваме. Пусни го отново, ако се смени домейнът или съобщението в CryptoConformance:

    python crypto-conformance/vectors/ed25519_edge_cases.py

Подписаният payload е DomainContext.signingPayload(message); той е фиксиран в checkDomainEncoding.
"""

import hashlib
import sys

sys.stdout.reconfigure(encoding="utf-8")

PAYLOAD = bytes.fromhex(
    "6d657474652f7369676d657474652f696e666f0100117369672f7369676e65642d7072656b6579"
    "000000010100000013636f6e666f726d616e6365206d657373616765"
)
SEED = hashlib.sha256(b"mette/conformance/ed25519-edge-cases").digest()

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)


def sha512(b):
    return hashlib.sha512(b).digest()


def inv(x):
    return pow(x, p - 2, p)


def recover_x(y, sign):
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * I % p
    assert (x * x - x2) % p == 0
    if x & 1 != sign:
        x = p - x
    return x


def add(P, Q):
    (x1, y1, z1, t1), (x2, y2, z2, t2) = P, Q
    a = (y1 - x1) * (y2 - x2) % p
    b = (y1 + x1) * (y2 + x2) % p
    c = t1 * 2 * d * t2 % p
    dd = z1 * 2 * z2 % p
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = add(Q, P)
        P = add(P, P)
        s >>= 1
    return Q


def encode(P):
    x, y, z, _ = P
    zi = inv(z)
    x, y = x * zi % p, y * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def decode(b):
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return (x, y, 1, x * y % p)


gy = 4 * inv(5) % p
B = (recover_x(gy, 0), gy, 1, recover_x(gy, 0) * gy % p)
# Точка от ред 8 (стандартната от наборите с малък ред).
T8 = decode(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
assert encode(mul(8, T8)) == encode((0, 1, 1, 0)) and encode(mul(4, T8)) != encode((0, 1, 1, 0))

h = sha512(SEED)
a = int.from_bytes(h[:32], "little")
a &= (1 << 254) - 8
a |= 1 << 254
prefix = h[32:]
A = mul(a, B)
A_bytes = encode(A)


def challenge(r_bytes, a_bytes):
    return int.from_bytes(sha512(r_bytes + a_bytes + PAYLOAD), "little") % L


def s_bytes(s):
    return int.to_bytes(s, 32, "little")


def nonce(i):
    return int.from_bytes(sha512(prefix + PAYLOAD + i.to_bytes(4, "little")), "little") % L


cases = []

# 1) обикновен подпис по RFC 8032
r = int.from_bytes(sha512(prefix + PAYLOAD), "little") % L
R_bytes = encode(mul(r, B))
S = (r + challenge(R_bytes, A_bytes) * a) % L
cases.append(("обикновен подпис", A_bytes, R_bytes + s_bytes(S), True))

# 2) S + L: същото уравнение, неканоничен S
cases.append(("S + L: неканоничен S", A_bytes, R_bytes + s_bytes(S + L), False))

# 3) R = rB + T8: минава само кофакторната проверка
R3 = encode(add(mul(r, B), T8))
cases.append(("R с компонент от ред 8", A_bytes, R3 + s_bytes((r + challenge(R3, A_bytes) * a) % L), False))

# 4-5) ключ A + T8: kT8 изчезва точно когато k се дели на 8
A_mixed = encode(add(A, T8))
cancelling = next(i for i in range(1000) if challenge(encode(mul(nonce(i), B)), A_mixed) % 8 == 0)
keeping = next(i for i in range(1000) if challenge(encode(mul(nonce(i), B)), A_mixed) % 8 != 0)
for name, i, valid in (
    ("ключ с компонент от ред 8, който тук се съкращава", cancelling, True),
    ("същият ключ, без съкращаване", keeping, False),
):
    ri = nonce(i)
    Ri = encode(mul(ri, B))
    cases.append((name, A_mixed, Ri + s_bytes((ri + challenge(Ri, A_mixed) * a) % L), valid))

# 6-8) R с малък ред и S = k·a: уравнението SB = R + kA важи кофакторно, но R трябва да се отхвърли
for name, R_small in (
    ("R = неутралната точка", encode((0, 1, 1, 0))),
    ("R от ред 8", encode(T8)),
    ("R = неутралната точка, неканонично кодирана", int.to_bytes(p + 1, 32, "little")),
):
    cases.append((name, A_bytes, R_small + s_bytes(challenge(R_small, A_bytes) * a % L), False))

for name, key, sig, valid in cases:
    print("        EdgeSignature(")
    print(f'            "{name}",')
    print(f'            "{key.hex()}",')
    print(f'            "{sig[:32].hex()}" +')
    print(f'                "{sig[32:].hex()}",')
    print(f"            valid = {'true' if valid else 'false'},")
    print("        ),")
