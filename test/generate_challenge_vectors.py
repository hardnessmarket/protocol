"""Reference for ChallengeVectors.t.sol and HashToCurveVectors.t.sol; no Solidity, RPC, or EVM required.

Every curve uses RFC 9380 hash_to_curve (random-oracle, `_RO_`) suites:
  secp256k1     secp256k1_XMD:SHA-256_SSWU_RO_    (RFC 9380 section 8.7)
  P-256         P256_XMD:SHA-256_SSWU_RO_         (RFC 9380 section 8.2)
  BN254 G1      BN254G1_XMD:SHA-256_SVDW_RO_      (new suite per RFC 9380 section 8.9, as in gnark-crypto)
  edwards25519  edwards25519_XMD:SHA-512_ELL2_RO_ (RFC 9380 section 8.5)
  BLS12-381 G1  BLS12381G1_XMD:SHA-256_SSWU_RO_   (RFC 9380 section 8.8.1, via py_ecc)
  BLS12-381 G2  BLS12381G2_XMD:SHA-256_SSWU_RO_   (RFC 9380 section 8.8.2, via py_ecc; x = x0 + x1*i)

The pure-Python suites below are checked against the published test vectors (RFC 9380 appendix J,
and gnark-crypto's BN254 vectors) before any challenge vector is printed.

In a temporary venv: pip install py-ecc==8.0.0
Run: python test/generate_challenge_vectors.py
"""
from hashlib import sha256, sha512

from py_ecc.bls.hash_to_curve import hash_to_G1, hash_to_G2
from py_ecc.optimized_bls12_381 import normalize


def expand_message_xmd(msg, dst, length, hash_fn):
    b_in_bytes, s_in_bytes = hash_fn().digest_size, hash_fn().block_size
    ell = -(-length // b_in_bytes)
    assert ell <= 255 and length <= 65535 and len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    b0 = hash_fn(bytes(s_in_bytes) + msg + length.to_bytes(2, 'big') + b'\x00' + dst_prime).digest()
    blocks = [hash_fn(b0 + b'\x01' + dst_prime).digest()]
    for i in range(2, ell + 1):
        mixed = bytes(x ^ y for x, y in zip(b0, blocks[-1]))
        blocks.append(hash_fn(mixed + bytes([i]) + dst_prime).digest())
    return b''.join(blocks)[:length]


def hash_to_field(msg, dst, p, hash_fn, count=2, L=48):
    uniform = expand_message_xmd(msg, dst, count * L, hash_fn)
    return [int.from_bytes(uniform[i * L:(i + 1) * L], 'big') % p for i in range(count)]


def inv0(x, p):
    return pow(x, p - 2, p)


def is_square(x, p):
    return pow(x, (p - 1) // 2, p) in (0, 1)


def sqrt(x, p):
    """Any square root; callers fix the sign."""
    x %= p
    if p % 4 == 3:
        r = pow(x, (p + 1) // 4, p)
    else:
        assert p % 8 == 5
        r = pow(x, (p + 3) // 8, p)
        if r * r % p != x:
            r = r * pow(2, (p - 1) // 4, p) % p
    assert r * r % p == x, 'not a square'
    return r


def sgn0(x):
    return x % 2


# --- Short Weierstrass y^2 = x^3 + A x + B, affine, None is the identity --------------------------

def w_add(P, Q, A, p):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        slope = (3 * x1 * x1 + A) * inv0(2 * y1, p) % p
    else:
        slope = (y2 - y1) * inv0(x2 - x1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    return x3, (slope * (x1 - x3) - y1) % p


def map_sswu(u, A, B, Z, p):
    """RFC 9380 section 6.6.2."""
    g = lambda x: (x ** 3 + A * x + B) % p
    tv1 = inv0(Z * Z * pow(u, 4, p) + Z * u * u, p)
    x1 = (-B * inv0(A, p)) * (1 + tv1) % p
    if tv1 == 0:
        x1 = B * inv0(Z * A, p) % p
    x2 = Z * u * u * x1 % p
    x, gx = (x1, g(x1)) if is_square(g(x1), p) else (x2, g(x2))
    y = sqrt(gx, p)
    if sgn0(u) != sgn0(y):
        y = -y % p
    return x, y


def map_svdw(u, A, B, Z, p):
    """RFC 9380 section 6.6.1."""
    g = lambda x: (x ** 3 + A * x + B) % p
    gz = g(Z)
    t = (3 * Z * Z + 4 * A) % p
    c3 = sqrt(-gz * t, p)
    if sgn0(c3):
        c3 = -c3 % p
    c4 = -4 * gz * inv0(t, p) % p
    tv1 = u * u * gz % p
    tv2 = (1 + tv1) % p
    tv1 = (1 - tv1) % p
    tv3 = inv0(tv1 * tv2, p)
    tv5 = u * tv1 * tv3 * c3 % p
    x1 = (-Z * inv0(2, p) - tv5) % p
    x2 = (-Z * inv0(2, p) + tv5) % p
    x3 = (Z + c4 * pow(tv2 * tv2 * tv3, 2, p)) % p
    if is_square(g(x1), p):
        x = x1
    elif is_square(g(x2), p):
        x = x2
    else:
        x = x3
    y = sqrt(g(x), p)
    if sgn0(u) != sgn0(y):
        y = -y % p
    return x, y


SECP_P = 2**256 - 2**32 - 977
SECP_ISO_A = 0x3f8731abdd661adca08a5558f0f5d272e953d363cb6f0e5d405447c01a444533
SECP_ISO_B = 1771
SECP_K = {  # RFC 9380 appendix E.1
    (1, 0): 0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa8c7,
    (1, 1): 0x7d3d4c80bc321d5b9f315cea7fd44c5d595d2fc0bf63b92dfff1044f17c6581,
    (1, 2): 0x534c328d23f234e6e2a413deca25caece4506144037c40314ecbd0b53d9dd262,
    (1, 3): 0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa88c,
    (2, 0): 0xd35771193d94918a9ca34ccbb7b640dd86cd409542f8487d9fe6b745781eb49b,
    (2, 1): 0xedadc6f64383dc1df7c4b2d51b54225406d36b641f5e41bbc52a56612a8c6d14,
    (3, 0): 0x4bda12f684bda12f684bda12f684bda12f684bda12f684bda12f684b8e38e23c,
    (3, 1): 0xc75e0c32d5cb7c0fa9d0a54b12a0a6d5647ab046d686da6fdffc90fc201d71a3,
    (3, 2): 0x29a6194691f91a73715209ef6512e576722830a201be2018a765e85a9ecee931,
    (3, 3): 0x2f684bda12f684bda12f684bda12f684bda12f684bda12f684bda12f38e38d84,
    (4, 0): 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffff93b,
    (4, 1): 0x7a06534bb8bdb49fd5e9e6632722c2989467c1bfc8e8d978dfb425d2685c2573,
    (4, 2): 0x6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f,
}


def secp_iso_map(P):
    if P is None:
        return None
    p, k = SECP_P, SECP_K
    x, y = P
    x_num = (k[1, 3] * x**3 + k[1, 2] * x**2 + k[1, 1] * x + k[1, 0]) % p
    x_den = (x**2 + k[2, 1] * x + k[2, 0]) % p
    y_num = (k[3, 3] * x**3 + k[3, 2] * x**2 + k[3, 1] * x + k[3, 0]) % p
    y_den = (x**3 + k[4, 2] * x**2 + k[4, 1] * x + k[4, 0]) % p
    if x_den == 0 or y_den == 0:
        return None
    return x_num * inv0(x_den, p) % p, y * y_num * inv0(y_den, p) % p


def h2c_secp256k1(msg, dst):
    p = SECP_P
    u0, u1 = hash_to_field(msg, dst, p, sha256)
    q0 = map_sswu(u0, SECP_ISO_A, SECP_ISO_B, p - 11, p)
    q1 = map_sswu(u1, SECP_ISO_A, SECP_ISO_B, p - 11, p)
    # iso_map is a homomorphism, so add on E' and map once (RFC 9380 section 6.6.3).
    return secp_iso_map(w_add(q0, q1, SECP_ISO_A, p))


P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b


def h2c_p256(msg, dst):
    p, a = P256_P, P256_P - 3
    u0, u1 = hash_to_field(msg, dst, p, sha256)
    return w_add(map_sswu(u0, a, P256_B, p - 10, p), map_sswu(u1, a, P256_B, p - 10, p), a, p)


BN_P = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47


def find_z_svdw(A, B, p):
    """RFC 9380 appendix H.1."""
    g = lambda x: (x ** 3 + A * x + B) % p
    h = lambda Z: -(3 * Z * Z + 4 * A) * inv0(4 * g(Z), p) % p
    ctr = 1
    while True:
        for z in (ctr, p - ctr):
            if g(z) == 0 or h(z) == 0 or not is_square(h(z), p):
                continue
            if is_square(g(z), p) or is_square(g(-z * inv0(2, p) % p), p):
                return z
        ctr += 1


BN_Z = find_z_svdw(0, 3, BN_P)


def h2c_bn254(msg, dst):
    p = BN_P
    u0, u1 = hash_to_field(msg, dst, p, sha256)
    return w_add(map_svdw(u0, 0, 3, BN_Z, p), map_svdw(u1, 0, 3, BN_Z, p), 0, p)


# --- edwards25519 ---------------------------------------------------------------------------------

ED_P = 2**255 - 19
ED_D = -121665 * inv0(121666, ED_P) % ED_P
ED_J = 486662
ED_IDENTITY = (0, 1)


def ed_add(P, Q):
    p = ED_P
    (x1, y1), (x2, y2) = P, Q
    t = ED_D * x1 * x2 * y1 * y2 % p
    return ((x1 * y2 + y1 * x2) * inv0(1 + t, p) % p, (y1 * y2 + x1 * x2) * inv0(1 - t, p) % p)


def map_ell2_curve25519(u):
    """RFC 9380 section 6.7.1 with J = 486662, K = 1, Z = 2."""
    p, J = ED_P, ED_J
    g = lambda x: (x ** 3 + J * x * x + x) % p
    x1 = -J * inv0(1 + 2 * u * u, p) % p
    if x1 == 0:
        x1 = -J % p
    x2 = (-x1 - J) % p
    if is_square(g(x1), p):
        x, y = x1, sqrt(g(x1), p)
        if sgn0(y) == 0:
            y = -y % p
    else:
        x, y = x2, sqrt(g(x2), p)
        if sgn0(y) == 1:
            y = -y % p
    return x, y


ED_C1 = sqrt(-486664, ED_P)
if sgn0(ED_C1):
    ED_C1 = ED_P - ED_C1


def map_ell2_edwards25519(u):
    """RFC 9380 section 6.8.2: Elligator 2 to curve25519, then the RFC 7748 birational map."""
    p = ED_P
    s, t = map_ell2_curve25519(u)
    if t == 0 or (s + 1) % p == 0:
        return ED_IDENTITY
    return ED_C1 * s * inv0(t, p) % p, (s - 1) * inv0(s + 1, p) % p


def h2c_edwards25519(msg, dst):
    u0, u1 = hash_to_field(msg, dst, ED_P, sha512)
    r = ed_add(map_ell2_edwards25519(u0), map_ell2_edwards25519(u1))
    for _ in range(3):  # h_eff = 8
        r = ed_add(r, r)
    return r


def h2c_bls12g1(msg, dst):
    x, y = normalize(hash_to_G1(msg, dst, sha256))
    return int(x), int(y)


def h2c_bls12g2(msg, dst):
    """Returns ((x0, x1), (y0, y1)), each coordinate as its real and imaginary Fp components."""
    x, y = normalize(hash_to_G2(msg, dst, sha256))
    return tuple(int(c) for c in x.coeffs), tuple(int(c) for c in y.coeffs)


SUITES = {
    'Secp256k1': (h2c_secp256k1, b'secp256k1_XMD:SHA-256_SSWU_RO_'),
    'P256': (h2c_p256, b'P256_XMD:SHA-256_SSWU_RO_'),
    'Bn254': (h2c_bn254, b'BN254G1_XMD:SHA-256_SVDW_RO_'),
    'Edwards25519': (h2c_edwards25519, b'edwards25519_XMD:SHA-512_ELL2_RO_'),
    'Bls12G1': (h2c_bls12g1, b'BLS12381G1_XMD:SHA-256_SSWU_RO_'),
    'Bls12G2': (h2c_bls12g2, b'BLS12381G2_XMD:SHA-256_SSWU_RO_'),
}

# Published vectors: RFC 9380 appendix J (msg "" and "abc"), and gnark-crypto for BN254.
PUBLISHED = {
    'Secp256k1': [
        (b'', 0xc1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346,
         0x64fa678e07ae116126f08b022a94af6de15985c996c3a91b64c406a960e51067),
        (b'abc', 0x3377e01eab42db296b512293120c6cee72b6ecf9f9205760bd9ff11fb3cb2c4b,
         0x7f95890f33efebd1044d382a01b1bee0900fb6116f94688d487c6c7b9c8371f6),
    ],
    'P256': [
        (b'', 0x2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4,
         0x8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415),
        (b'abc', 0x0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f,
         0x5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e),
    ],
    'Bn254': [
        (b'', 0xa976ab906170db1f9638d376514dbf8c42aef256a54bbd48521f20749e59e86,
         0x2925ead66b9e68bfc309b014398640ab55f6619ab59bc1fab2210ad4c4d53d5),
        (b'abc', 0x23f717bee89b1003957139f193e6be7da1df5f1374b26a4643b0378b5baf53d1,
         0x4142f826b71ee574452dbc47e05bc3e1a647478403a7ba38b7b93948f4e151d),
    ],
    'Edwards25519': [
        (b'', 0x3c3da6925a3c3c268448dcabb47ccde5439559d9599646a8260e47b1e4822fc6,
         0x09a6c8561a0b22bef63124c588ce4c62ea83a3c899763af26d795302e115dc21),
        (b'abc', 0x608040b42285cc0d72cbb3985c6b04c935370c7361f4b7fbdb1ae7f8c1a8ecad,
         0x1a8395b88338f22e435bbd301183e7f20a5f9de643f11882fb237f88268a5531),
    ],
    'Bls12G2': [
        (b'', (0x0141ebfbdca40eb85b87142e130ab689c673cf60f1a3e98d69335266f30d9b8d4ac44c1038e9dcdd5393faf5c41fb78a, 0x05cb8437535e20ecffaef7752baddf98034139c38452458baeefab379ba13dff5bf5dd71b72418717047f5b0f37da03d),
         (0x0503921d7f6a12805e72940b963c0cf3471c7b2a524950ca195d11062ee75ec076daf2d4bc358c4b190c0c98064fdd92, 0x12424ac32561493f3fe3c260708a12b7c620e7be00099a974e259ddc7d1f6395c3c811cdd19f1e8dbf3e9ecfdcbab8d6)),
        (b'abc', (0x02c2d18e033b960562aae3cab37a27ce00d80ccd5ba4b7fe0e7a210245129dbec7780ccc7954725f4168aff2787776e6, 0x139cddbccdc5e91b9623efd38c49f81a6f83f175e80b06fc374de9eb4b41dfe4ca3a230ed250fbe3a2acf73a41177fd8),
         (0x1787327b68159716a37440985269cf584bcb1e621d3a7202be6ea05c4cfe244aeb197642555a0645fb87bf7466b2ba48, 0x00aa65dae3c8d732d10ecd2c50f8a1baf3001578f71c694e03866e9f3d49ac1e1ce70dd94a733534f106d4cec0eddd16)),
    ],
}


def self_test():
    for curve, vectors in PUBLISHED.items():
        fn, suite = SUITES[curve]
        for msg, x, y in vectors:
            assert fn(msg, b'QUUX-V01-CS02-with-' + suite) == (x, y), (curve, msg)


def app_dst(curve):
    return b'HARDNESSMARKET_' + SUITES[curve][1]


def derive(curve, seed):
    """Curves.derive: hash_to_curve(seed || I2OSP(counter, 32)), retrying only on the identity."""
    fn = SUITES[curve][0]
    dst = app_dst(curve)
    counter = 0
    while True:
        point = fn(seed.to_bytes(32, 'big') + counter.to_bytes(32, 'big'), dst)
        if point is not None and point != ED_IDENTITY:
            return counter, point
        counter += 1


if __name__ == '__main__':
    self_test()
    print('published vectors ok; BN254 Z =', hex(BN_Z), '; edwards25519 c1 =', hex(ED_C1))
    mask = 2**256 - 1
    for curve in SUITES:
        print(curve, app_dst(curve).decode())
        for seed in (1, 2):
            counter, (x, y) = derive(curve, seed)
            print('  seed', seed, 'counter', counter)
            # Curves.Point order: real x, real y, then imaginary x, imaginary y (G2 only).
            words = [x, y] if isinstance(x, int) else [x[0], y[0], x[1], y[1]]
            print('  ', *(hex(w) for v in words for w in (v >> 256, v & mask)))
