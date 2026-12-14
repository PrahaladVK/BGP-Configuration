"""Twofish block cipher, encryption only, for 128-bit keys.

Follows the Twofish specification (Schneier et al., 1998). EAX mode only
needs the forward direction, so decryption is left out.
"""

MASK32 = 0xFFFFFFFF
ROUNDS = 16

_Q_TABLES = (
    (
        (8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4),
        (14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13),
        (11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1),
        (13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10),
    ),
    (
        (2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5),
        (1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8),
        (4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15),
        (11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10),
    ),
)

_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01), (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_RS = (
    (0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
    (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
    (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
    (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03),
)
_MDS_POLY = 0x169
_RS_POLY = 0x14D


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK32


def _ror(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _ror4(x: int) -> int:
    return ((x >> 1) | (x << 3)) & 0xF


def _gf_mul(a: int, b: int, poly: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return result


def _make_q(t) -> tuple[int, ...]:
    out = []
    for x in range(256):
        a, b = x >> 4, x & 0xF
        a, b = a ^ b, (a ^ _ror4(b) ^ (8 * a)) & 0xF
        a, b = t[0][a], t[1][b]
        a, b = a ^ b, (a ^ _ror4(b) ^ (8 * a)) & 0xF
        a, b = t[2][a], t[3][b]
        out.append(16 * b + a)
    return tuple(out)


Q0, Q1 = _make_q(_Q_TABLES[0]), _make_q(_Q_TABLES[1])
# Which q permutation each of the three stages of h() applies to each byte, for a 128-bit key.
_H_STAGES = ((Q0, Q0, Q1), (Q1, Q0, Q0), (Q0, Q1, Q1), (Q1, Q1, Q0))


def _h_byte(byte: int, column: int, l0: bytes, l1: bytes) -> int:
    first, second, third = _H_STAGES[column]
    return third[second[first[byte] ^ l1[column]] ^ l0[column]]


def _mds_column(column: int, value: int) -> int:
    return sum(_gf_mul(_MDS[row][column], value, _MDS_POLY) << (8 * row) for row in range(4))


def _h(x: int, l0: bytes, l1: bytes) -> int:
    out = 0
    for column in range(4):
        out ^= _mds_column(column, _h_byte((x >> (8 * column)) & 0xFF, column, l0, l1))
    return out


def _rs_row(row: int, chunk: bytes) -> int:
    value = 0
    for col in range(8):
        value ^= _gf_mul(_RS[row][col], chunk[col], _RS_POLY)
    return value


class Twofish:
    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("only 128-bit keys are supported")
        m = [key[4 * i : 4 * i + 4] for i in range(4)]
        even, odd = (m[0], m[2]), (m[1], m[3])
        s = [bytes(_rs_row(row, key[8 * i : 8 * i + 8]) for row in range(4)) for i in range(2)]
        self._k = []
        for i in range(20):
            a = _h(0x01010101 * (2 * i), *even)
            b = _rol(_h(0x01010101 * (2 * i + 1), *odd), 8)
            self._k += [(a + b) & MASK32, _rol((a + 2 * b) & MASK32, 9)]
        # g() uses S in reverse order; precompute each byte's contribution.
        l0, l1 = s[1], s[0]
        self._g = [[_mds_column(col, _h_byte(x, col, l0, l1)) for x in range(256)] for col in range(4)]

    def _g_fn(self, x: int) -> int:
        g = self._g
        return g[0][x & 0xFF] ^ g[1][(x >> 8) & 0xFF] ^ g[2][(x >> 16) & 0xFF] ^ g[3][x >> 24]

    def encrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        k = self._k
        r = [int.from_bytes(block[4 * i : 4 * i + 4], "little") ^ k[i] for i in range(4)]
        for rnd in range(ROUNDS):
            t0 = self._g_fn(r[0])
            t1 = self._g_fn(_rol(r[1], 8))
            f0 = (t0 + t1 + k[2 * rnd + 8]) & MASK32
            f1 = (t0 + 2 * t1 + k[2 * rnd + 9]) & MASK32
            r = [_ror(r[2] ^ f0, 1), _rol(r[3], 1) ^ f1, r[0], r[1]]
        out = [r[(i + 2) % 4] ^ k[i + 4] for i in range(4)]
        return b"".join(w.to_bytes(4, "little") for w in out)
