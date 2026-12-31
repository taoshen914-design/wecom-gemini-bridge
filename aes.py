"""Minimal pure-Python AES (128/192/256) block cipher, CBC helpers.

Implemented from FIPS-197 so the bridge runs with zero third-party
dependencies (handy on a phone / Termux / minimal Ubuntu). Correctness is
pinned by NIST test vectors in tests/test_bridge.py. Performance is fine
for WeCom callback payloads (small XML messages).
"""

def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r

def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF

_SBOX = []
for _i in range(256):
    _inv = 0 if _i == 0 else _gf_pow(_i, 254)
    _SBOX.append(_inv ^ _rotl8(_inv, 1) ^ _rotl8(_inv, 2) ^ _rotl8(_inv, 3) ^ _rotl8(_inv, 4) ^ 0x63)
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [1]
for _ in range(14):
    _RCON.append(_gf_mul(_RCON[-1], 2))

class AES:
    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("key must be 16/24/32 bytes")
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(self.nk, 4 * (self.nr + 1)):
            t = list(w[i - 1])
            if i % self.nk == 0:
                t = [_SBOX[t[1]] ^ _RCON[i // self.nk - 1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
            elif self.nk > 6 and i % self.nk == 4:
                t = [_SBOX[x] for x in t]
            w.append([w[i - self.nk][j] ^ t[j] for j in range(4)])
        self.w = w

    def _add_rk(self, s, rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= self.w[rnd * 4 + c][r]

    @staticmethod
    def _to_state(block):
        return [[block[c * 4 + r] for c in range(4)] for r in range(4)]

    @staticmethod
    def _from_state(s):
        return bytes(s[r][c] for c in range(4) for r in range(4))

    def encrypt_block(self, block: bytes) -> bytes:
        s = self._to_state(block)
        self._add_rk(s, 0)
        for rnd in range(1, self.nr + 1):
            s = [[_SBOX[s[r][c]] for c in range(4)] for r in range(4)]
            s = [[s[r][(c + r) % 4] for c in range(4)] for r in range(4)]
            if rnd < self.nr:
                for c in range(4):
                    a = [s[r][c] for r in range(4)]
                    s[0][c] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
                    s[1][c] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
                    s[2][c] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
                    s[3][c] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
            self._add_rk(s, rnd)
        return self._from_state(s)

    def decrypt_block(self, block: bytes) -> bytes:
        s = self._to_state(block)
        self._add_rk(s, self.nr)
        for rnd in range(self.nr - 1, -1, -1):
            s = [[s[r][(c - r) % 4] for c in range(4)] for r in range(4)]
            s = [[_INV_SBOX[s[r][c]] for c in range(4)] for r in range(4)]
            self._add_rk(s, rnd)
            if rnd > 0:
                for c in range(4):
                    a = [s[r][c] for r in range(4)]
                    s[0][c] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
                    s[1][c] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
                    s[2][c] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
                    s[3][c] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)
        return self._from_state(s)

def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    aes, out, prev = AES(key), b"", iv
    for i in range(0, len(data), 16):
        blk = bytes(x ^ y for x, y in zip(data[i:i + 16], prev))
        prev = aes.encrypt_block(blk)
        out += prev
    return out

def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    aes, out, prev = AES(key), b"", iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += bytes(x ^ y for x, y in zip(aes.decrypt_block(blk), prev))
        prev = blk
    return out
