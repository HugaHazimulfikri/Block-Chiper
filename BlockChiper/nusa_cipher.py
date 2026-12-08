#!/usr/bin/env python3
"""
NusaCipher - Aplikasi enkripsi berbasis teknik Block Cipher (untuk tugas/edukasi)

Spesifikasi:
- Ukuran blok   : 64 bit (dibagi 2 setengah 32 bit: L dan R)
- Struktur      : Jaringan Feistel, 12 ronde
- Fungsi ronde  : XOR kunci ronde -> S-box dinamis (turunan kunci)
                  -> rotasi bit -> penjumlahan modulo 2^32
- Key schedule  : PBKDF2-HMAC-SHA256 (salt acak) + ekspansi HMAC
- S-box         : permutasi 0..255 hasil Fisher-Yates yang di-seed dari kunci
- Mode operasi  : CBC + padding PKCS7
- Integritas    : HMAC-SHA256 (Encrypt-then-MAC)

Format output  : SALT(16) | IV(8) | CIPHERTEXT | TAG(32)

CATATAN: cipher ini dibuat untuk pembelajaran. Untuk sistem produksi gunakan AES.
"""
import argparse
import getpass
import hashlib
import hmac
import os
import sys

BLOCK = 8
ROUNDS = 12
MASK = 0xFFFFFFFF
ITER = 100_000


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


# ---------- Key schedule ----------
def expand(key, label, length):
    out, ctr = b"", 1
    while len(out) < length:
        out += hmac.new(key, label + ctr.to_bytes(4, "big"), hashlib.sha256).digest()
        ctr += 1
    return out[:length]


def make_sbox(seed):
    box = list(range(256))
    stream = expand(seed, b"sbox", 512)
    for i in range(255, 0, -1):  # Fisher-Yates
        j = int.from_bytes(stream[(255 - i) * 2:(255 - i) * 2 + 2], "big") % (i + 1)
        box[i], box[j] = box[j], box[i]
    return box


class NusaCipher:
    def __init__(self, password: bytes, salt: bytes):
        master = hashlib.pbkdf2_hmac("sha256", password, salt, ITER, 64)
        enc_key, self.mac_key = master[:32], master[32:]
        rk = expand(enc_key, b"round", ROUNDS * 4)
        self.rk = [int.from_bytes(rk[i * 4:i * 4 + 4], "big") for i in range(ROUNDS)]
        self.sbox = make_sbox(enc_key)
        inv = [0] * 256
        for i, v in enumerate(self.sbox):
            inv[v] = i
        self.inv_sbox = inv

    def _f(self, r, k):
        x = r ^ k
        x = (self.sbox[x >> 24] << 24 | self.sbox[(x >> 16) & 255] << 16 |
             self.sbox[(x >> 8) & 255] << 8 | self.sbox[x & 255])
        x = rotl(x, 13)
        return (x + rotl(k, 5)) & MASK

    def enc_block(self, b: bytes) -> bytes:
        L = int.from_bytes(b[:4], "big")
        R = int.from_bytes(b[4:], "big")
        for k in self.rk:
            L, R = R, L ^ self._f(R, k)
        return R.to_bytes(4, "big") + L.to_bytes(4, "big")  # swap terakhir

    def dec_block(self, b: bytes) -> bytes:
        L = int.from_bytes(b[:4], "big")
        R = int.from_bytes(b[4:], "big")
        for k in reversed(self.rk):
            L, R = R, L ^ self._f(R, k)
        return R.to_bytes(4, "big") + L.to_bytes(4, "big")


# ---------- Mode CBC + padding ----------
def pad(data):
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def unpad(data):
    n = data[-1]
    if n < 1 or n > BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError("Padding tidak valid")
    return data[:-n]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt(plain: bytes, password: str) -> bytes:
    salt, iv = os.urandom(16), os.urandom(BLOCK)
    c = NusaCipher(password.encode(), salt)
    data, prev, out = pad(plain), iv, b""
    for i in range(0, len(data), BLOCK):
        prev = c.enc_block(xor(data[i:i + BLOCK], prev))
        out += prev
    body = salt + iv + out
    tag = hmac.new(c.mac_key, body, hashlib.sha256).digest()
    return body + tag


def decrypt(blob: bytes, password: str) -> bytes:
    if len(blob) < 16 + BLOCK + BLOCK + 32:
        raise ValueError("Data terlalu pendek")
    salt, iv, ct, tag = blob[:16], blob[16:24], blob[24:-32], blob[-32:]
    c = NusaCipher(password.encode(), salt)
    if not hmac.compare_digest(tag, hmac.new(c.mac_key, blob[:-32], hashlib.sha256).digest()):
        raise ValueError("Kunci salah atau data rusak (HMAC tidak cocok)")
    prev, out = iv, b""
    for i in range(0, len(ct), BLOCK):
        blk = ct[i:i + BLOCK]
        out += xor(c.dec_block(blk), prev)
        prev = blk
    return unpad(out)


# ---------- Pengujian ----------
def self_test():
    print("== Uji round-trip ==")
    for msg in [b"", b"A", b"Halo Dunia!", b"x" * 100, bytes(range(256))]:
        assert decrypt(encrypt(msg, "rahasia"), "rahasia") == msg
    print("OK: semua pesan berhasil dienkripsi & didekripsi")

    print("== Uji kunci salah ==")
    try:
        decrypt(encrypt(b"tes", "benar"), "salah")
        print("GAGAL")
    except ValueError as e:
        print("OK:", e)

    print("== Uji avalanche effect (ubah 1 bit plaintext) ==")
    c = NusaCipher(b"kunci-uji", b"S" * 16)
    total, n = 0, 200
    for i in range(n):
        p = os.urandom(8)
        q = bytearray(p)
        q[i % 8] ^= 1 << (i % 8)
        diff = int.from_bytes(xor(c.enc_block(p), c.enc_block(bytes(q))), "big")
        total += bin(diff).count("1")
    print(f"Rata-rata bit berubah: {total / n:.2f} dari 64 ({total / n / 64 * 100:.1f}%)")

    print("== Uji nonce: pesan sama -> ciphertext beda ==")
    a, b = encrypt(b"sama", "k"), encrypt(b"sama", "k")
    print("OK" if a != b else "GAGAL")


def main():
    p = argparse.ArgumentParser(description="NusaCipher - enkripsi block cipher")
    p.add_argument("mode", choices=["enc", "dec", "test"])
    p.add_argument("-i", "--input")
    p.add_argument("-o", "--output")
    p.add_argument("-t", "--text", help="teks langsung (enc) / hex (dec)")
    a = p.parse_args()
    if a.mode == "test":
        return self_test()
    pw = getpass.getpass("Password: ")
    if a.mode == "enc":
        data = open(a.input, "rb").read() if a.input else a.text.encode()
        res = encrypt(data, pw)
        if a.output:
            open(a.output, "wb").write(res)
            print("Tersimpan:", a.output)
        else:
            print(res.hex())
    else:
        blob = open(a.input, "rb").read() if a.input else bytes.fromhex(a.text)
        res = decrypt(blob, pw)
        if a.output:
            open(a.output, "wb").write(res)
            print("Tersimpan:", a.output)
        else:
            print(res.decode(errors="replace"))


if __name__ == "__main__":
    sys.exit(main())
