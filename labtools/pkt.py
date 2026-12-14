"""Reads Packet Tracer 8 .pkt files.

A .pkt file is zlib-compressed XML, scrambled with two byte-wise XOR passes
around a Twofish-EAX encryption layer. Packet Tracer uses a fixed key and
nonce for .pkt files, so any copy of the app can open any file.
"""

import xml.etree.ElementTree as ET
import zlib

from labtools.twofish import Twofish

KEY = b"\x89" * 16
NONCE = b"\x10" * 16
BLOCK = 16
MASK128 = (1 << 128) - 1


class PktError(ValueError):
    """The file is not a Packet Tracer 8 .pkt file, or it is damaged."""


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def _double(block: bytes) -> bytes:
    n = int.from_bytes(block, "big") << 1
    if block[0] & 0x80:
        n ^= 0x87
    return (n & MASK128).to_bytes(BLOCK, "big")


def _cmac(cipher: Twofish, message: bytes) -> bytes:
    k1 = _double(cipher.encrypt(bytes(BLOCK)))
    k2 = _double(k1)
    blocks = [message[i : i + BLOCK] for i in range(0, len(message), BLOCK)] or [b""]
    last = blocks[-1]
    if len(last) == BLOCK:
        last = _xor(last, k1)
    else:
        last = _xor(last + b"\x80" + bytes(BLOCK - 1 - len(last)), k2)
    state = bytes(BLOCK)
    for block in blocks[:-1]:
        state = cipher.encrypt(_xor(state, block))
    return cipher.encrypt(_xor(state, last))


def _eax_decrypt(data: bytes) -> bytes:
    cipher = Twofish(KEY)
    ciphertext, tag = data[:-BLOCK], data[-BLOCK:]
    n = _cmac(cipher, bytes(BLOCK - 1) + b"\x00" + NONCE)
    h = _cmac(cipher, bytes(BLOCK - 1) + b"\x01")
    c = _cmac(cipher, bytes(BLOCK - 1) + b"\x02" + ciphertext)
    if _xor(_xor(n, h), c) != tag:
        raise PktError("authentication tag mismatch: not a Packet Tracer 8 file, or it is damaged")
    counter = int.from_bytes(n, "big")
    plain = bytearray()
    for i in range(0, len(ciphertext), BLOCK):
        keystream = cipher.encrypt((counter & MASK128).to_bytes(BLOCK, "big"))
        plain += _xor(ciphertext[i : i + BLOCK], keystream)
        counter += 1
    return bytes(plain)


def decode(data: bytes) -> bytes:
    """Returns the XML inside a .pkt file."""
    if len(data) <= BLOCK:
        raise PktError("file is too short")
    size = len(data)
    unscrambled = bytes(data[size - 1 - i] ^ ((size - i * size) & 0xFF) for i in range(size))
    decrypted = _eax_decrypt(unscrambled)
    size = len(decrypted)
    compressed = bytes(b ^ ((size - i) & 0xFF) for i, b in enumerate(decrypted))
    try:
        return zlib.decompress(compressed[4:])
    except zlib.error as exc:
        raise PktError(f"could not decompress: {exc}") from exc


def read(path) -> ET.Element:
    """Returns the root XML element of a .pkt file."""
    with open(path, "rb") as f:
        return ET.fromstring(decode(f.read()))
