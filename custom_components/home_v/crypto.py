"""
Custom DES + key derivation for Virtavo camera video stream decryption.

The camera uses a modified DES with two intentional differences from FIPS 46-3:
  1. PC-2 key schedule: position 35 = 46 (standard: 47)
  2. S-box S8: positions [27] and [31] are swapped

Video frames are encrypted per-NAL using 8 DES engines with stride-2 byte
selection and prime-based offset computation.
"""

from __future__ import annotations

import hashlib
import struct


# ============================================================================
# Key derivation (pw_seEncryption)
# ============================================================================


def _md5(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def _encode_5bit(byte_val: int) -> str:
    val = byte_val & 0x1F
    return chr(0x30 + val) if val < 10 else chr(0x37 + val)


def _hex_encode_lower(digest: bytes) -> str:
    result = []
    for b in digest:
        high = (b >> 4) & 0xF
        low = b & 0xF
        result.append(chr(high + 0x57) if b >= 0xA0 else chr(high | 0x30))
        result.append(chr(low + 0x57) if low >= 0xA else chr(low | 0x30))
    return "".join(result)


def pw_seEncryption(key1: str, key2: str) -> str:
    """Key derivation function. Returns 20-char string."""
    md5_1 = _md5(key1.encode("latin-1"))
    even = [_encode_5bit(md5_1[i]) for i in range(10)]

    min_len2 = min(len(key2), 24)
    hex_str = _hex_encode_lower(md5_1)
    temp = key2[:min_len2] + hex_str
    md5_input = temp[: min_len2 + 16]
    md5_2 = _md5(md5_input.encode("latin-1"))

    odd = [_encode_5bit(md5_2[i]) for i in range(10)]
    return "".join(even[i] + odd[i] for i in range(10))


def compute_des_keys(code1: str, code2: str, code3: str) -> list[bytes]:
    """Compute 8 DES keys from code strings."""
    combined = code2 + code3
    keys = []
    for i in range(8):
        start = i * 4
        key_str = combined[start: start + 8]
        if len(key_str) < 8:
            key_str = key_str.ljust(8, "\x00")
        keys.append(key_str.encode("latin-1"))
    return keys


# ============================================================================
# Custom DES tables
# ============================================================================

IP = [
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
    56, 48, 40, 32, 24, 16, 8, 0, 58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
]

FP = [
    39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25, 32, 0, 40, 8, 48, 16, 56, 24,
]

E = [
    31, 0, 1, 2, 3, 4, 3, 4, 5, 6, 7, 8, 7, 8, 9, 10, 11, 12,
    11, 12, 13, 14, 15, 16, 15, 16, 17, 18, 19, 20, 19, 20, 21, 22, 23, 24,
    23, 24, 25, 26, 27, 28, 27, 28, 29, 30, 31, 0,
]

P = [
    15, 6, 19, 20, 28, 11, 27, 16, 0, 14, 22, 25, 4, 17, 30, 9,
    1, 7, 23, 13, 31, 26, 2, 8, 18, 12, 29, 5, 21, 10, 3, 24,
]

PC1 = [
    56, 48, 40, 32, 24, 16, 8, 0, 57, 49, 41, 33, 25, 17, 9, 1,
    58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35,
    62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5,
    60, 52, 44, 36, 28, 20, 12, 4, 27, 19, 11, 3,
]

# CUSTOM PC-2: position 35 = 46 (standard would be 47)
PC2 = [
    13, 16, 10, 23, 0, 4, 2, 27, 14, 5, 20, 9, 22, 18, 11, 3, 25, 7,
    15, 6, 26, 19, 12, 1, 40, 51, 30, 36, 46, 54, 29, 39, 50, 44, 32, 46,
    43, 48, 38, 55, 33, 52, 45, 41, 49, 35, 28, 31,
]

ROTATIONS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# S-boxes (S8 has positions [27] and [31] swapped vs standard DES)
SBOXES = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
     4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
     0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
     13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
     10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
     4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
     9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
     1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    # S8 custom: [27]=11, [31]=2 (standard: [27]=2, [31]=11)
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
     7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]


# ============================================================================
# DES core
# ============================================================================


def _permute(block: int, table: list[int], output_bits: int) -> int:
    result = 0
    for i in range(output_bits):
        result |= ((block >> table[i]) & 1) << i
    return result


def _right_rotate_28(val: int, n: int) -> int:
    return ((val >> n) | (val << (28 - n))) & 0x0FFFFFFF


def _rev4(v: int) -> int:
    return ((v & 1) << 3) | ((v & 2) << 1) | ((v & 4) >> 1) | ((v & 8) >> 3)


def make_subkeys(key_64bit: int) -> list[int]:
    """Generate 16 round subkeys."""
    key_56 = _permute(key_64bit, PC1, 56)
    C = key_56 & 0x0FFFFFFF
    D = (key_56 >> 28) & 0x0FFFFFFF

    subkeys = []
    for round_num in range(16):
        C = _right_rotate_28(C, ROTATIONS[round_num])
        D = _right_rotate_28(D, ROTATIONS[round_num])
        CD = C | (D << 28)
        subkeys.append(_permute(CD, PC2, 48))
    return subkeys


def _f_function(R: int, subkey: int) -> int:
    expanded = _permute(R, E, 48)
    xored = expanded ^ subkey

    sbox_out = 0
    for i in range(8):
        chunk = (xored >> (i * 6)) & 0x3F
        row = ((chunk & 0x01) << 1) | ((chunk >> 5) & 0x01)
        col = _rev4((chunk >> 1) & 0x0F)
        val = SBOXES[i][row * 16 + col]
        sbox_out |= _rev4(val) << (i * 4)

    return _permute(sbox_out, P, 32)


def des_decrypt_block(block_64bit: int, subkeys: list[int]) -> int:
    """Decrypt a single 64-bit DES block."""
    permuted = _permute(block_64bit, IP, 64)
    L = permuted & 0xFFFFFFFF
    R = (permuted >> 32) & 0xFFFFFFFF

    for round_num in range(16):
        new_R = L ^ _f_function(R, subkeys[15 - round_num])
        L = R
        R = new_R

    combined = R | (L << 32)
    return _permute(combined, FP, 64)


def des_set_key(key_bytes: bytes) -> list[int]:
    """Set up DES subkeys from 8-byte key."""
    key_64 = struct.unpack("<Q", bytes(key_bytes[:8]))[0]
    return make_subkeys(key_64)


def des_decrypt_16(subkeys: list[int], data: bytearray, offset: int) -> None:
    """Decrypt 16 bytes at offset using stride-2 pattern (even bytes only)."""
    block_64 = 0
    for i in range(8):
        block_64 |= data[offset + i * 2] << (i * 8)

    decrypted = des_decrypt_block(block_64, subkeys)

    for i in range(8):
        data[offset + i * 2] = (decrypted >> (i * 8)) & 0xFF


def decrypt_slice_oneblock(
    data: bytearray, offset: int, length: int,
    primes: list[int], des_subkeys: list[list[int]],
    header_size_raw: int = 32, extra_stride: int = 0,
) -> None:
    """Decrypt a single slice NAL in-place (PassStreamSecurityOneBlock)."""
    if length < 0x21:
        return

    header_offset = (header_size_raw + 0xF) & 0x7F0
    remaining = length - header_offset
    if remaining <= 0:
        return

    stride = extra_stride + 0x200
    limit = remaining - 0x10

    byte_offset = 0
    while byte_offset < remaining:
        for eng_idx in range(8):
            prime = primes[eng_idx]
            if prime > 29:
                continue
            check_pos = header_offset + byte_offset + prime * 16
            if check_pos >= limit:
                continue
            abs_pos = offset + header_offset + byte_offset + prime * 16
            des_decrypt_16(des_subkeys[eng_idx], data, abs_pos)
        byte_offset += stride
