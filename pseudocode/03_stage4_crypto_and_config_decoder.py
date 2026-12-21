#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stage 4 (Server64.dll / ServerRs) Defensive Static Crypto & Config Decoder.

Zero-dependency Python reference mirroring two verified static reverse-engineering
findings from Server64.dll (VulcanRAT207 Dec-2026 Rust iteration):

  1. Layer-1 Compile-Time Per-String AES-128-ECB Key Derivation (0x180062fb4 / 0x180062b81):
     - 727 callsites in .text (721 statically decoded, 99.17% coverage, 564 unique strings)
     - Each callsite supplies two 64-bit integer seeds packed little-endian into a 16-byte key,
       then decrypts AES-128-ECB blocks via CPUID bit-25 AES-NI or software fallback (0x180062beb).

  2. Layer-2 Periodic-Masked DJB ChaCha20 Config Block (0x180005fe3 -> 0x18006258c -> 0x18007b717):
     - Encrypted 2,708 B (0xa94) config block located at .data RVA 0x9f040 (file offset 0x9d440)
     - 64-byte periodic mask M at .rdata RVA 0x96041 (file offset 0x95241):
         M[i] = 0x00 if i % 3 == 0 else 0xFF   (repeating 00 FF FF pattern)
     - Keystream byte i in each 64 B block is masked by (ks[i] & M[i]) before XOR:
         P[64*b + i] = C[64*b + i] ^ (K[b, i] & M[i])
     - Consequence (Proposition 3): whenever i % 3 == 0, C[64*b + i] == P[64*b + i],
       leaking zero-padded plaintext boundaries directly inside the static .data section.

Usage (offline self-test, no malware sample required):
    python pseudocode/03_stage4_crypto_and_config_decoder.py
"""
from __future__ import annotations

import struct
from typing import Any

# Verified static offsets in Server64.dll (unpacked 672,256 B headless PE)
CONFIG_RVA = 0x9F040
CONFIG_FILE_OFFSET = 0x9D440
CONFIG_SIZE = 0xA94  # 2,708 bytes
MASK64_RVA = 0x96041
MASK64_FILE_OFFSET = 0x95241
KEY_SEED_MASTER = 0xD533696385D84A23  # 0x180005fe3 -> RVA 0x936a0 (file 0x928a0)


def build_periodic_mask64() -> bytes:
    """Reconstruct the exact 64-byte (00 FF FF repeating) mask from .rdata RVA 0x96041."""
    return bytes(0x00 if (i % 3 == 0) else 0xFF for i in range(64))


def derive_layer1_aes128_key(seed_lo: int, seed_hi: int) -> bytes:
    """Mirror 0x180062fb4: pack two 64-bit callsite seeds (LE) into a 16-byte AES-128 key."""
    return struct.pack("<QQ", seed_lo & 0xFFFFFFFFFFFFFFFF, seed_hi & 0xFFFFFFFFFFFFFFFF)


def _rotl32(v: int, n: int) -> int:
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _quarter_round(st: list[int], a: int, b: int, c: int, d: int) -> None:
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 7)


def _chacha20_djb_block(key32: bytes, nonce8: bytes, counter64: int) -> bytes:
    """Exact mirror of Server64.dll @ 0x18007b717 (DJB 8-byte nonce ChaCha20)."""
    if len(key32) != 32 or len(nonce8) != 8:
        raise ValueError("DJB ChaCha20 requires 32-byte key and 8-byte nonce")
    const = struct.unpack("<4I", b"expand 32-byte k")
    kw = struct.unpack("<8I", key32)
    nw = struct.unpack("<2I", nonce8)
    init = list(const) + list(kw) + [counter64 & 0xFFFFFFFF, (counter64 >> 32) & 0xFFFFFFFF, nw[0], nw[1]]
    st = init[:]
    for _ in range(10):
        _quarter_round(st, 0, 4, 8, 12)
        _quarter_round(st, 1, 5, 9, 13)
        _quarter_round(st, 2, 6, 10, 14)
        _quarter_round(st, 3, 7, 11, 15)
        _quarter_round(st, 0, 5, 10, 15)
        _quarter_round(st, 1, 6, 11, 12)
        _quarter_round(st, 2, 7, 8, 13)
        _quarter_round(st, 3, 4, 9, 14)
    return struct.pack("<16I", *((st[i] + init[i]) & 0xFFFFFFFF for i in range(16)))


def masked_djb_chacha20_xor(
    key32: bytes,
    nonce8: bytes,
    counter: int,
    data: bytes,
    mask64: bytes | None = None,
) -> bytes:
    """Symmetric static encoder/decoder mirroring 0x18006258c -> 0x18007b717."""
    m64 = build_periodic_mask64() if mask64 is None else mask64
    if len(m64) != 64:
        raise ValueError("mask64 must be exactly 64 bytes")
    out = bytearray(len(data))
    pos, ctr = 0, counter
    while pos < len(data):
        ks = _chacha20_djb_block(key32, nonce8, ctr)
        blen = min(64, len(data) - pos)
        for i in range(blen):
            out[pos + i] = data[pos + i] ^ (ks[i] & m64[i])
        pos += blen
        ctr += 1
    return bytes(out)


def _cstr(buf: bytes, offset: int, max_len: int) -> str:
    chunk = buf[offset : offset + max_len]
    nul = chunk.find(b"\x00")
    if nul != -1:
        chunk = chunk[:nul]
    return chunk.decode("utf-8", errors="replace")


def parse_serverrs_config_2708(plain: bytes) -> dict[str, Any]:
    """Parse verified field offsets of the 2,708-byte (0xa94) ServerRs config block."""
    if len(plain) < CONFIG_SIZE:
        raise ValueError(f"Expected >= {CONFIG_SIZE} bytes, got {len(plain)}")
    c2_slots = []
    for slot_idx in range(4):
        base = slot_idx * 0x10C
        c2_slots.append({
            "slot": slot_idx,
            "offset": f"0x{base:03x}",
            "endpoint": _cstr(plain, base, 0x100),
            "proto_raw": _cstr(plain, base + 0x100, 0x0C),
        })
    return {
        "c2_slots": c2_slots,
        "group_tag_0x430": _cstr(plain, 0x430, 0x40),
        "campaign_tag_0x630": _cstr(plain, 0x630, 0x40),
        "display_name_0x670": _cstr(plain, 0x670, 0x60),
        "service_name_0x6d4": _cstr(plain, 0x6D4, 0x60),
        "persist_dir_0x864": _cstr(plain, 0x864, 0xC0),
        "replay_trio_0x92c": _cstr(plain, 0x92C, 0x120),
        "run_flag_0xa80": struct.unpack_from("<I", plain, 0xA80)[0],
        "reconnect_ms_0xa84": struct.unpack_from("<I", plain, 0xA84)[0],
        "chunk_bytes_0xa88": struct.unpack_from("<I", plain, 0xA88)[0],
    }


def _self_test() -> None:
    """Offline verification using synthetic test vectors (no live C2 / malware sample)."""
    # 1. Verify Layer-1 seed packing matches little-endian 16-byte expansion
    k16 = derive_layer1_aes128_key(KEY_SEED_MASTER, KEY_SEED_MASTER)
    assert len(k16) == 16 and k16[:8] == k16[8:]

    # 2. Construct synthetic 2,708-byte config matching verified offsets
    synthetic = bytearray(CONFIG_SIZE)

    def put(off: int, val: bytes) -> None:
        synthetic[off : off + len(val)] = val

    for i in range(4):
        put(i * 0x10C, b"198[.]51[.]100[.]10:2222")  # defanged RFC 5737 placeholder
        put(i * 0x10C + 0x100, b"WS")
    put(0x430, b"1220")
    put(0x630, b"1220")
    put(0x670, b"USOPrivate Kit")
    put(0x6D4, b"USOPrivate")
    put(0x864, b"C:\\Program Files\\Common Files")
    put(0x92C, b"SkinInstaller.exe")
    struct.pack_into("<III", synthetic, 0xA80, 1, 300000, 4096)
    assert len(synthetic) == CONFIG_SIZE

    test_key32 = bytes(range(32))
    test_nonce8 = test_key32[:8]
    mask64 = build_periodic_mask64()

    ct = masked_djb_chacha20_xor(test_key32, test_nonce8, 1, bytes(synthetic), mask64)
    # Verify Proposition 3: every i % 3 == 0 inside each 64 B block equals plaintext verbatim
    for blk in range(0, CONFIG_SIZE, 64):
        for i in range(0, min(64, CONFIG_SIZE - blk), 3):
            assert ct[blk + i] == synthetic[blk + i], "Periodic-mask zero-leak invariant failed"

    # Verify exact lossless round-trip decryption & struct parsing
    pt = masked_djb_chacha20_xor(test_key32, test_nonce8, 1, ct, mask64)
    assert pt == bytes(synthetic)
    parsed = parse_serverrs_config_2708(pt)
    assert parsed["service_name_0x6d4"] == "USOPrivate"
    assert parsed["reconnect_ms_0xa84"] == 300000
    assert parsed["chunk_bytes_0xa88"] == 4096
    print("SELF-TEST PASSED: periodic mask invariant + 2,708 B config round-trip verified.")


if __name__ == "__main__":
    _self_test()
