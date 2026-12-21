#!/usr/bin/env python3
"""
Deterministic Offline Wire-Header Verifier for VulcanRAT207 / ServerRs (50-byte frame).

Verified from static disassembly of Server64.dll:
  - 0x18003fc7f : 50-byte (0x32) header serializer
  - 0x18003fb78 : 50-byte header deserializer & decryptor
  - 0x18007ba8a : ChaCha20 wrapper (copies min(key_len, 14) bytes into 32B zero-padded key)
  - 0x18007b717 : DJB 8-byte-nonce ChaCha20 (state[12]=1, state[13]=0, state[14..15]=key[:8])
  - 0x18006217e : Magic check == 0x02072024 at offset 0x2E of wire frame

Because the per-packet key_len [0x00:0x04] and key_buf [0x04:0x12] travel in plaintext,
any passive sensor / PCAP analyst can decrypt bytes [0x12:0x32] without a shared secret
and deterministically verify magic == 0x02072024 (false-positive probability 2^-32).
"""
import struct
import sys

MAGIC_VULCAN207 = 0x02072024


def _rotl32(v: int, n: int) -> int:
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _qround(st: list[int], a: int, b: int, c: int, d: int) -> None:
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 7)


def djb_chacha20_xor(key32: bytes, nonce8: bytes, counter: int, data: bytes) -> bytes:
    """Exact replica of Server64.dll @ 0x18007b717 (DJB ChaCha20, state[13]=0)."""
    const = struct.unpack("<4I", b"expand 32-byte k")
    kw = struct.unpack("<8I", key32)
    nw = struct.unpack("<2I", nonce8)
    init = list(const) + list(kw) + [counter & 0xFFFFFFFF, 0, nw[0], nw[1]]
    st = init[:]
    for _ in range(10):
        _qround(st, 0, 4, 8, 12); _qround(st, 1, 5, 9, 13); _qround(st, 2, 6, 10, 14); _qround(st, 3, 7, 11, 15)
        _qround(st, 0, 5, 10, 15); _qround(st, 1, 6, 11, 12); _qround(st, 2, 7, 8, 13); _qround(st, 3, 4, 9, 14)
    ks = struct.pack("<16I", *[(st[i] + init[i]) & 0xFFFFFFFF for i in range(16)])
    return bytes(b ^ ks[i] for i, b in enumerate(data))


def verify_vulcanrat207_header(frame: bytes) -> dict | None:
    """Validate and parse a 50-byte VulcanRAT207 / ServerRs wire header."""
    if len(frame) < 50:
        return None
    key_len = struct.unpack_from("<I", frame, 0)[0]
    if key_len > 0x0E and key_len != 0:
        # Implementation clamps min(key_len, 14), reject wildly bogus values > 64 for sanity
        if key_len > 64:
            return None
    key_raw = frame[4 : 4 + min(key_len, 14)]
    body = frame[0x12:0x32]
    if key_len != 0:
        key32 = key_raw.ljust(32, b"\x00")
        nonce8 = key32[:8]
        plain = djb_chacha20_xor(key32, nonce8, 1, body)
    else:
        plain = body
    session_id, f_0c, cmd_id, payload_len, flags, seq, magic = struct.unpack("<QIIIIII", plain)
    if magic != MAGIC_VULCAN207:
        return None
    return {
        "matched": True,
        "magic": f"0x{magic:08x}",
        "key_len": key_len,
        "key_hex": key_raw.hex(),
        "session_id": f"0x{session_id:016x}",
        "field_0c": f_0c,
        "cmd_id": cmd_id,
        "payload_len": payload_len,
        "flags": flags,
        "seq": seq,
    }


def _self_test() -> None:
    # Construct synthetic valid VulcanRAT207 50-byte encrypted wire frame & verify round-trip
    test_key = b"k20261221test!"  # 14 bytes
    plain32 = struct.pack("<QIIIIII", 0x1122334455667788, 1, 0x101, 256, 0, 7, MAGIC_VULCAN207)
    key32 = test_key.ljust(32, b"\x00")
    enc32 = djb_chacha20_xor(key32, key32[:8], 1, plain32)
    wire_frame = struct.pack("<I", len(test_key)) + test_key + enc32
    parsed = verify_vulcanrat207_header(wire_frame)
    assert parsed is not None and parsed["magic"] == "0x02072024" and parsed["cmd_id"] == 0x101
    print("SELF-TEST PASSED:", parsed)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        raw = bytes.fromhex(sys.argv[1].strip())
        res = verify_vulcanrat207_header(raw)
        print(res if res else "NO MATCH")
    else:
        _self_test()
