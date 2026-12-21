/* ============================================================================
 * Stage 4 Analytical Pseudocode (NON-COMPILABLE / READ-ONLY ANALYSIS)
 * Target:  Server64.dll (ServerRs Rust x64 core, 672,256 B unpacked)
 *          SHA-256: 9af2010ccf6d4f10fbf40ac242972af36710db8a01cbd7469836efcd5d82ffec
 *          Imphash: e070d32733adc769d47136d139b1d5e2
 *
 * Scope:   (1) Minimal 4-header RFC 6455 WebSocket upgrade fingerprint
 *          (2) 50-byte (0x32) wire header encode/decode + DJB ChaCha20 quirk
 *          (3) High-level defensive summary of BYOVD dispatch, 14-process
 *              anti-analysis watchlist, and Telegram tdata collection logic
 *              (non-weaponized; kernel/exploit primitives omitted).
 * ============================================================================ */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ----------------------------------------------------------------------------
 * [1] Outer Minimal WebSocket Upgrade Request (0x08f67 .. 0x092a7)
 * Detection anchor: omits standard browser headers (User-Agent, Origin,
 * Accept-Encoding, Pragma) and connects directly to bare IPv4 Host:port.
 * ---------------------------------------------------------------------------- */
void build_minimal_ws_upgrade_0x08f67(char *out_http, const char *c2_host_port, const char *ws_key_b64) {
    /* Optional developer override via env SERVER_RS_WS_PATH; defaults to "/" */
    const char *ws_path = getenv_or_default("SERVER_RS_WS_PATH", "/");
    format_http(
        out_http,
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n",
        ws_path, c2_host_port, ws_key_b64
    );
}

/* ----------------------------------------------------------------------------
 * [2] Inner 50-Byte (0x32) Wire Protocol Header & Deterministic Verification
 * Functions:
 *   0x18003fc7f -> frame header encoder
 *   0x18003fb78 -> frame header decoder
 *   0x18007ba8a -> ChaCha20 wrapper (constructs 12B nonce buffer, calls 0x18007b717)
 *   0x18007b717 -> DJB ChaCha20 core (state[12]=1, forces state[13]=0, uses nonce[:8]!)
 *   0x18006217e -> strict magic check against 0x02072024 (LE: 24 20 07 02)
 * ---------------------------------------------------------------------------- */
#define VULCANRAT207_MAGIC  0x02072024U   /* 10 hardcoded occurrences in .text */

typedef struct __attribute__((packed)) _VULCAN207_WIRE_HEADER {
    uint32_t key_len;        /* 0x00..0x03 plaintext; 0 = unencrypted body; else clamped to 14 */
    uint8_t  key_buf[14];    /* 0x04..0x11 plaintext per-packet key material */
    /* --- 32-byte encrypted control segment [0x12..0x31] --- */
    uint64_t session_id;     /* 0x12..0x19 */
    uint32_t field_0c;       /* 0x1A..0x1D */
    uint32_t cmd_id;         /* 0x1E..0x21 */
    uint32_t payload_len;    /* 0x22..0x25 */
    uint32_t flags;          /* 0x26..0x29 */
    uint32_t seq;            /* 0x2A..0x2D */
    uint32_t magic;          /* 0x2E..0x31 must decrypt to 0x02072024 */
} VULCAN207_WIRE_HEADER;     /* sizeof == 50 bytes (0x32) */

/* Code Authorship Quirk (0x18007ba8a -> 0x18007b717):
 * Caller allocates 12 B nonce, but 0x18007b717 initializes DJB 8 B layout:
 *   state[0..3]  = "expand 32-byte k"
 *   state[4..11] = key32 (per-packet key zero-padded to 32 B)
 *   state[12]    = 1   (initial 32-bit block counter)
 *   state[13]    = 0   (upper counter word forced to zero; upper 4 B of nonce dropped)
 *   state[14..15]= key32[0..7] (first 8 B of zero-padded per-packet key)
 */
int verify_wire_header_0x18003fb78(const uint8_t frame[50], VULCAN207_WIRE_HEADER *out) {
    uint32_t key_len = read_u32_le(frame + 0);
    if (key_len > 64U) return 0;

    uint8_t body[32];
    memcpy(body, frame + 0x12, 32);

    if (key_len != 0U) {
        uint8_t key32[32] = {0};
        uint32_t copy_n = (key_len < 14U) ? key_len : 14U;
        memcpy(key32, frame + 4, copy_n);
        /* Blue-team breakthrough: no pre-shared master key required for PCAP detection */
        djb_chacha20_xor_0x18007b717(key32, /*nonce8=*/key32, /*ctr=*/1, /*s13=*/0, body, 32);
    }

    /* 0x18006217e: deterministic family validation (random FP rate = 2^-32 ~= 2.33e-10) */
    uint32_t magic = read_u32_le(body + 28);
    if (magic != VULCANRAT207_MAGIC) return 0;

    memcpy(out, frame, 18);
    memcpy(((uint8_t *)out) + 18, body, 32);
    return 1;
}

/* ----------------------------------------------------------------------------
 * [3] Defensive Behavioral Control-Flow Summary (EDR / YARA Telemetry Anchors)
 * Non-functional schematic pseudocode; all exploit/driver IOCTL internals omitted.
 * ---------------------------------------------------------------------------- */

/* 14 verified anti-analysis process names recovered from Server64.dll .rdata */
static const char *ANTI_ANALYSIS_WATCHLIST[14] = {
    "procexp.exe",      "qmhunt.exe",       "procexp64.exe",   "x32dbg.exe",
    "userassistview.exe", "lastactivityview.exe", "tcpview64.exe", "x64dbg.exe",
    "ProcessHacker.exe", "autoruns.exe",    "tcpview.exe",     "handle.exe",
    "ollydbg.exe",      "Procmon64.exe"
};

/* Dual-BYOVD Fallback Telemetry Pattern (for Sysmon Event 6 / EDR IOCTL rules):
 *   Primary  (0x1800667b3): \\.\{F8284233-48F4-4680-ADDD-F8284233} (PoisonX)
 *                           IOCTL 0x22E010 (process termination), 0x22E008 @ 0x180067acb (port reg)
 *   Fallback (0x180066844): \\.\GoFly (GoFly64.sys, Nanjing Siyanrui signed)
 *                           IOCTL 0x12227A (4-byte PID termination), 0x1221FA @ 0x18002ba99 (loop)
 */
void defensive_summary_byovd_fallback_flow(uint32_t target_pid) {
    if (open_device_handle("\\\\.\\{F8284233-48F4-4680-ADDD-F8284233}")) {
        /* 0x1800667b3 -> DeviceIoControl(..., 0x22E010, &target_pid, ...) */
        return;
    }
    if (open_device_handle("\\\\.\\GoFly")) {
        /* 0x180066844 -> DeviceIoControl(..., 0x12227A, &target_pid, 4, ...) */
        return;
    }
}

/* Plugin Command Dispatcher Telemetry (17 verified x* plugin namespaces):
 *   xscreen (DXGI/D3D11 + NVENC/AMF/QSV/x264 + PrivacyScreenClass + BlockInput)
 *   xvideo / xchat (ServerRsChatWnd) / xkeylog / CutActiveRs (C:\Windows\PLA\temp)
 *   xfile / xshell / xproxy / xjoin / xregistry / xservice / xtask / xsoft
 *   xevlog (ClearEventLogW) / xnetstat (WFP BlockAllTrafficSession / NetstatBlockSession)
 *   xprocess / xwindow / xtginfo (rar.exe -m5 on <=5 Telegram tdata sessions + ProxyIcon patch)
 */
