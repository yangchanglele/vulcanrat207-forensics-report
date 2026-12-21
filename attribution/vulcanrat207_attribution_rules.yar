/*
 * Attribution-Grade YARA Rules: Silver Fox / TA4922 -> VulcanRAT207 (ServerRs)
 * Generated from verified static reverse engineering (2026-12-21)
 * Scope: Stage 2 Loader (Rainmeter.dll / rustdll.dll), Stage 3 Reflective Stub, Stage 4 Core (Server64.dll)
 */

rule APT_SilverFox_VulcanRAT207_Stage2_AnalplugStub_202612 {
    meta:
        description = "Detects VulcanRAT207 / Silver Fox Rust side-loading DLL with analplug StubEx.pdb protector"
        family      = "VulcanRAT207 / ServerRs"
        cluster     = "Silver Fox / TA4922"
        date        = "2026-12-21"
        confidence  = "very_high"
        reference   = "D:\\Build\\analplug\\x64\\Release\\StubEx.pdb"
    strings:
        $pdb_path   = "D:\\Build\\analplug\\x64\\Release\\StubEx.pdb" ascii nocase
        $rsds_guid  = { 52 53 44 53 78 E3 1C 48 F2 18 37 40 B4 C4 9B BC 90 28 08 8D }
        $exp_dll    = "rustdll.dll" ascii
        $exp_vk     = "vkEnumerateInstanceVersion" ascii
        $exp_nv     = "NvSmartMaxNotifyAppHWND" ascii
        $sec_stub   = ".stub" ascii
    condition:
        uint16(0) == 0x5A4D and (
            $pdb_path or
            $rsds_guid or
            ($exp_dll and $exp_vk and $exp_nv and $sec_stub)
        )
}

rule APT_SilverFox_VulcanRAT207_Stage3_HuffmanReflective_202612 {
    meta:
        description = "Detects VulcanRAT207 Stage 3 PIC reflective loader (ROR-13 PEB + 12-bit Huffman stream)"
        family      = "VulcanRAT207 / ServerRs"
        cluster     = "Silver Fox / TA4922"
        date        = "2026-12-21"
        confidence  = "very_high"
    strings:
        $huff_magic = { FE FA FF AE FF EE 77 FF }
        $ror13_seq  = { B9 B3 59 BE 06 E8 ?? ?? ?? ?? B9 4D 9C D0 EF }
        $ror13_free = { B9 89 04 15 1A E8 ?? ?? ?? ?? B9 8D 10 B7 F8 }
    condition:
        $huff_magic and ($ror13_seq or $ror13_free)
}

rule APT_SilverFox_VulcanRAT207_Stage4_ServerRs_Core_202612 {
    meta:
        description = "Detects unpacked/in-memory VulcanRAT207 ServerRs core payload (0x02072024 magic + dual BYOVD IOCTLs + ChaCha20 mask)"
        family      = "VulcanRAT207 / ServerRs"
        cluster     = "Silver Fox / TA4922"
        date        = "2026-12-21"
        confidence  = "very_high"
    strings:
        // 50-byte C2 wire header magic 0x02072024 in x64 mov/cmp instructions
        $magic_mov  = { C7 4? ?? 24 20 07 02 }
        $magic_cmp  = { 81 7? 20 24 20 07 02 }
        // Periodic 00 FF FF ChaCha20 config keystream mask
        $cfg_mask   = { 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF 00 FF FF }
        // Dual BYOVD IOCTL constants: PoisonX (0x22E010 / 0x22E008) & GoFly (0x12227A / 0x1221FA)
        $ioctl_px_k = { B9 10 E0 22 00 }
        $ioctl_px_p = { BA 08 E0 22 00 }
        $ioctl_gf_k = { BA 7A 22 12 00 }
        $ioctl_gf_f = { BA FA 21 12 00 }
        // Plaintext .rdata identifiers in Server64.dll
        $str_popup  = "analplugChatImgPopupImage" ascii
        $str_certv  = "TLS 1.3, server CertificateVerify" ascii
        $str_tg     = "ProxyIcon::paintEvent" ascii
    condition:
        (
            ($magic_mov and $magic_cmp) and
            ($cfg_mask or $str_popup or ($ioctl_px_k and $ioctl_gf_k))
        ) or (
            $str_popup and $cfg_mask and ($ioctl_px_k or $ioctl_px_p or $ioctl_gf_k or $ioctl_gf_f)
        ) or (
            $cfg_mask and $str_certv and $str_tg
        )
}
