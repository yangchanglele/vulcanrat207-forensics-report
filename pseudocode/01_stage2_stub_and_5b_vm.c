/* ============================================================================
 * Stage 1 -> Stage 2 Analytical Pseudocode (NON-COMPILABLE / READ-ONLY ANALYSIS)
 * Target:  20261221.exe (SkinInstaller.exe) -> Rainmeter.dll (rustdll.dll)
 * Family:  VulcanRAT207 / ServerRs (Dec 2026 iteration, Linker 14.52)
 * Anchors: .stub RSDS D:\Build\analplug\x64\Release\StubEx.pdb
 *          GUID 481ce378-18f2-4037-b4c4-9bbc9028088d
 *
 * Notice:  Static reverse-engineering reconstruction for threat hunting and
 *          YARA/EDR detection engineering. Contains no executable payload.
 * ============================================================================ */

#include <stdint.h>
#include <stddef.h>

/* ----------------------------------------------------------------------------
 * [Stage 1] 20261221.exe (legit SignPath-signed Rainmeter SkinInstaller.exe)
 * File SHA-256: 2f05f62e970cc03a5efb97baa7fe235724c741a1a2b692f5e0a3c09e206a82ad
 *
 * Minimal IAT surface: only KERNEL32 (SetErrorMode, GetCommandLineW, ExitProcess)
 * plus a single external business import: Rainmeter.dll!Ordinal#8.
 * ---------------------------------------------------------------------------- */
void stage1_entry_stub_0x1400012a0(void) {
    /* 0x140001283: rcx = command line pointer skipping executable path */
    const wchar_t *cmdline_args = skip_exe_name(GetCommandLineW());
    /* 0x14000128a: jmp qword ptr [rip + 0x1d8f] -> IAT[Rainmeter.dll!Ordinal#8] */
    Rainmeter_Ordinal_8(cmdline_args);
}

/* ----------------------------------------------------------------------------
 * [Stage 2a] Rainmeter.dll Custom .stub Section Page Protector
 * Disk PE .text characteristics = 0x40000020 (READ only; EXECUTE bit stripped).
 * DllMain entry points into tail section .stub at RVA 0x412d50.
 * ---------------------------------------------------------------------------- */
typedef struct _STUB_REGION_DESC {  /* 28 bytes per entry at RVA 0x412b05 */
    uint32_t rva_start;
    uint32_t region_size;
    uint32_t target_protect;        /* PAGE_EXECUTE_READ / PAGE_READONLY / PAGE_READWRITE */
    uint32_t reserved[4];
} STUB_REGION_DESC;

static const uint32_t STUB_REGION_TABLE_RVA = 0x00412b05;
static const size_t   STUB_REGION_COUNT     = 13;  /* 7 .text + 3 .rdata + 3 .data */

/* RVA 0x412d50 -> helper init_0x180412fe0 */
int stub_dllmain_0x180412d50(uint8_t *image_base, uint32_t reason, void *reserved) {
    static int initialized = 0;

    if (!initialized) {
        /* 1. Dynamically resolve kernel32!VirtualProtect without static .stub IAT */
        fn_VirtualProtect pVirtualProtect = stub_resolve_virtual_protect();

        /* 2. Restore memory protections for 13 sub-regions (.text / .rdata / .data) */
        const STUB_REGION_DESC *tbl =
            (const STUB_REGION_DESC *)(image_base + STUB_REGION_TABLE_RVA);
        for (size_t i = 0; i < STUB_REGION_COUNT; ++i) {
            uint32_t old_prot = 0;
            pVirtualProtect(
                image_base + tbl[i].rva_start,
                tbl[i].region_size,
                tbl[i].target_protect,
                &old_prot
            );
        }
        initialized = 1;
    }

    /* 3. Compute original Rust DLL entry point via constant subtraction:
     *    OEP_RVA = 0x395a - 0x0fba = 0x000029a0 */
    uint32_t oep_rva = 0x395aU - 0x0fbaU;
    fn_DllMain real_oep = (fn_DllMain)(image_base + oep_rva);
    return real_oep(image_base, reason, reserved);
}

/* ----------------------------------------------------------------------------
 * [Stage 2b] 5-Byte Fixed-Width Arithmetic Dispatch VM (RVA 0x0000ea00)
 * All 8 exports (A1..A5, NvSmartMaxNotifyAppHWND, run, vkEnumerateInstanceVersion)
 * eliminate static call xrefs by evaluating obfuscated 64-bit pointer arithmetic
 * inside fn_ea00 before performing an indirect jump.
 * ---------------------------------------------------------------------------- */
typedef struct _VM_INSN_5B {
    uint8_t b0;          /* encoded opcode byte 0 */
    uint8_t b1;          /* opcode XOR mask byte 1 -> op = (b0 ^ b1) - 0x10 */
    uint8_t dst_slot;    /* register slot index in stack frame (r8[dst]) */
    uint8_t src_slot;    /* operand slot index in stack frame (r8[src]) */
    uint8_t aux;         /* auxiliary modifier / shift / immediate selector */
} VM_INSN_5B;

void vm_eval_5byte_0x18000ea00(const VM_INSN_5B *code, size_t n_insns, uint64_t *regs) {
    for (size_t pc = 0; pc < n_insns; ++pc) {
        uint8_t op = (uint8_t)((code[pc].b0 ^ code[pc].b1) - 0x10U);
        uint8_t d  = code[pc].dst_slot;
        uint8_t s  = code[pc].src_slot;

        switch (op) {
            case 0x00: regs[d] = regs[d] + regs[s]; break;  /* ADD */
            case 0x01: regs[d] = regs[d] - regs[s]; break;  /* SUB */
            case 0x02: regs[d] = regs[d] ^ regs[s]; break;  /* XOR */
            case 0x03: regs[d] = regs[d] * regs[s]; break;  /* MUL */
            default:   /* auxiliary lane arithmetic */      break;
        }
    }
}

/* Export #8: vkEnumerateInstanceVersion @ RVA 0x14361
 * Legacy export name retained from Oct-2026 VulcanRAT207.A (Intel vulkaninfo-64). */
void export_vkEnumerateInstanceVersion_0x180014361(const wchar_t *cmdline_args) {
    uint64_t vm_regs[8];

    /* 0x180014365: runtime slot initialized during real DllMain (OEP 0x29a0) */
    vm_regs[0] = g_runtime_base_slot_0x180021ad8;
    vm_regs[1] = 0x511fa27bdba003e0ULL;   /* 0x180014374 */
    vm_regs[2] = 0x8181d57cd1e0a542ULL;   /* 0x180014382 */

    /* 0x18001439c: execute 2 fixed-width 5B VM instructions -> resolve target */
    VM_INSN_5B stub_bc[2] = { /* stack-constructed 10-byte bytecode */ };
    vm_eval_5byte_0x18000ea00(stub_bc, 2, vm_regs);

    /* 0x1800143a6: indirect jump to resolved loader routine */
    fn_stage2_loader target = (fn_stage2_loader)(uintptr_t)vm_regs[0];
    target(cmdline_args);
}

/* Resolved Stage 2 loader behavior (behavioral summary):
 * 1. GetModuleFileNameW() -> locate sibling hidden file "Rainmeter.bin" (542,948 B)
 * 2. CreateFileW() + ntdll!NtReadFile() -> read entire Stage 3 blob into memory
 * 3. VirtualAlloc() + VirtualProtect(RX) -> transfer control to Stage 3 offset 0x0000 */
