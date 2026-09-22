/*
 * smartio_fw_offsets.h — SmartIO (t8140 / iPhone 16 Pro, iOS 26.0 / 23A341)
 *
 * ADAPTED from iOS 18.6.2 (22G100) via binary comparison:
 *   find_signatures.py + fw_dis.py + capstone 5.0.9
 * Triple-verified: byte signatures, instruction-level disassembly, MOVK/ADRP decode.
 *
 * Shift groups relative to 18.6.2:
 *   A) Scheduler/vectors: -0x6800
 *   B) Frame constructor / VM map: -0x2B0 / -0x294
 *   C) VA2PA / MMU map: -0x1D8
 *   D) memcpy: -0x63DC (separate compilation unit)
 *   E) Data: mostly unchanged; patchbay TLV +9 bytes; hb_ctx_addr -0x10
 *
 * ⚠ All static values; Phase-1 six read-only probes must pass before live use.
 */

#ifndef SMARTIO_FW_OFFSETS_H
#define SMARTIO_FW_OFFSETS_H

/* ---- Firmware identification ----
 * RTKit version string ABSENT in iOS 26.0 firmware (was "RTKit-2784.140.9" at 0x1b3ec).
 * Carveout verification uses structural fallback: patchbay TLV + page table L1 + watermark.
 * See verify_carveout_26() in silentIO.m. */
#define FW_VERSION_STRING_VM    0           /* UNAVAILABLE — use fallback */
#define FW_VERSION_STRING_VAL   ""
#define FW_IDENTIFY_USE_FALLBACK 1

/* ---- patchbay TLV area (format: 4-byte tag + u32 size + value) ---- */
#define FW_PATCHBAY_VM          0x43000ULL  /* base unchanged */
#define FW_PATCHBAY_SLIDE_VM    0x43025ULL  /* was 0x4301c; +9 from new "RTLL" TLV entry */

/* ---- Page tables (standard ARMv8 three-level, 16KB pages) ---- */
#define FW_PAGE_TABLES_VM       0x22000ULL  /* _rtk_page_tables pool, 132KB (0x21000) */
#define FW_PAGE_TABLES_SIZE     0x21000ULL
#define FW_PAGE_MASK            0x3FFFULL
#define PTE_L3_OUT_MASK         0xFFFFFFFFC000ULL
#define PTE_PROTO               0x403ULL    /* Valid|table|AF */
#define TCR_TSZ                 30
#define PAGE_SHIFT_FW           14
#define PAGE_MASK_FW            0x3FFFULL

/* ---- Key data structures ---- */
#define FW_MMU_CONFIG_VM        0x1126f0ULL /* __mmu_config (runtime zeros) */
#define FW_CURRENT_THREADS_VM   0x1cfd8ULL  /* __rtk_current_threads */
#define THREAD_SAVED_FRAME_OFF  0x48

/* ⚠ WATERMARK FIX — upstream had 0x7777777777007777, but disassembly proves:
 *   mov  x8, #0x7777777777777777
 *   movk x8, #0x7700, lsl #0       (encoding 0xf28ee008, identical both FW)
 * Result = 0x7777777777777700. Titan uses this value too.
 * Using the wrong watermark → zero frame hits → silent failure. */
#define FRAME_WATERMARK         0x7777777777777700ULL

/* ---- Thread saved frame layout (Unicorn-verified, identical 18.6.2 ↔ 26.0) ---- */
#define FRAME_SIZE              0x350
#define FRAME_SIZE_CTX          0x348
#define FRAME_ELR               0x100
#define FRAME_SPSR              0x108
#define FRAME_CPACR             0x110
#define FRAME_FPSR_FPCR         0x118
#define FRAME_X30               0xF0
#define FRAME_SP                0xF8        /* context-switch only; DO NOT overwrite */
#define FRAME_FAR               0x328
#define FRAME_PAR               0x330
#define FRAME_ESR               0x338
#define FRAME_FAR_PAR_ESR       FRAME_FAR
#define FRAME_GPR_BASE          0x0

/* ---- __hb_context (Route-B / hibernate; main chain does not need) ---- */
#define FW_HB_CONTEXT_VM        0x43230ULL
#define HB_SP_OFF               0xc8
#define HB_SCTLR_OFF            0xe0
#define HB_TCR_OFF              0xf0
#define HB_TTBR0_OFF            0x100
#define HB_TTBR1_OFF            0x108
#define HB_VBAR_OFF             0x110
#define FW_ARM_HB_CTX_ADDR_VM   0x43558ULL  /* was 0x43568; -0x10 */
#define FW_ARM_RESUME_VM        0x22c0ULL   /* was 0x8ba0; -0x68E0 */

/* ---- Code primitives (verified by disassembly comparison) ---- */
#define FW_MEMCPY_VM            0x140cULL   /* was 0x77e8; -0x63DC */
#define FW_ERET_LOADER_VM       0x1e30ULL   /* was 0x8630; -0x6800 */
#define FW_DEAD_LOOP_VM         0x2040ULL   /* was 0x8840; -0x6800 */
#define FW_DCACHE_OP_POC_VM     0x2058ULL   /* was 0x8858; -0x6800 */
#define FW_VA2PA_VM             0x14d6cULL  /* was 0x14f44; -0x1D8 */
#define FW_RTK_MMU_MAP_VM       0x143a0ULL  /* was 0x14578; -0x1D8 */
#define FW_RTK_VM_MAP_MEM_VM   0xb4c4ULL   /* was 0xb758; -0x294 */
#define FW_ARCH_VECTORS_VM      0x1800ULL   /* was 0x8000; -0x6800 */

/* ---- Device tree MMIO (hardware addresses, unchanged) ---- */
#define SIO_MMIO0_PA            0x175E00000ULL
#define SIO_MMIO1_PA            0x175850000ULL
#define DART_SIO_PA             0x175060000ULL

/* ---- Runtime layout parameters (unchanged) ---- */
#define FW_CARVEOUT_MAP_SIZE    0x200000ULL
#define FW_IMAGE_SIZE_MAX       0x180000ULL
#define FW_PROBE_OFFSET         0x17FF00ULL
#define FW_SCRATCH_OFFSET       0x17FEF0ULL

#endif /* SMARTIO_FW_OFFSETS_H */
