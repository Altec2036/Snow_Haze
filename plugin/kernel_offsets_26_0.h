/*
 * kernel_offsets_26_0.h — XNU kernel structure offsets for iOS 26.0 (23A341)
 *
 * Target: iPhone 16 Pro (iPhone17,1 / A18 Pro / t8140)
 * XNU version: xnu-12377.2.8~1/RELEASE_ARM64_T8140
 * KernelManagement: host-487.0.4
 * SPTM device: YES (A15+ GXF architecture, no direct TTBR writes from EL1)
 *
 * Sources:
 *   - Binary analysis of kernelcache_26.0.macho (73.3 MB MH_FILESET, 299 kexts)
 *   - XNU xnu-12377.1.9 public source (task.h, vm_map_xnu.h, pmap.h)
 *   - kaffeindecaf/kernel-deltas offset tracking
 *   - Disassembly of pmap_switch_internal (VA=0xfffffff008395ba8)
 *   - Statistical analysis: MRS TPIDR_EL1 chains, PAC-signed field scan
 *
 * Date: 2026-09-22
 *
 * Note: All VA addresses are pre-KASLR-slide. Add runtime slide for live use.
 * PAC-signed fields require AUTDA to dereference (discriminator in comments).
 */

#ifndef KERNEL_OFFSETS_26_0_H
#define KERNEL_OFFSETS_26_0_H

/* ======== Global Symbol Addresses (pre-KASLR) ======== */

/* kernel_pmap: the kernel's pmap structure
 * In __common section of com.apple.kernel
 * 155 ADRP xrefs confirm this address */
#define KSYM_KERNEL_PMAP       0xfffffff00b2d8530ULL

/* kernel_pmap->ttep: the kernel page table physical address (PA)
 * Read at runtime: *(uint64_t*)(KSYM_KERNEL_PMAP + 8 + slide)
 * Equivalent to cpu_ttep but via pmap struct rather than standalone global.
 * cpu_ttep global not located (arm_vm_init strings absent from kernel image;
 * on SPTM devices, VM init may be in SPTM firmware). */
#define KSYM_KERNEL_PMAP_TTEP  (KSYM_KERNEL_PMAP + 0x8)

/* allproc: head of the process list (LIST_HEAD)
 * In __common section, 424 ADRP xrefs (highest in the proc globals page) */
#define KSYM_ALLPROC           0xfffffff00b2f10e0ULL

/* ======== Structure Offsets ======== */

/* --- thread_t (from TPIDR_EL1) --- */
#define KOFF_THREAD_TASK       0x1a8   /* thread->task (plain LDR, 449 refs) */
#define KOFF_THREAD_MAP        0x3f8   /* thread->map (vm_map*, used in pmap_switch callers) */

/* --- task_t --- */
/* task->map: PAC-signed (220 AUTDA refs), discriminator varies by callsite */
#define KOFF_TASK_MAP          0x28    /* vm_map_t XNU_PTRAUTH_SIGNED_PTR("task.map") */
#define KOFF_TASK_BSD_INFO     0xd0    /* task->bsd_info (proc_t, from short accessor funcs) */
#define KOFF_TASK_ITK_SPACE    0x310   /* task->itk_space (PAC-signed, 114 refs) */

/* --- vm_map --- */
/* vm_map layout (xnu-12377): lck_rw_t(0x10) + vm_map_header(0x30) + pmap */
#define KOFF_VM_MAP_HDR        0x10    /* vm_map->hdr (vm_map_header) */
/* vm_map->pmap: PAC-signed, discriminator 0x250c (239 MOVK refs)
 * Confirmed by pmap_switch_internal disassembly: LDR x16, [Xn, #0x40]; AUTDA */
#define KOFF_VM_MAP_PMAP       0x40    /* pmap_t XNU_PTRAUTH_SIGNED_PTR (143 PAC refs) */

/* --- pmap (SPTM variant, osfmk/arm64/sptm/pmap/pmap.h) --- */
/* struct pmap { tt_entry_t *tte; pmap_paddr_t ttep; vm_map_address_t min, max; ... } */
#define KOFF_PMAP_TTE          0x0     /* pmap->tte (virtual address of root TT) */
#define KOFF_PMAP_TTEP         0x8     /* pmap->ttep (physical address of root TT) */
#define KOFF_PMAP_MIN          0x10    /* pmap->min */
#define KOFF_PMAP_MAX          0x18    /* pmap->max */
#define KOFF_PMAP_NESTED_PMAP  0x20    /* pmap->nested_pmap (pointer, accessed in pmap_switch) */
#define KOFF_PMAP_ASID_FIELD   0x7c    /* pmap ASID/generation (halfword, from pmap_switch) */

/* --- proc --- */
#define KOFF_PROC_PID          0x60    /* proc->p_pid (from kernel-deltas) */
#define KOFF_PROC_FD           0xd0    /* proc->p_fd (from kernel-deltas) */
#define KOFF_PROC_STRUCT_SIZE  0x750   /* sizeof(struct proc) (from kernel-deltas) */

/* ======== SPTM Interface ======== */

/* SPTM dispatcher entry point (in __TEXT_BOOT_EXEC) */
#define KSYM_SPTM_DISPATCH     0xfffffff00afb91fcULL

/* SPTM function indices (from trampoline analysis at VA=0xfffffff008a48258):
 *   0x0d = pmap_switch
 *   0x0e = pmap_operation_2
 *   0x14 = pmap_operation_3
 *   0x29 = pmap_operation_4
 *   0x2a = pmap_operation_5
 * Trampolines: MOVK x16, #idx; B sptm_dispatch */

/* ======== Kernelcache Layout ======== */

/* Fileset entries of interest (VA, fileoff) */
#define KC_KERNEL_VA           0xfffffff00700c000ULL
#define KC_KERNEL_FOFF         0x8000
#define KC_IOSURFACE_VA        0xfffffff0078916a0ULL
#define KC_SMARTIO2_VA         0xfffffff0076202f0ULL
#define KC_T8140_VA            0xfffffff007633ab0ULL

/* Kernel segments */
#define KC_TEXT_EXEC_VA        0xfffffff0081e0000ULL
#define KC_TEXT_EXEC_SIZE      0x880000            /* kernel's own __TEXT_EXEC */
#define KC_DATA_VA             0xfffffff00b27c000ULL
#define KC_DATA_SIZE           0x28000
#define KC_BSS_VA              0xfffffff00b2ff000ULL
#define KC_BSS_SIZE            0x96db8
#define KC_COMMON_VA           0xfffffff00b2a3000ULL
#define KC_COMMON_SIZE         0x5be60

/* ======== Verification Markers ======== */

/* These can be checked at runtime to confirm correct slide/version:
 * - XNU version string "xnu-12377.2.8" at foff=0x3e1fe (VA=0xfffffff00700c000+0x3e1fe-0x8000)
 * - kernel_pmap compared against VA 0xfffffff00b2d8530 + slide in pmap_switch_internal
 * - pmap PAC discriminator: 0x250c (MOVK pattern in pmap access code)
 */
#define KVER_XNU_STRING_FOFF   0x3e1fe
#define KVER_XNU_BUILD         "xnu-12377.2.8~1/RELEASE_ARM64_T8140"

#endif /* KERNEL_OFFSETS_26_0_H */
