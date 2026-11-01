/*
 * standalone_sptm.m — SmartIO carveout discovery + Stage 1 probe
 *
 * Standalone version: uses shim_kread64/shim_phystokv instead of
 * libjailbreak. Reads firmware data through physmap (no kmap needed).
 */

#import <Foundation/Foundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>

#include "standalone_shim.h"
#include "../plugin/kernel_offsets_26_0.h"
#include "../plugin/smartio_fw_offsets.h"
#include "../plugin/smartio_stage.h"

static uint64_t safe_kr64(uint64_t kva) {
    if (kva == 0 || kva < 0xffffff8000000000ULL) return 0;
    return shim_kread64(kva);
}

static uint64_t fw_phys_read64(uint64_t carveout_pa, uint64_t img_off) {
    return safe_kr64(shim_phystokv(carveout_pa + img_off));
}

/* ---- Carveout verification (3 structural checks) ---- */

static int verify_carveout_at(uint64_t pa) {
    int checks = 0;

    uint64_t tag_raw = fw_phys_read64(pa, FW_PATCHBAY_VM);
    uint8_t b0 = tag_raw & 0xFF;
    uint8_t b1 = (tag_raw >> 8) & 0xFF;
    if (b0 >= 'A' && b0 <= 'Z' && b1 >= 'A' && b1 <= 'z') {
        uint32_t sz = (uint32_t)(fw_phys_read64(pa, FW_PATCHBAY_VM + 4) & 0xFFFFFFFF);
        if (sz > 0 && sz <= 256) {
            snow_log("  check1: patchbay tag OK, entry size=%u", sz);
            checks++;
        }
    }

    uint64_t l1e = fw_phys_read64(pa, FW_PAGE_TABLES_VM);
    if ((l1e & 3) == 3) {
        uint64_t l1e_pa = l1e & PTE_L3_OUT_MASK;
        if (l1e_pa >= pa && l1e_pa < pa + FW_IMAGE_SIZE_MAX) {
            snow_log("  check2: L1[0] PA %llx within carveout", (unsigned long long)l1e_pa);
            checks++;
        }
    }

    /* Watermark scan: read 4 watermark offsets per kreadbuf call */
    #define WM_BLK 4
    {
        int wm_found = 0;
        uint64_t wm_offsets[WM_BLK];
        for (uint64_t off = 0xE8; off + FRAME_SIZE <= FW_IMAGE_SIZE_MAX && !wm_found; ) {
            int n = 0;
            for (int i = 0; i < WM_BLK && off + FRAME_SIZE <= FW_IMAGE_SIZE_MAX; i++, off += FRAME_SIZE) {
                wm_offsets[n++] = off;
            }
            for (int i = 0; i < n && !wm_found; i++) {
                if (fw_phys_read64(pa, wm_offsets[i]) == FRAME_WATERMARK) {
                    snow_log("  check3: watermark at +%llx", (unsigned long long)wm_offsets[i]);
                    checks++;
                    wm_found = 1;
                }
            }
        }
        if (!wm_found && checks < 3) {
            for (uint64_t off = 0xE8; off + 8 <= 0x80000 && !wm_found; off += 0x1000) {
                if (fw_phys_read64(pa, off) == FRAME_WATERMARK) {
                    snow_log("  check3: watermark at +%llx (broad)", (unsigned long long)off);
                    checks++;
                    wm_found = 1;
                }
            }
        }
    }
    #undef WM_BLK

    snow_log("  structural: %d/3", checks);
    return checks >= 2 ? 0 : -1;
}

/* ---- DeviceTree carveout discovery (zero kread64 calls) ---- */

static uint64_t discover_carveout_dt(void) {
    snow_log("=== DeviceTree Carveout Discovery ===");

    io_registry_entry_t chosen = IORegistryEntryFromPath(
        kIOMainPortDefault, "IODeviceTree:/chosen");
    if (!chosen) {
        snow_log("[DT] IODeviceTree:/chosen not found");
        return 0;
    }

    /* Dump all property names under /chosen for diagnostics */
    io_iterator_t iter = 0;
    kern_return_t kr = IORegistryEntryCreateIterator(
        chosen, "IODeviceTree", 0, &iter);
    (void)kr;

    CFMutableDictionaryRef props = NULL;
    IORegistryEntryCreateCFProperties(chosen, &props, kCFAllocatorDefault, 0);
    if (props) {
        NSArray *keys = [(__bridge NSDictionary *)props allKeys];
        snow_log("[DT] /chosen has %lu properties", (unsigned long)keys.count);
        for (NSString *key in keys) {
            if ([key rangeOfString:@"memory" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [key rangeOfString:@"carve"  options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [key rangeOfString:@"smart"  options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [key rangeOfString:@"sptm"   options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [key rangeOfString:@"firm"   options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [key rangeOfString:@"region" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                snow_log("[DT]   relevant key: %s", key.UTF8String);
            }
        }
        CFRelease(props);
    }

    /* Scan ALL CFData properties for (addr, size) pairs in DRAM range */
    CFMutableDictionaryRef allprops = NULL;
    IORegistryEntryCreateCFProperties(chosen, &allprops, kCFAllocatorDefault, 0);
    if (allprops) {
        NSDictionary *dict = (__bridge NSDictionary *)allprops;
        CFTypeID dataTypeID = CFDataGetTypeID();
        uint64_t best_pa = 0;

        for (NSString *key in dict) {
            CFTypeRef val = (__bridge CFTypeRef)dict[key];
            if (CFGetTypeID(val) != dataTypeID) continue;

            CFDataRef data = (CFDataRef)val;
            CFIndex len = CFDataGetLength(data);
            if (len < 16) continue;

            const uint8_t *bytes = CFDataGetBytePtr(data);
            for (CFIndex off = 0; off + 16 <= len; off += 16) {
                uint64_t addr, size;
                memcpy(&addr, bytes + off, 8);
                memcpy(&size, bytes + off + 8, 8);

                if (addr < 0x100000000ULL || addr >= 0x20000000000ULL) continue;
                if (size < 0x100000 || size > 0x10000000) continue;

                snow_log("[DT] %s @%ld: addr=%llx size=%llx",
                         key.UTF8String, (long)off,
                         (unsigned long long)addr, (unsigned long long)size);

                if (size == FW_CARVEOUT_MAP_SIZE ||
                    (size >= 0x100000 && size <= 0x400000)) {
                    snow_log("[DT] CANDIDATE: PA=%llx size=%llx (from %s)",
                             (unsigned long long)addr,
                             (unsigned long long)size,
                             key.UTF8String);
                    best_pa = addr;
                }
            }
        }
        CFRelease(allprops);

        if (best_pa) {
            IOObjectRelease(chosen);
            return best_pa;
        }
    }

    /* Also check /chosen/memory-map as a child node */
    io_registry_entry_t mmap = 0;
    IORegistryEntryGetChildEntry(chosen, "IODeviceTree", &mmap);
    if (mmap) {
        CFMutableDictionaryRef mp = NULL;
        IORegistryEntryCreateCFProperties(mmap, &mp, kCFAllocatorDefault, 0);
        if (mp) {
            NSArray *mkeys = [(__bridge NSDictionary *)mp allKeys];
            snow_log("[DT] /chosen child has %lu properties", (unsigned long)mkeys.count);
            for (NSString *key in mkeys) {
                snow_log("[DT]   child key: %s", key.UTF8String);
            }
            CFRelease(mp);
        }
        IOObjectRelease(mmap);
    }

    IOObjectRelease(chosen);
    snow_log("[DT] no carveout found via DeviceTree");
    return 0;
}

/* ---- Carveout discovery (physmap scan fallback) ---- */

static uint64_t discover_carveout(void) {
    /* Try DeviceTree first — zero kread64 calls */
    uint64_t dt_pa = discover_carveout_dt();
    if (dt_pa) {
        snow_log("DeviceTree found carveout PA=%llx, verifying...",
                 (unsigned long long)dt_pa);
        if (verify_carveout_at(dt_pa) == 0) {
            snow_log("CARVEOUT VERIFIED (DeviceTree): PA=%llx",
                     (unsigned long long)dt_pa);
            return dt_pa;
        }
        snow_log("DeviceTree PA failed verification, falling back to scan");
    }

    snow_log("=== SmartIO Carveout Discovery ===");

    uint64_t ttep_pa = g_kernel_ttep;
    snow_log("ttep_pa = %llx (from physmap discovery)", (unsigned long long)ttep_pa);
    if (!ttep_pa) { snow_log("FAIL: ttep_pa not set — physmap discovery failed?"); return 0; }

    uint64_t dram_base = ttep_pa & ~0x1FFFFFFFULL;
    uint64_t scan_start = dram_base;
    uint64_t scan_end = dram_base + 0x40000000ULL;
    uint64_t step = FW_CARVEOUT_MAP_SIZE;
    uint64_t total = (scan_end - scan_start) / step;

    snow_log("scan: %llx..%llx (%llu candidates)",
             (unsigned long long)scan_start,
             (unsigned long long)scan_end,
             (unsigned long long)total);

    uint64_t candidates[32];
    int ncand = 0, scanned = 0;

    for (uint64_t pa = scan_start; pa < scan_end && ncand < 32; pa += step) {
        uint64_t kva = shim_phystokv(pa + FW_PATCHBAY_VM);
        if (kva < 0xffffff8000000000ULL) continue;

        uint64_t tag_raw = safe_kr64(kva);
        scanned++;
        uint8_t b0 = tag_raw & 0xFF;
        uint8_t b1 = (tag_raw >> 8) & 0xFF;

        if (b0 >= 'A' && b0 <= 'Z' && b1 >= 'A' && b1 <= 'z') {
            snow_log("candidate %d: PA=%llx tag=%c%c", ncand,
                     (unsigned long long)pa, b0, b1);
            candidates[ncand++] = pa;
        }

        if (scanned % 128 == 0)
            snow_log("scan: %d/%llu checked, %d candidates", scanned, (unsigned long long)total, ncand);
    }

    snow_log("scan done: %d scanned, %d candidate(s)", scanned, ncand);

    for (int i = 0; i < ncand; i++) {
        snow_log("verifying candidate %d: PA=%llx", i, (unsigned long long)candidates[i]);
        if (verify_carveout_at(candidates[i]) == 0) {
            snow_log("CARVEOUT VERIFIED: PA=%llx", (unsigned long long)candidates[i]);
            return candidates[i];
        }
    }

    snow_log("narrow scan miss — trying 4GB extended...");
    uint64_t ext_start = ttep_pa & ~0x3FFFFFFFULL;
    uint64_t ext_end = ext_start + 0x100000000ULL;

    for (uint64_t pa = ext_start; pa < ext_end; pa += step) {
        if (pa >= scan_start && pa < scan_end) continue;
        uint64_t kva = shim_phystokv(pa + FW_PATCHBAY_VM);
        if (kva < 0xffffff8000000000ULL) continue;
        uint64_t tag_raw = safe_kr64(kva);
        uint8_t b0 = tag_raw & 0xFF, b1 = (tag_raw >> 8) & 0xFF;
        if (b0 >= 'A' && b0 <= 'Z' && b1 >= 'A' && b1 <= 'z') {
            if (verify_carveout_at(pa) == 0) {
                snow_log("CARVEOUT VERIFIED (extended): PA=%llx", (unsigned long long)pa);
                return pa;
            }
        }
    }

    snow_log("FAIL: no verified carveout found");
    return 0;
}

/* ---- Stage 1 probe via physmap reads ---- */

static int physmap_probe(uint64_t carveout_pa) {
    snow_log("=== Stage 1: Read-only probe (physmap) ===");

    snow_log("[P1-1] patchbay TLV dump:");
    {
        uint64_t pb_base = carveout_pa + FW_PATCHBAY_VM;
        uint8_t tlv_buf[16 * 12];
        uint64_t tlv_kva = shim_phystokv(pb_base);
        if (tlv_kva >= 0xffffff8000000000ULL && shim_kreadbuf(tlv_kva, tlv_buf, sizeof(tlv_buf)) == 0) {
            for (int entry = 0; entry < 16; entry++) {
                uint8_t *p = tlv_buf + entry * 12;
                char tag[5] = {0};
                memcpy(tag, p, 4);
                if (!tag[0]) break;
                uint32_t sz;
                memcpy(&sz, p + 4, 4);
                uint64_t val;
                memcpy(&val, p + 8, 8);
                /* val straddles two 12-byte entries, only first 4 bytes valid */
                snow_log("  %.4s size=%u", tag, sz);
            }
        } else {
            snow_log("  (could not bulk-read TLV, skipping)");
        }
    }

    snow_log("[P1-2] page table pool check:");
    int nz = 0;
    {
        #define PT_POOL_SZ 0x4000
        #define PT_CHUNK   512
        uint64_t pt_kva = shim_phystokv(carveout_pa + FW_PAGE_TABLES_VM);
        uint8_t pt_buf[PT_CHUNK];
        for (uint64_t off = 0; off < PT_POOL_SZ; off += PT_CHUNK) {
            if (pt_kva < 0xffffff8000000000ULL) break;
            if (shim_kreadbuf(pt_kva + off, pt_buf, PT_CHUNK) != 0) break;
            uint64_t *vals = (uint64_t *)pt_buf;
            for (int i = 0; i < PT_CHUNK / 8; i++) {
                if (vals[i]) nz++;
            }
        }
        #undef PT_POOL_SZ
        #undef PT_CHUNK
    }
    snow_log("  non-zero entries: %d / %d", nz, 0x4000 / 8);

    snow_log("[P1-3] mmu_config:");
    uint64_t mmu = fw_phys_read64(carveout_pa, FW_MMU_CONFIG_VM);
    snow_log("  __mmu_config@%llx = %llx", (unsigned long long)FW_MMU_CONFIG_VM,
             (unsigned long long)mmu);

    snow_log("[P1-4] thread frame watermark scan:");
    int nhit = 0;
    {
        #define WM_SCAN_CHUNK 4096
        uint8_t wm_buf[WM_SCAN_CHUNK];
        for (uint64_t off = 0; off + WM_SCAN_CHUNK <= FW_IMAGE_SIZE_MAX && nhit < 8; off += WM_SCAN_CHUNK) {
            uint64_t kva = shim_phystokv(carveout_pa + off);
            if (kva < 0xffffff8000000000ULL) continue;
            if (shim_kreadbuf(kva, wm_buf, WM_SCAN_CHUNK) != 0) continue;
            uint64_t *vals = (uint64_t *)wm_buf;
            for (int i = 0; i < WM_SCAN_CHUNK / 8 && nhit < 8; i++) {
                if (vals[i] != FRAME_WATERMARK) continue;
                uint64_t abs_off = off + (uint64_t)i * 8;
                if (abs_off < 0xE8) continue;
                uint64_t f = abs_off - 0xE8;
                nhit++;
                uint64_t elr = fw_phys_read64(carveout_pa, f + FRAME_ELR);
                uint64_t spsr = fw_phys_read64(carveout_pa, f + FRAME_SPSR);
                uint64_t x30 = fw_phys_read64(carveout_pa, f + FRAME_X30);
                snow_log("  frame@+%llx ELR=%llx SPSR=%llx x30=%llx",
                         (unsigned long long)f, (unsigned long long)elr,
                         (unsigned long long)spsr, (unsigned long long)x30);
            }
        }
        #undef WM_SCAN_CHUNK
    }
    if (!nhit) snow_log("  no watermark frames found");

    snow_log("=== Stage 1 complete ===");
    snow_log("frames found: %d", nhit);
    return nhit > 0 ? 0 : -1;
}

/* ---- Entry point ---- */

int standalone_sptm_probe(void) {
    snow_log("========================================");
    snow_log("Snow Haze — SPTM Probe (Stage 1)");
    snow_log("SMARTIO_MAX_STAGE=%d", SMARTIO_MAX_STAGE);
    snow_log("========================================");

    uint64_t carveout_pa = discover_carveout();
    if (!carveout_pa) {
        snow_log("FAIL: carveout not found");
        return -1;
    }

    snow_log("carveout PA=%llx size=%llx",
             (unsigned long long)carveout_pa,
             (unsigned long long)FW_CARVEOUT_MAP_SIZE);

    int r = physmap_probe(carveout_pa);
    snow_log("probe returned: %d", r);
    return r;
}
