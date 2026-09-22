//
//  SmartIO.m — Stage 0 IOKit Probe (Kernel-type exploit)
//
//  Registered as DPExploitType=Kernel so Dopamine runs us FIRST,
//  bypassing DarkSword entirely. Pure IOKit recon — no kernel r/w needed.
//
//  Target: A18 Pro (t8140, iPhone17,1/2), iOS 26.0 (23A341)
//

#import <Foundation/Foundation.h>
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <sys/utsname.h>
#include <sys/sysctl.h>

#include "smartio_fw_offsets.h"

/* ---- helpers ---- */
static void smio_print_hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static void smio_dump_value(const char *key, CFTypeRef val, int depth)
{
    CFTypeID t = CFGetTypeID(val);
    if (t == CFDataGetTypeID()) {
        CFIndex len = CFDataGetLength((CFDataRef)val);
        const uint8_t *b = CFDataGetBytePtr((CFDataRef)val);
        printf("[S0] %s: data len=%llu ", key, (unsigned long long)len);
        smio_print_hex(b, (size_t)(len > 32 ? 32 : len));
        if (len >= 16 && len % 8 == 0) {
            printf("[S0]   u64:");
            for (CFIndex i = 0; i + 8 <= len && i < 64; i += 8) {
                uint64_t v;
                memcpy(&v, b + i, 8);
                printf(" 0x%016llx", (unsigned long long)v);
            }
            printf("\n");
        }
    } else if (t == CFDictionaryGetTypeID()) {
        CFIndex cnt = CFDictionaryGetCount((CFDictionaryRef)val);
        printf("[S0] %s: dict (%lld keys)\n", key, (long long)cnt);
        if (depth < 1 && cnt > 0 && cnt <= 64) {
            const void *keys[64], *vals[64];
            CFDictionaryGetKeysAndValues((CFDictionaryRef)val, keys, vals);
            for (CFIndex i = 0; i < cnt; i++) {
                char k2[128] = "?";
                CFStringRef ks = (CFStringRef)keys[i];
                if (ks && CFGetTypeID(ks) == CFStringGetTypeID())
                    CFStringGetCString(ks, k2, sizeof(k2), kCFStringEncodingUTF8);
                char k3[160];
                snprintf(k3, sizeof(k3), "%s.%s", key, k2);
                smio_dump_value(k3, vals[i], depth + 1);
            }
        }
    } else if (t == CFStringGetTypeID()) {
        char s[256] = "?";
        CFStringGetCString((CFStringRef)val, s, sizeof(s), kCFStringEncodingUTF8);
        printf("[S0] %s: str \"%s\"\n", key, s);
    } else if (t == CFNumberGetTypeID()) {
        long long v = 0;
        CFNumberGetValue((CFNumberRef)val, kCFNumberLongLongType, &v);
        printf("[S0] %s: num %lld (0x%llx)\n", key, v, (unsigned long long)v);
    } else if (t == CFBooleanGetTypeID()) {
        printf("[S0] %s: bool %d\n", key, CFBooleanGetValue((CFBooleanRef)val));
    } else {
        printf("[S0] %s: <type %lu>\n", key, (unsigned long)t);
    }
}

/* ---- Probe 1: DeviceTree memory map ---- */
static int probe_devtree_memmap(uint64_t *candidates, int max)
{
    int n = 0;

    io_registry_entry_t entry = IORegistryEntryFromPath(MACH_PORT_NULL,
                                                        "IODeviceTree:/chosen/memory-map");
    if (!entry) {
        printf("[S0-DT] /chosen/memory-map NOT FOUND\n");
        entry = IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/memorymap");
        if (!entry) { printf("[S0-DT] /memorymap NOT FOUND either\n"); return 0; }
        printf("[S0-DT] fallback /memorymap found\n");
    }

    CFMutableDictionaryRef props = NULL;
    if (IORegistryEntryCreateCFProperties(entry, &props, kCFAllocatorDefault, 0) != KERN_SUCCESS || !props) {
        printf("[S0-DT] CreateCFProperties FAILED\n");
        IOObjectRelease(entry);
        return 0;
    }

    CFIndex cnt = CFDictionaryGetCount(props);
    const void *keys[128], *vals[128];
    CFIndex dump = cnt > 128 ? 128 : cnt;
    CFDictionaryGetKeysAndValues(props, keys, vals);
    printf("[S0-DT] /chosen/memory-map: %lld keys\n", (long long)cnt);

    for (CFIndex i = 0; i < dump; i++) {
        char key[128] = "?";
        CFStringRef ks = (CFStringRef)keys[i];
        if (ks && CFGetTypeID(ks) == CFStringGetTypeID())
            CFStringGetCString(ks, key, sizeof(key), kCFStringEncodingUTF8);
        smio_dump_value(key, vals[i], 0);

        if (n < max && CFGetTypeID(vals[i]) == CFDataGetTypeID()) {
            CFIndex len = CFDataGetLength((CFDataRef)vals[i]);
            if (len == 16) {
                uint64_t paddr, plen;
                memcpy(&paddr, CFDataGetBytePtr((CFDataRef)vals[i]), 8);
                memcpy(&plen, CFDataGetBytePtr((CFDataRef)vals[i]) + 8, 8);
                if (paddr != 0 && (paddr & 0x3FFF) == 0 && plen >= 0x100000) {
                    printf("[S0-CAND] %s: PA=0x%016llx size=0x%llx\n",
                           key, (unsigned long long)paddr, (unsigned long long)plen);
                    if (plen <= 0x2000000 && n < max) candidates[n++] = paddr;
                }
            }
        }
    }
    CFRelease(props);
    IOObjectRelease(entry);

    io_registry_entry_t ce = IORegistryEntryFromPath(MACH_PORT_NULL,
                                                     "IODeviceTree:/chosen/carveout-memory-map");
    if (ce) {
        CFMutableDictionaryRef cprops = NULL;
        if (IORegistryEntryCreateCFProperties(ce, &cprops, kCFAllocatorDefault, 0) == KERN_SUCCESS && cprops) {
            CFIndex ccnt = CFDictionaryGetCount(cprops);
            const void *ckeys[64], *cvals[64];
            CFIndex cdump = ccnt > 64 ? 64 : ccnt;
            CFDictionaryGetKeysAndValues(cprops, ckeys, cvals);
            printf("[S0-DT] /chosen/carveout-memory-map: %lld keys\n", (long long)ccnt);
            for (CFIndex i = 0; i < cdump; i++) {
                char ckey[128] = "?";
                CFStringRef cks = (CFStringRef)ckeys[i];
                if (cks && CFGetTypeID(cks) == CFStringGetTypeID())
                    CFStringGetCString(cks, ckey, sizeof(ckey), kCFStringEncodingUTF8);
                smio_dump_value(ckey, cvals[i], 0);
            }
            CFRelease(cprops);
        }
        IOObjectRelease(ce);
    } else {
        printf("[S0-DT] /chosen/carveout-memory-map NOT FOUND\n");
    }

    return n;
}

/* ---- Probe 2: IOKit SmartIO service scan ---- */
static void probe_iokit_smartio(void)
{
    printf("[S0-IO] === Scanning IOKit for SmartIO/ASC services ===\n");

    const char *service_names[] = {
        "AppleSmartIOASCv7",
        "AppleSmartIO",
        "AppleASCService",
        "RTBuddyService",
        "AppleRTBuddyEndpoint",
        "AppleSmartIOEndpoint",
        "AppleSmartIODMA",
        "IOGPUDevice",
        NULL
    };

    for (int i = 0; service_names[i]; i++) {
        CFMutableDictionaryRef match = IOServiceMatching(service_names[i]);
        if (!match) {
            printf("[S0-IO] %s: IOServiceMatching returned NULL\n", service_names[i]);
            continue;
        }

        io_iterator_t iter = 0;
        kern_return_t kr = IOServiceGetMatchingServices(MACH_PORT_NULL, match, &iter);
        if (kr != KERN_SUCCESS) {
            printf("[S0-IO] %s: GetMatchingServices = 0x%x (%s)\n",
                   service_names[i], kr, mach_error_string(kr));
            continue;
        }

        int count = 0;
        io_service_t svc;
        while ((svc = IOIteratorNext(iter)) != 0) {
            count++;
            io_name_t name = {0};
            IORegistryEntryGetName(svc, name);

            io_name_t cls = {0};
            IOObjectGetClass(svc, cls);

            printf("[S0-IO] %s #%d: name=\"%s\" class=\"%s\"\n",
                   service_names[i], count, name, cls);

            io_connect_t conn = 0;
            kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
            if (kr == KERN_SUCCESS && conn) {
                printf("[S0-IO]   -> IOServiceOpen OK! conn=0x%x\n", conn);
                IOServiceClose(conn);
            } else {
                printf("[S0-IO]   -> IOServiceOpen DENIED: 0x%x (%s)\n",
                       kr, mach_error_string(kr));
            }

            IOObjectRelease(svc);
        }
        IOObjectRelease(iter);

        if (count == 0) {
            printf("[S0-IO] %s: no services found\n", service_names[i]);
        }
    }
}

/* ---- Probe 3: system info ---- */
static void probe_sysinfo(void)
{
    struct utsname u;
    uname(&u);
    printf("[S0-SYS] sysname=%s nodename=%s release=%s version=%s machine=%s\n",
           u.sysname, u.nodename, u.release, u.version, u.machine);

    size_t sz = 0;
    sysctlbyname("hw.model", NULL, &sz, NULL, 0);
    if (sz > 0 && sz < 128) {
        char model[128] = {0};
        sysctlbyname("hw.model", model, &sz, NULL, 0);
        printf("[S0-SYS] hw.model=%s\n", model);
    }

    uint64_t memsize = 0;
    sz = sizeof(memsize);
    sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0);
    printf("[S0-SYS] hw.memsize=%llu MB\n", (unsigned long long)(memsize / (1024*1024)));

    int ncpu = 0;
    sz = sizeof(ncpu);
    sysctlbyname("hw.ncpu", &ncpu, &sz, NULL, 0);
    printf("[S0-SYS] hw.ncpu=%d\n", ncpu);

    uint64_t pagesize = 0;
    sz = sizeof(pagesize);
    sysctlbyname("hw.pagesize", &pagesize, &sz, NULL, 0);
    printf("[S0-SYS] hw.pagesize=%llu\n", (unsigned long long)pagesize);
}

/* ---- Probe 4: IODeviceTree SmartIO node direct ---- */
static void probe_devtree_smartio(void)
{
    printf("[S0-DT2] === Scanning IODeviceTree for SmartIO/ASC nodes ===\n");

    const char *paths[] = {
        "IODeviceTree:/arm-io/smartio",
        "IODeviceTree:/arm-io/smartio-asc",
        "IODeviceTree:/arm-io/asc0",
        "IODeviceTree:/arm-io/asc1",
        "IODeviceTree:/arm-io/asc2",
        "IODeviceTree:/arm-io",
        NULL
    };

    for (int i = 0; paths[i]; i++) {
        io_registry_entry_t e = IORegistryEntryFromPath(MACH_PORT_NULL, paths[i]);
        if (!e) {
            printf("[S0-DT2] %s: NOT FOUND\n", paths[i]);
            continue;
        }
        printf("[S0-DT2] %s: FOUND!\n", paths[i]);

        if (strstr(paths[i], "arm-io") && !strstr(paths[i], "/arm-io/")) {
            io_iterator_t children = 0;
            if (IORegistryEntryGetChildIterator(e, "IODeviceTree", &children) == KERN_SUCCESS) {
                io_registry_entry_t child;
                int cnt = 0;
                while ((child = IOIteratorNext(children)) != 0) {
                    io_name_t cname = {0};
                    IORegistryEntryGetName(child, cname);
                    if (strstr(cname, "smart") || strstr(cname, "Smart") ||
                        strstr(cname, "asc") || strstr(cname, "ASC") ||
                        strstr(cname, "dma") || strstr(cname, "DMA") ||
                        strstr(cname, "rtbuddy") || strstr(cname, "coprocessor")) {
                        printf("[S0-DT2]   child: \"%s\"\n", cname);
                        cnt++;
                    }
                    IOObjectRelease(child);
                }
                IOObjectRelease(children);
                if (cnt == 0) printf("[S0-DT2]   (no SmartIO/ASC/DMA children found in arm-io)\n");
            }
        } else {
            CFMutableDictionaryRef props = NULL;
            if (IORegistryEntryCreateCFProperties(e, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
                CFIndex cnt = CFDictionaryGetCount(props);
                printf("[S0-DT2]   properties: %lld keys\n", (long long)cnt);
                const void *keys[32], *vals[32];
                CFIndex d = cnt > 32 ? 32 : cnt;
                CFDictionaryGetKeysAndValues(props, keys, vals);
                for (CFIndex j = 0; j < d; j++) {
                    char key[128] = "?";
                    CFStringRef ks = (CFStringRef)keys[j];
                    if (ks && CFGetTypeID(ks) == CFStringGetTypeID())
                        CFStringGetCString(ks, key, sizeof(key), kCFStringEncodingUTF8);
                    smio_dump_value(key, vals[j], 0);
                }
                CFRelease(props);
            }
        }
        IOObjectRelease(e);
    }
}

/* ================================================================
 * exploit_init — Stage 0: IOKit-only reconnaissance
 * Registered as DPExploitType=Kernel so Dopamine calls us directly.
 * Returns -1 to tell Dopamine "exploit failed" — we intentionally
 * don't provide kernel r/w, just collect diagnostic data.
 * ================================================================ */
int exploit_init(const char *flavor)
{
    printf("============================================\n");
    printf("[SmartIO] Stage 0 — IOKit Probe\n");
    printf("[SmartIO] flavor=%s\n", flavor ? flavor : "(null)");
    printf("============================================\n");

    /* Probe 0: system info */
    probe_sysinfo();

    /* Probe 1: DeviceTree memory map — find carveout candidates */
    printf("\n[SmartIO] --- Probe 1: DeviceTree memory map ---\n");
    uint64_t candidates[8] = {0};
    int ncand = probe_devtree_memmap(candidates, 8);
    printf("[SmartIO] Carveout candidates found: %d\n", ncand);
    for (int i = 0; i < ncand; i++) {
        printf("[SmartIO]   #%d: PA=0x%016llx\n", i, (unsigned long long)candidates[i]);
    }

    /* Probe 2: IOKit service scan — can we see SmartIO? */
    printf("\n[SmartIO] --- Probe 2: IOKit SmartIO services ---\n");
    probe_iokit_smartio();

    /* Probe 3: DeviceTree arm-io subtree — SmartIO DT node */
    printf("\n[SmartIO] --- Probe 3: DeviceTree SmartIO nodes ---\n");
    probe_devtree_smartio();

    printf("\n============================================\n");
    printf("[SmartIO] Stage 0 complete — all probes done\n");
    printf("[SmartIO] This is diagnostic only, no kernel r/w.\n");
    printf("[SmartIO] Send the FULL log output above for analysis.\n");
    printf("============================================\n");

    return -1;
}

int exploit_deinit(void)
{
    return 0;
}
