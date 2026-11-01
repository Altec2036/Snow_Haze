/*
 * standalone_shim.h — Standalone replacements for Dopamine libjailbreak
 *
 * Provides kread64/kwrite64/phystokv/proc_find using the early KRW
 * primitives from silentIO.m (ds_kreadbuf/ds_kwritebuf).
 * No libxpf, no patchfinding — hardcoded offsets for iOS 26.0 / t8140.
 */

#ifndef STANDALONE_SHIM_H
#define STANDALONE_SHIM_H

#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*snow_log_fn)(const char *line);
void snow_set_log_callback(snow_log_fn fn);
void snow_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

int  snow_run_exploit(void);
int  snow_run_sptm_probe(void);
bool snow_check_device(char *out_info, int out_len);

uint64_t shim_kread64(uint64_t kva);
int      shim_kreadbuf(uint64_t kva, void *buf, size_t size);
void     shim_kwrite64(uint64_t kva, uint64_t val);
uint64_t shim_kread_ptr(uint64_t kva);
uint64_t shim_phystokv(uint64_t pa);
uint64_t shim_proc_find(pid_t pid);

extern uint64_t g_physmap_offset;
extern uint64_t g_kernel_slide_ext;
extern uint64_t g_kernel_ttep;

uint32_t snow_reads_remaining(void);
void     snow_set_read_limit(uint32_t n);
void     snow_reset_read_count(void);

#ifdef __cplusplus
}
#endif

#endif
