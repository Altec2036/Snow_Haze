#!/usr/bin/env python3
"""kc_decompress.py — 用 libxpf 的 kdecompress 解压 iPhone17,1 18.6.2 kernelcache，
并列出 MH_FILESET 内的成员（找 SPTM / TXM / kernel）。
"""
import ctypes, struct, sys, os

LIB = '/Users/mac/Downloads/Dopamine-3.x/BaseBin/XPF/output/macos/libxpf.dylib'
SRC = '/Users/mac/Downloads/ios18/sptm_work/version_audit/kernelcache.release.iphone17'
OUT = '/Users/mac/Downloads/ios18/sptm_work/version_audit/kernelcache.decompressed'

lib = ctypes.CDLL(LIB)
lib.kdecompress.restype = ctypes.c_void_p
lib.kdecompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

data = open(SRC, 'rb').read()
print(f'输入: {len(data)} bytes, 魔数 {data[:4]!r}')

buf = ctypes.create_string_buffer(data, len(data))
out_len = ctypes.c_size_t(0)
ptr = lib.kdecompress(ctypes.cast(buf, ctypes.c_void_p), ctypes.c_size_t(len(data)), ctypes.byref(out_len))
if not ptr:
    print('解压失败'); sys.exit(1)
raw = ctypes.string_at(ptr, out_len.value)
print(f'解压后: {out_len.value} bytes')
open(OUT, 'wb').write(raw)

# ---- MH_FILESET 成员解析 ----
MH_MAGIC = 0xfeedfacf
MH_FILESET = 0xc
LC_FILESET_ENTRY = 0x80000035  # 0x35 | LC_REQ_DYLD
if struct.unpack_from('<I', raw, 0)[0] != MH_MAGIC:
    print(f'不是 Mach-O (magic={raw[:4].hex()})'); sys.exit(1)
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from('<7I', raw, 0)
print(f'filetype={filetype:#x} ({"MH_FILESET" if filetype == MH_FILESET else "?"}) ncmds={ncmds}')

members = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', raw, off)
    if cmd == LC_FILESET_ENTRY:
        vmaddr, fileoff = struct.unpack_from('<QQ', raw, off + 8)
        # entry_id lc_str: offset within this load command
        stroff = struct.unpack_from('<I', raw, off + 24)[0]
        name_end = raw.index(b'\x00', off + stroff)
        name = raw[off + stroff:name_end].decode()
        members.append((name, vmaddr, fileoff))
    off += cmdsize

print(f'\nMH_FILESET 成员 ({len(members)}):')
for name, vm, fo in members:
    # 读成员自己的 Mach-O 头拿 size
    size = 0
    try:
        m_magic, _, _, m_ft, m_ncmds, m_sizeofcmds, _ = struct.unpack_from('<7I', raw, fo)
        if m_magic == MH_MAGIC:
            o2 = fo + 32
            for _ in range(m_ncmds):
                c2, cs2 = struct.unpack_from('<II', raw, o2)
                if c2 == 0x19:  # LC_SEGMENT_64
                    segname = raw[o2+8:o2+24].rstrip(b'\x00').decode()
                    _, vmsz, _, fsz = struct.unpack_from('<4Q', raw, o2+24)
                    if segname == '__TEXT':
                        size = fsz
                o2 += cs2
    except Exception:
        pass
    print(f'  {name:40s} vm={vm:#x} fo={fo:#x} size≈{size:#x}')
