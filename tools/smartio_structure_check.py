#!/usr/bin/env python3
# SmartIO 固件结构一致性检查（跨 iOS 版本）
# 检查项对应 smartio_fw_offsets.h / 第22步审计结论
import struct, sys

WM = 0x7777777777007777

def check(path):
    d = open(path, 'rb').read()
    r = {'file': path.split('/')[-1], 'size': len(d)}
    # 1. Mach-O magic @0x1d
    r['macho@0x1d'] = d[0x1d:0x21] == b'\xcf\xfa\xed\xfe'
    # 2. RTKit 版本串偏移
    i = d.find(b'RTKit-')
    r['rtkit_str_off'] = hex(i) if i >= 0 else None
    if i >= 0:
        r['rtkit_ver'] = d[i:i+16].split(b'\x00')[0].decode('ascii', 'replace')
    # 3. 页表池 0x22000 非零密度（0x21000 字节）
    pt = d[0x22000:0x22000+0x21000]
    nz = sum(1 for o in range(0, len(pt), 8) if struct.unpack_from('<Q', pt, o)[0])
    r['pt_nz'] = f"{nz}/{0x21000//8}"
    # 4. patchbay @0x43000 非零?
    pb = d[0x43000:0x43230]
    r['patchbay_nz'] = any(b != 0 for b in pb)
    # 5. hibernate 魔数 0xfeed1b00 @0x43578 附近搜索
    m = d.find(struct.pack('<Q', 0xfeed1b00))
    r['hb_magic_off'] = hex(m) if m >= 0 else None
    # 6. 水印帧扫描（与 probe #5 同逻辑）
    frames = []
    off = 0xE8
    while off + 0x350 <= len(d) and len(frames) < 200:
        if struct.unpack_from('<Q', d, off)[0] == WM:
            f = off - 0xE8
            elr  = struct.unpack_from('<Q', d, f+0x100)[0]
            spsr = struct.unpack_from('<I', d, f+0x108)[0]
            cpacr= struct.unpack_from('<I', d, f+0x110)[0]
            frames.append((f, elr, spsr, cpacr))
        off += 8
    r['frames_n'] = len(frames)
    r['frame0'] = frames[0] if frames else None
    r['spsr_ok'] = all(s in (0x3C4, 0x3C5) for _,_,s,_ in frames) if frames else False
    # 7. __arm_arch_resume 反汇编：0x8b00-0x8c40 内找 msr ttbr + 检查 PAC 指令
    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        code = d[0x8b00:0x8c40]
        insns = list(md.disasm(code, 0x8b00))
        msrs = [f"{i.mnemonic} {i.op_str}" for i in insns if i.mnemonic == 'msr' and 'ttbr' in i.op_str]
        pacs = [i.mnemonic for i in insns if i.mnemonic.startswith(('pac', 'aut', 'xpacl'))]
        r['resume_msrs'] = msrs
        r['resume_pac'] = len(pacs)
        # 全 text 区域 PAC 扫描（0x0-0x1a19c）
        text_ins = md.disasm(d[0x0:0x1a19c], 0x0)
        r['text_pac_count'] = sum(1 for i in text_ins if i.mnemonic.startswith(('pac', 'aut')))
    except Exception as e:
        r['disasm_err'] = str(e)
    return r, d

paths = sys.argv[1:]
ref = None
for p in paths:
    r, d = check(p)
    if ref is None:
        ref = d
        tag = r['file']
    print("=" * 60)
    for k, v in r.items():
        print(f"  {k}: {v}")
# 参照 vs 其他 __text 相似度（简单块级 diff）
print("=" * 60)
for p in paths[1:]:
    d = open(p, 'rb').read()
    n = min(len(d), len(ref))
    same = sum(1 for o in range(0, n, 0x1000) if ref[o:o+0x1000] == d[o:o+0x1000])
    total = (n + 0xFFF) // 0x1000
    print(f"  {p.split('/')[-1]}: 与参照 4K 块相同率 {same}/{total} = {same*100//total}%")
