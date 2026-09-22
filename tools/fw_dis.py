#!/usr/bin/env python3
"""fw_dis.py — SmartIO 固件反汇编工具（VM 地址约定：file = VM + 0x401d）
用法: python3 fw_dis.py <start_vm_hex> <end_vm_hex> [firmware_path]
"""
import sys
import capstone

DEFAULT_FW = '/Users/mac/Downloads/ios18/sptm_work/coproc/new_smartio.bin'
FO = 0x401d  # im4p header 0x1d + Mach-O base 0x4000

def load(path=DEFAULT_FW):
    return open(path, 'rb').read()

def disasm(d, vm_start, vm_end, marks_on=('eret', 'msr', 'mrs')):
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    out = []
    pos = vm_start + FO
    end = vm_end + FO
    while pos < end:
        chunk = list(md.disasm(d[pos:end], pos - FO))
        if chunk:
            for i in chunk:
                marks = ''
                for m in marks_on:
                    if i.mnemonic.startswith(m):
                        marks += f'   <<< {m.upper()}'
                out.append((i.address, i.mnemonic, i.op_str, marks))
            pos = chunk[-1].address + FO + chunk[-1].size
        else:
            pos += 4
    return out

if __name__ == '__main__':
    d = load(sys.argv[3]) if len(sys.argv) > 3 else load()
    lo = int(sys.argv[1], 16)
    hi = int(sys.argv[2], 16)
    for addr, mn, op, mk in disasm(d, lo, hi):
        print(f'  {addr:#07x}: {mn:8s} {op}{mk}')
