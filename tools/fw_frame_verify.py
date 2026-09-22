#!/usr/bin/env python3
"""fw_frame_verify.py — Unicorn 动态验证 SmartIO 固件两条帧恢复路径的槽位映射
方法：帧内每个 8 字节槽填唯一哨兵值（0xC0DE0000000000 + 槽偏移），
     模拟执行恢复代码，拦截 msr 指令记录源寄存器值 → 反推槽位。
路径 A：调度器切换恢复 0x849c..0x8560（帧基址 = x1-0x110，0x348 帧）
路径 B：异常返回装载器 0x8630..0x86dc（帧基址 = SP，0x350 帧）
"""
import sys
from unicorn import *
from unicorn.arm64_const import *

FW = '/Users/mac/Downloads/ios18/sptm_work/coproc/new_smartio.bin'
FO = 0x401d
FRAME_BASE = 0x100000000
FRAME_SIZE = 0x1000

def sentinel(off):
    return 0xC0DE000000000000 + off

def run(capture_plan, start, end, setup):
    d = open(FW, 'rb').read()
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0, 0x20000)
    mu.mem_write(0, d[FO:FO + 0x1c000])          # __TEXT VM 0..0x1c000
    mu.mem_map(FRAME_BASE, 0x10000)
    mu.mem_map(0x200000000, 0x100000)             # scratch stack
    # 帧填哨兵
    for off in range(0, FRAME_SIZE, 8):
        mu.mem_write(FRAME_BASE + off, sentinel(off).to_bytes(8, 'little'))
    setup(mu)

    captured = []   # (addr, mnemonic, reg, value)
    stop = []

    def hook_code(uc, address, size, user_data):
        if address >= end or address < start - 0x100:
            return
        # 读当前指令
        code = uc.mem_read(address, 4)
        w = int.from_bytes(code, 'little')
        if (w >> 24) & 0x1F == 0x35 or (w >> 22) & 0x3FF == 0b1101010100:  # crude msr detect below
            pass
        # msr: 0xd5.. 主模式。直接用 capstone 判太慢——预扫描即可，这里简化：
        # 我们预知关键 msr 地址，直接查表。
        plan = capture_plan.get(address)
        if plan:
            reg, name = plan
            val = uc.reg_read(reg)
            captured.append((address, name, val))
        if address == end - 4:  # ERET 指令地址
            stop.append(address)
            for r, nm in ((UC_ARM64_REG_X30, 'x30'), (UC_ARM64_REG_X29, 'x29'),
                          (UC_ARM64_REG_X0, 'x0'), (UC_ARM64_REG_X1, 'x1'),
                          (UC_ARM64_REG_X2, 'x2')):
                captured.append((address, f'ERET 时 {nm}', uc.reg_read(r)))
            uc.emu_stop()

    # 预扫描 start..end 找所有 msr 地址（capstone，见 scan_msrs）
    mu.hook_add(UC_HOOK_CODE, hook_code)
    try:
        mu.emu_start(start, end, count=3000)
    except UcError as e:
        print(f'  [emulation stopped: {e}] pc={mu.reg_read(UC_ARM64_REG_PC):#x}')
    return captured, stop

# ---- 用 capstone 预扫描 msr/eret 地址 ----
import capstone
def scan_msrs(lo, hi):
    d = open(FW, 'rb').read()
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    out = {}
    eret = None
    pos = lo + FO
    end = hi + FO
    regmap = {  # 目标系统寄存器无需可读——只截源 GPR 值
        'cpacr_el1': 'cpacr_el1', 'fpsr': 'fpsr',
        'fpcr': 'fpcr', 'elr_el1': 'elr_el1',
        'spsr_el1': 'spsr_el1', 'far_el1': 'far_el1',
        'par_el1': 'par_el1', 'esr_el1': 'esr_el1',
        'sp_el0': 'sp_el0',
    }
    gpr = {f'x{i}': getattr(__import__('unicorn.arm64_const', fromlist=['x']), f'UC_ARM64_REG_X{i}') for i in range(31)}
    while pos < end:
        chunk = list(md.disasm(d[pos:end], pos - FO))
        if not chunk:
            pos += 4
            continue
        for i in chunk:
            if i.mnemonic == 'msr':
                op = i.op_str.split(',')[0].strip()
                src = i.op_str.split(',')[1].strip()
                if op in regmap and src in gpr:
                    out[i.address] = (gpr[src], f'msr {op} <- {src}')
            if i.mnemonic.startswith('eret'):
                eret = i.address
        pos = chunk[-1].address + FO + chunk[-1].size
    return out, eret

def decode_sentinel(v):
    if v >= 0xC0DE000000000000:
        return f'frame+{v - 0xC0DE000000000000:#x}'
    return f'{v:#x}'

def report(tag, captured, eret_hit):
    print(f'===== {tag} =====')
    for addr, name, val in captured:
        print(f'  {addr:#07x} {name:24s} = {decode_sentinel(val)}')
    print(f'  ERET reached: {eret_hit}')

# ---- 路径 A：调度器切换恢复 ----
msrs_a, eret_a = scan_msrs(0x849c, 0x8564)
print('路径 A 拦截到的 msr:', [(hex(a), n) for a, (r, n) in msrs_a.items()], 'eret at', hex(eret_a) if eret_a else None)

def setup_a(mu):
    # x1 = 帧基址（0x849c 处 add x1,x1,#0x110 → 基址 = FRAME_BASE）
    mu.reg_write(UC_ARM64_REG_X1, FRAME_BASE)
    mu.reg_write(UC_ARM64_REG_X0, 1)   # !=2 → 写 sp_el0; !=0 → add sp,#0x348
    mu.reg_write(UC_ARM64_REG_SP, 0x200000000 + 0x80000)

cap_a, stop_a = run(msrs_a, 0x849c, eret_a, setup_a)
report('路径 A：调度器切换恢复（0x849c..ERET）', cap_a, bool(stop_a))

# ---- 路径 B：异常返回装载器 ----
msrs_b, eret_b = scan_msrs(0x8630, 0x86e0)
print('路径 B 拦截到的 msr:', [(hex(a), n) for a, (r, n) in msrs_b.items()], 'eret at', hex(eret_b) if eret_b else None)

def setup_b(mu):
    mu.reg_write(UC_ARM64_REG_SP, FRAME_BASE)  # 帧基址 = SP

cap_b, stop_b = run(msrs_b, 0x8630, eret_b, setup_b)
report('路径 B：异常返回装载器（0x8630..ERET）', cap_b, bool(stop_b))
