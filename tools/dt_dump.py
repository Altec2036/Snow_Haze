#!/usr/bin/env python3
"""dt_dump.py — iPhone17,1 18.6.2 DeviceTree 解析与节点筛选
用法: python3 dt_dump.py [关键字...]
"""
import struct, sys

DT = '/tmp/dtool/DT.blob'

def rd_node(data, off):
    nprops, nchildren = struct.unpack_from('<II', data, off)
    off2 = off + 8
    props = []
    for _ in range(nprops):
        name = data[off2:off2+32].split(b'\x00', 1)[0].decode()
        ln = struct.unpack_from('<I', data, off2+32)[0] & 0x7FFFFFFF
        val = data[off2+36:off2+36+ln]
        props.append((name, val))
        off2 = off2 + 36 + ((ln + 3) & ~3)
    return props, nchildren, off2

def walk(data, off, path, out):
    props, nchildren, off2 = rd_node(data, off)
    name = '?'
    for n, v in props:
        if n == 'name':
            name = v.rstrip(b'\x00').decode(errors='replace')
    p = path + '/' + name
    out.append((p, props))
    for _ in range(nchildren):
        off2 = walk(data, off2, p, out)
    return off2

def fmt(val):
    if len(val) == 0:
        return ''
    if len(val) == 4:
        return f'0x{struct.unpack("<I", val)[0]:x}'
    if len(val) == 8:
        return f'0x{struct.unpack("<Q", val)[0]:x}'
    if len(val) == 16:
        a, b = struct.unpack('<QQ', val)
        return f'{{pa=0x{a:x}, len=0x{b:x}}}'
    if len(val) % 16 == 0 and len(val) <= 64:
        parts = [f'(0x{struct.unpack_from("<Q", val, i)[0]:x},0x{struct.unpack_from("<Q", val, i+8)[0]:x})' for i in range(0, len(val), 16)]
        return ' '.join(parts)
    try:
        s = val.rstrip(b'\x00').decode('ascii')
        if all(32 <= c < 127 or c == 0 for c in val):
            return f'"{s}"'
    except Exception:
        pass
    return f'{len(val)}B: {val[:32].hex()}'

if __name__ == '__main__':
    data = open(DT, 'rb').read()
    nodes = []
    walk(data, 0, '', nodes)
    kws = sys.argv[1:] or ['sio', 'dart', 'sart']
    print(f'总节点 {len(nodes)}，筛选关键字 {kws}\n')
    for p, props in nodes:
        low = p.lower()
        if not any(k.lower() in low for k in kws):
            continue
        print(f'== {p}')
        for n, v in props:
            if n in ('name', 'AAPL,phandle'):
                continue
            print(f'   {n:22s} = {fmt(v)}')
        print()
