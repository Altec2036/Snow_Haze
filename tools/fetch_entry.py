#!/usr/bin/env python3
# 从 Apple CDN 的 IPSW zip 里按 HTTP Range 抽取单个固件组件（不下载整包）
# 用法: fetch_smartio.py <ipsw_url> <out_dir>
# 组件: 模糊匹配文件名含 "SmartIO" 的 Firmware/ 条目
import struct, urllib.request, ssl, sys, os, zlib

URL = sys.argv[1]
OUT = sys.argv[2]
SUBSTR = os.environ.get("SUBSTR", "SmartIO")

def _ctx():
    for ca in ("/etc/ssl/cert.pem",):
        if os.path.exists(ca):
            try: return ssl.create_default_context(cafile=ca)
            except Exception: pass
    return ssl.create_default_context()
CTX = _ctx()

def head(lo, hi):
    req = urllib.request.Request(URL, headers={"User-Agent":"Mozilla/5.0","Range":f"bytes={lo}-{hi}"})
    with urllib.request.urlopen(req, timeout=120, context=CTX) as r:
        return r.read()

req = urllib.request.Request(URL, method="HEAD", headers={"User-Agent":"Mozilla/5.0"})
with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
    size = int(r.headers["Content-Length"])
print(f"ipsw size: {size/1e9:.2f} GB")

tail = head(max(0,size-65557), size-1)
idx = tail.rfind(b"PK\x05\x06")
eocd = tail[idx:]
cd_size, cd_off = struct.unpack('<II', eocd[12:20])
z64 = tail.rfind(b"PK\x06\x06")
if z64 != -1:
    cd_size, cd_off = struct.unpack('<QQ', tail[z64+40:z64+56])

data = head(cd_off, cd_off+cd_size-1)
p = 0
while p < len(data):
    if data[p:p+4] != b"PK\x01\x02": break
    flags, method = struct.unpack('<HH', data[p+8:p+12])
    csize, usize = struct.unpack('<II', data[p+20:p+28])
    nlen, elen, clen = struct.unpack('<HHH', data[p+28:p+34])
    lho = struct.unpack('<I', data[p+42:p+46])[0]
    name = data[p+46:p+46+nlen].decode('utf-8','replace')
    extra = data[p+46+nlen:p+46+nlen+elen]
    if SUBSTR in name and name.startswith(os.environ.get("PREFIX", "Firmware/")):
        q = 0
        # zip64 extra: 按固定顺序出现，只包含值为 0xFFFFFFFF 的字段
        fields = [t for t, cur in (('u',usize),('c',csize),('l',lho)) if cur == 0xFFFFFFFF]
        while q < len(extra):
            eid, esz = struct.unpack('<HH', extra[q:q+4])
            if eid == 1:
                vq = 0
                vals = []
                for _ in fields:
                    vals.append(struct.unpack('<Q', extra[q+4+vq:q+4+vq+8])[0]); vq += 8
                for tag, v in zip(fields, vals):
                    if tag=='u': usize=v
                    elif tag=='c': csize=v
                    elif tag=='l': lho=v
            q += 4 + esz
        print(f"found: {name} csize={csize} usize={usize} lho={lho} method={method}")
        lh = head(lho, lho+30-1)
        nlen2, elen2 = struct.unpack('<HH', lh[26:30])
        dstart = lho + 30 + nlen2 + elen2
        comp = head(dstart, dstart+csize-1)
        if method == 0:
            raw = comp
        elif method == 8:
            raw = zlib.decompressobj(-15).decompress(comp)
        else:
            print(f"unsupported method {method}"); sys.exit(1)
        outp = os.path.join(OUT, os.path.basename(name))
        open(outp,"wb").write(raw)
        print(f"saved {outp} ({len(raw)} bytes)")
        sys.exit(0)
    p += 46 + nlen + elen + clen
print("NOT FOUND")
sys.exit(1)
