# SPDX-License-Identifier: MIT
"""Host-only Android v4 chain-layout experiment. No device I/O or signing.

The CLI is read-only for real images. Candidate generation stays in memory;
unit tests use synthetic, unsigned images. Never treat a candidate as flashable.
"""
from dataclasses import dataclass
import argparse
import ctypes
import ctypes.util
import gzip
import hashlib
import json
import os
import stat
import struct
import zlib

PAGE = 4096
HEADER_SIZE = 1584
PARTITION = 32 * 1024 * 1024  # reference, not a probed device
CHAIN_OFFSET = 0x40000      # pinned HakiOS loader contract, not Qin-verified
MAX_RAW = 128 * 1024 * 1024
LZ4_BLOCK = 8 * 1024 * 1024
LEGACY_MAGIC = b'\x02\x21\x4c\x18'
ARM_MAGIC = b'ARM\x64'

class LabError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise LabError(message)

def align(n, unit):
    return (n + unit - 1) // unit * unit

def padded(data, unit=PAGE):
    return data + bytes(align(len(data), unit) - len(data))

def digest(data):
    return hashlib.sha256(data).hexdigest()

def codec(data):
    if data.startswith(LEGACY_MAGIC): return 'lz4-legacy'
    if data.startswith(b'\x04\x22\x4d\x18'): return 'lz4-frame'
    if data.startswith(b'\x1f\x8b'): return 'gzip'
    if data[56:60] == ARM_MAGIC: return 'raw-arm64'
    return 'unknown'

@dataclass(frozen=True)
class Boot:
    header: bytes
    kernel: bytes
    ramdisk: bytes
    signature: bytes
    trailer: bytes
    offsets: tuple

    def audit(self):
        return {'version': 4, 'page_size': PAGE, 'kernel_encoding': codec(self.kernel),
                'kernel_bytes': len(self.kernel), 'ramdisk_bytes': len(self.ramdisk),
                'signature_bytes': len(self.signature), 'trailer_bytes': len(self.trailer),
                'section_offsets': dict(zip(('kernel','ramdisk','signature'),self.offsets)),
                'os_version_word': struct.unpack_from('<I',self.header,16)[0],
                'kernel_sha256': digest(self.kernel), 'ramdisk_sha256': digest(self.ramdisk),
                'unsigned_layout_only': not (self.signature or self.trailer),
                'status': 'NOT_VERIFIED_FOR_DEVICE_BOOT'}

def parse(data):
    require(isinstance(data, bytes) and PAGE <= len(data) <= MAX_RAW, 'invalid image size')
    header = data[:PAGE]
    require(header[:8] == b'ANDROID!', 'not Android boot image')
    k,r,_,hs,*rest = struct.unpack_from('<9I',header,8)
    require(hs == HEADER_SIZE and rest[-1] == 4, 'expected v4, 1584-byte header')
    require(not any(rest[:4]), 'nonzero reserved header fields')
    require(k > 0, 'kernel is empty')
    s = struct.unpack_from('<I',header,1580)[0]
    pos=PAGE; parts=[]; offsets=[]
    for n in (k,r,s):
        offsets.append(pos)
        end=pos+n; next_pos=align(end,PAGE)
        require(next_pos <= len(data), 'truncated section or padding')
        require(not any(data[end:next_pos]), 'noncanonical section padding')
        parts.append(data[pos:end]);pos=next_pos
    require(not any(header[HEADER_SIZE:]), 'noncanonical header padding')
    return Boot(header,*parts,data[pos:],tuple(offsets))

def _liblz4():
    path=ctypes.util.find_library('lz4')
    require(path is not None,'liblz4 missing; install it for legacy codec tests')
    lib=ctypes.CDLL(path)
    for name, args in [('LZ4_compressBound',[ctypes.c_int]),
                      ('LZ4_compress_default',[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int]),
                      ('LZ4_decompress_safe',[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int])]:
        f=getattr(lib,name);f.argtypes=args;f.restype=ctypes.c_int
    return lib

def legacy_encode(data):
    require(0 < len(data) <= MAX_RAW, 'invalid raw size')
    lib=_liblz4(); pieces=[LEGACY_MAGIC]
    for offset in range(0,len(data),LZ4_BLOCK):
        block=data[offset:offset+LZ4_BLOCK]
        cap=lib.LZ4_compressBound(len(block));out=ctypes.create_string_buffer(cap)
        n=lib.LZ4_compress_default(block,out,len(block),cap)
        require(n>0,'LZ4 encode failed')
        pieces.extend((struct.pack('<I',n),out.raw[:n]))
    return b''.join(pieces)

def legacy_decode(data, limit=MAX_RAW):
    require(0 < limit <= MAX_RAW, 'invalid expansion limit')
    require(data.startswith(LEGACY_MAGIC), 'not legacy LZ4')
    lib=_liblz4();pos=4;pieces=[];total=0;last=None
    max_compressed=lib.LZ4_compressBound(LZ4_BLOCK)
    while pos < len(data):
        require(len(data)-pos>=4,'truncated LZ4 block size')
        n=struct.unpack_from('<I',data,pos)[0];pos+=4
        require(n>0 and n<=max_compressed and pos+n<=len(data),'invalid LZ4 block size')
        require(last is None or last==LZ4_BLOCK,'short non-final LZ4 block')
        cap=min(LZ4_BLOCK,limit-total)
        require(cap>0,'LZ4 expansion limit exceeded')
        out=ctypes.create_string_buffer(cap)
        length=lib.LZ4_decompress_safe(data[pos:pos+n],out,n,cap)
        require(length>0,'invalid LZ4 block or expansion bound exceeded')
        pieces.append(out.raw[:length]);total+=length;last=length;pos+=n
    require(total>0,'empty LZ4 stream')
    return b''.join(pieces)

def decode(data, limit=MAX_RAW):
    require(0 < limit <= MAX_RAW, 'invalid expansion bound')
    kind=codec(data)
    if kind=='raw-arm64':
        require(len(data)<=limit,'raw image exceeds limit');return data
    if kind=='lz4-legacy': return legacy_decode(data,limit)
    if kind=='gzip':
        try:
            obj=zlib.decompressobj(wbits=31)
            out=obj.decompress(data,limit+1)
        except zlib.error as e: raise LabError('invalid gzip') from e
        require(len(out)<=limit and obj.eof and not obj.unconsumed_tail and not obj.unused_data,
                'gzip corrupt, concatenated, truncated or expansion limit exceeded')
        return out
    raise LabError('unsupported kernel encoding: '+kind)

def encode(data, kind):
    require(0<len(data)<=MAX_RAW,'raw image exceeds bound')
    if kind=='raw-arm64':return data
    if kind=='gzip':return gzip.compress(data,mtime=0)
    if kind=='lz4-legacy':return legacy_encode(data)
    raise LabError('unsupported encoding')

def arm_extent(data):
    require(64<=len(data)<=MAX_RAW and data[56:60]==ARM_MAGIC,'missing ARM64 Image header')
    offset,extent,flags=struct.unpack_from('<QQQ',data,8)
    require(not flags&1, 'big-endian Image unsupported')
    require(len(data)<=extent<=MAX_RAW, 'invalid effective image extent')
    return offset,extent,flags

# Deliberately narrow recognizer for the stock Qin v2.0.7 trailing table.
# It verifies record boundaries and referenced code ranges, not CFI opcodes.
QIN_CIE = bytes.fromhex('1400000000000000017a5200017c1e011b0c1f0000000000')

def inspect_arm64(data):
    require(64<=len(data)<=MAX_RAW and data[56:60]==ARM_MAGIC,'missing ARM64 Image header')
    offset,extent,flags=struct.unpack_from('<QQQ',data,8)
    require(not flags&1 and 64<=extent<=MAX_RAW,'invalid effective image extent')
    report={'text_offset':offset,'declared_extent':extent,'serialized_bytes':len(data),
            'copy_bytes':align(len(data),8),'flags':flags,'tail_bytes':max(0,len(data)-extent),
            'tail_kind':'none','tail_records':0}
    if len(data)<=extent:return report
    tail=memoryview(data)[extent:]
    require(len(tail)>=48 and tail[:24]==QIN_CIE,'unrecognized bytes after declared extent')
    pos=24; count=0; low=extent; high=0
    while pos<len(tail)-4:
        require(pos+20<=len(tail),'truncated unwind record')
        n,cie,rel,span=struct.unpack_from('<IIiI',tail,pos)
        require(n in (20,28,36,44) and pos+n+4<=len(tail)-4,'unsupported unwind record length')
        require(cie==pos+4 and tail[pos+16]==0,'invalid CIE reference or augmentation')
        start=extent+pos+8+rel
        require(64<=start<extent and 0<span<=extent-start,'unwind code interval outside declared extent')
        low=min(low,start);high=max(high,start+span);count+=1;pos+=n+4
    require(count>0 and pos+4==len(tail) and tail[pos:pos+4]==bytes(4),'invalid unwind terminator')
    report.update(tail_kind='qin_v2_0_7_eh_frame_shape',tail_records=count,
                  tail_sha256=hashlib.sha256(tail).hexdigest(),code_start_min=low,code_end_max=high)
    return report

def assemble(stock, loader, payload=b'', *, capacity=PARTITION, reserve=0):
    """In-memory unsigned layout experiment. Refuses signed/trailed input.

    Does not authenticate image, validate LK, modify vendor_boot, emit a file,
    or perform Android verified boot. Use synthetic fixtures only until reviewed.
    """
    b=parse(stock)
    require(not b.signature and not b.trailer,'signed or trailed image: inspect only; no signing/AVB operation')
    require(0<capacity<=MAX_RAW and 0<=reserve<capacity,'invalid size budget')
    require(64<=len(loader)<=CHAIN_OFFSET,'loader exceeds chain offset')
    original=decode(b.kernel)
    layout=inspect_arm64(original)
    extent=layout['declared_extent']
    copy_end=CHAIN_OFFSET+layout['copy_bytes']
    arm_extent(loader)
    require(not any(loader[40:56]),'loader metadata fields already occupied')
    require(len(payload)<=MAX_RAW,'payload too large')
    base=bytearray(loader)
    # Keep the payload clear of both the serialized copy and the runtime/BSS extent.
    payload_at=align(max(copy_end,CHAIN_OFFSET+extent),16) if payload else 0
    raw_end=payload_at+len(payload) if payload else copy_end
    mapped=align(max(CHAIN_OFFSET+extent,raw_end),1<<20)
    require(raw_end<=MAX_RAW and mapped<=MAX_RAW,'combined mapping too large')
    struct.pack_into('<Q',base,16,mapped)
    struct.pack_into('<Q',base,40,len(original))
    struct.pack_into('<Q',base,48,payload_at)
    raw=bytes(base).ljust(CHAIN_OFFSET,b'\0')+original
    raw=raw.ljust(copy_end,b'\0')
    if payload:raw=raw.ljust(payload_at,b'\0')+payload
    new_kernel=encode(raw,codec(b.kernel))  # no unverified codec switches
    header=bytearray(b.header)
    struct.pack_into('<I',header,8,len(new_kernel))
    candidate=bytes(header)+padded(new_kernel)+padded(b.ramdisk)
    require(len(candidate)+reserve<=capacity,'candidate exceeds reference partition budget')
    audited=parse(candidate)
    require(audited.ramdisk==b.ramdisk and decode(audited.kernel)==raw,'round trip mismatch')
    return candidate,{'status':'LAB_LAYOUT_ONLY_NOT_FLASHABLE','encoding':codec(new_kernel),
                      'output_bytes':len(candidate),'budget_bytes':capacity,'reserve_bytes':reserve,
                      'headroom_bytes':capacity-reserve-len(candidate),'raw_bytes':len(raw),
                      'mapped_bytes':mapped,'android_offset':CHAIN_OFFSET,'payload_offset':payload_at,
                      'original_layout':layout,'original_kernel_sha256':digest(original),'ramdisk_sha256':digest(b.ramdisk),
                      'candidate_sha256':digest(candidate)}

def read_regular(path):
    flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    fd=os.open(path,flags)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());require(stat.S_ISREG(st.st_mode),'not a regular file')
        require(st.st_size<=MAX_RAW,'file exceeds inspection budget')
        data=f.read(MAX_RAW+1);require(len(data)<=MAX_RAW,'file exceeds inspection budget');return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('boot_image',help='READ ONLY: regular local boot image')
    args=p.parse_args()
    try:
        print(json.dumps(parse(read_regular(args.boot_image)).audit(),indent=2))
    except (OSError,ValueError) as e:p.exit(2,str(e)+'\n')

if __name__=='__main__':main()
