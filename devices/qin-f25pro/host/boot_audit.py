"""Read-only audit of Android v4 boot, vendor_boot and DT tables/FDT.
No packing, signing, flashing, booting, or device interaction.
"""
import argparse
import json
import struct
from pathlib import Path

class Invalid(ValueError):
    pass

def need(ok, why):
    if not ok:
        raise Invalid(why)

def u32(b, o, endian='<'):
    need(0 <= o <= len(b)-4, 'truncated integer')
    return struct.unpack_from(endian+'I', b, o)[0]

def aligned(n, page):
    return (n+page-1)//page*page

def section(b, off, size):
    need(0 <= off <= len(b) and 0 <= size <= len(b)-off, 'truncated section')
    return b[off:off+size]

def sections(b, page, sizes, start):
    off=start
    out={}
    for k,n in sizes:
        section(b,off,n)
        out[k]={'offset':off,'size':n}
        off+=aligned(n,page)
    return out,off

def compression(b):
    if b[:4] == bytes.fromhex('02214c18'): return 'lz4-legacy'
    if b[:4] == bytes.fromhex('04224d18'): return 'lz4-frame'
    if b[:2] == bytes.fromhex('1f8b'): return 'gzip'
    if len(b)>=64 and b[56:60]==b'ARM\x64': return 'arm64-Image'
    return 'unknown'

def footer(b):
    if len(b)<64 or b[-64:-60]!=b'AVBf': return None
    _,major,minor,orig,off,size=struct.unpack_from('>4sIIQQQ',b,len(b)-64)
    need(orig<=off and off<=len(b)-64 and size<=len(b)-64-off,'invalid AVB footer bounds')
    need(size>=4 and b[off:off+4]==b'AVB0','invalid AVB0 magic')
    return {'major':major,'minor':minor,'original_size':orig,'vbmeta_offset':off,'vbmeta_size':size,'signature_verified':False}

def boot(b, limit=32<<20):
    need(len(b)<=limit,'boot partition limit exceeded')
    need(len(b)>=4096 and b[:8]==b'ANDROID!','invalid boot magic/header page')
    ks,rs,osvers,hsize=struct.unpack_from('<4I',b,8)
    version=u32(b,40)
    need(version in (3,4),'not a v3/v4 boot image')
    need(hsize=={3:1580,4:1584}[version],'wrong header size')
    need(ks>0,'empty kernel')
    sig=u32(b,1580) if version==4 else 0
    ranges,end=sections(b,4096,[('kernel',ks),('ramdisk',rs),('boot_signature',sig)],4096)
    k=section(b,ranges['kernel']['offset'],ks)
    f=footer(b)
    if f: need(f['original_size']>=max(v['offset']+v['size'] for v in ranges.values()),'AVB original size overlaps sections')
    return {'version':version,'header_size':hsize,'page_size':4096,'os_version_raw':osvers,'sections':ranges,
            'kernel_encoding':compression(k),'padded_end':end,'partition_limit':limit,
            'avb_footer':f,'boot_signature_verified':False}

def vendor_boot(b, limit=64<<20):
    need(len(b)<=limit,'vendor_boot partition limit exceeded')
    need(len(b)>=2128 and b[:8]==b'VNDRBOOT','invalid vendor_boot magic')
    version,page,kernel_addr,ramdisk_addr,rsize=struct.unpack_from('<5I',b,8)
    need(version==4,'only vendor_boot v4 supported')
    need(page>=4096 and page<=65536 and not page&(page-1),'invalid page size')
    hsize,ds=struct.unpack_from('<2I',b,2096)
    need(hsize==2128,'wrong vendor header size')
    dtb_addr=struct.unpack_from('<Q',b,2104)[0]
    ts,count,entry,cs=struct.unpack_from('<4I',b,2112)
    need((count==0 and ts==0) or (entry>=108 and count*entry==ts),'invalid ramdisk table dimensions')
    ranges,end=sections(b,page,[('vendor_ramdisk',rsize),('dtb',ds),('ramdisk_table',ts),('bootconfig',cs)],aligned(hsize,page))
    tab=ranges['ramdisk_table']['offset']
    for i in range(count):
        size,off,typ=struct.unpack_from('<3I',b,tab+i*entry)
        need(off<=rsize and size<=rsize-off,'ramdisk fragment out of bounds')
    f=footer(b)
    if f: need(f['original_size']>=max(v['offset']+v['size'] for v in ranges.values()),'AVB original size overlaps sections')
    return {'version':version,'header_size':hsize,'page_size':page,'kernel_addr':kernel_addr,'ramdisk_addr':ramdisk_addr,'dtb_addr':dtb_addr,'sections':ranges,'ramdisk_entries':count,'padded_end':end,'avb_footer':f}

def cstring(b,off,end):
    need(off<end,'bad string offset')
    i=b.find(b'\0',off,end)
    need(i>=0,'unterminated string')
    try: return b[off:i].decode('ascii'),i+1
    except UnicodeDecodeError as e: raise Invalid('non-ASCII name') from e

def fdt(raw):
    need(len(raw)>=40,'truncated FDT header')
    magic,total,so,st,ro,ver,last,cpuid,ss,sz=struct.unpack_from('>10I',raw)
    need(magic==0xd00dfeed and ver==17 and last<=17,'unsupported FDT version')
    need(40<=total<=len(raw) and total<=2<<20,'invalid FDT total or diagnostic limit exceeded')
    need(40<=ro<=so and ro%8==0 and so%4==0,'invalid FDT offsets')
    need(so+sz<=st<=total and st+ss<=total,'FDT section overflow')
    rs=[]; off=ro
    while True:
        need(off+16<=so,'missing reservation terminator')
        a,n=struct.unpack_from('>QQ',raw,off);off+=16
        if a==0 and n==0:break
        need(n>0 and a+n<=1<<64,'invalid FDT reservation')
        need(len(rs)<1024,'reservation count limit exceeded')
        rs.append([a,n])
    nodes={};stack=[];off=so;done=False;children=set();properties=0
    while off+4<=so+sz:
        token=u32(raw,off,'>');off+=4
        if token==1:
            name,off=cstring(raw,off,so+sz);off=aligned(off,4)
            need((not stack and name=='') or (bool(stack) and name and '/' not in name),'invalid node')
            need(len(stack)<64 and len(nodes)<4096,'FDT node/depth limit exceeded')
            if stack:children.add('/'.join(stack) or '/')
            stack.append(name)
            path='/'.join(stack) or '/'
            need(path not in nodes,'duplicate node')
            nodes[path]={}
        elif token==2:
            need(bool(stack),'unbalanced end node')
            stack.pop()
        elif token==3:
            need(bool(stack) and off+8<=so+sz,'bad property')
            n,s=struct.unpack_from('>2I',raw,off);off+=8
            need(s<ss and off+n<=so+sz,'bad property bounds')
            name,_=cstring(raw,st+s,st+ss)
            p=nodes['/'.join(stack) or '/']
            need(('/'.join(stack) or '/') not in children,'property after child node')
            properties+=1
            need(properties<=32768,'property count limit exceeded')
            need(name not in p,'duplicate property')
            p[name]=raw[off:off+n];off=aligned(off+n,4)
        elif token==4: pass
        elif token==9:
            need(not stack and '/' in nodes,'unclosed FDT nodes')
            done=True;break
        else: raise Invalid('unknown FDT token')
    need(done,'missing FDT end token')
    def cells(p):
        need(len(p)%4==0,'bad DT cells')
        return list(struct.unpack('>'+str(len(p)//4)+'I',p))
    def multi(v):
        a=0
        for x in v:a=(a<<32)|x
        return a
    def tuples(p,ac,sc):
        need(ac in (1,2) and sc in (1,2),'unsupported DT cell widths')
        v=cells(p);n=ac+sc
        need(n>0 and len(v)%n==0,'bad DT range cells')
        return [[multi(v[i:i+ac]),multi(v[i+ac:i+n])] for i in range(0,len(v),n)]
    def first(p,key,default):
        if key not in p:return default
        need(len(p[key])==4,'expected one cell: '+key)
        return cells(p[key])[0]
    root=nodes['/'];ac=first(root,'#address-cells',2);sc=first(root,'#size-cells',1)
    need(ac in (1,2) and sc in (1,2),'unsupported root cell widths')
    memory={};memory_status={}
    for path,p in nodes.items():
        if path.count('/')==1 and (path=='/memory' or path.startswith('/memory@') or p.get('device_type')==b'memory\0'):
            memory[path]=tuples(p.get('reg',b''),ac,sc)
            memory_status[path]=p.get('status',b'okay\0').rstrip(b'\0').decode('ascii','replace')
    reserved={}
    rm=nodes.get('/reserved-memory',{});rac=first(rm,'#address-cells',ac);rsc=first(rm,'#size-cells',sc)
    for path,p in nodes.items():
        if path.startswith('/reserved-memory/') and path.count('/')==2:
            d={}
            for name in ('reg','alloc-ranges','alloc-range'):
                if name in p:d[name]=tuples(p[name],rac,rsc)
            for name in ('size','alignment'):
                if name in p:d[name]=multi(cells(p[name]))
            for name in ('no-map','reusable'):
                if name in p:d[name]=True
            d['status']=p.get('status',b'okay\0').rstrip(b'\0').decode('ascii','replace')
            reserved[path]=d
    md=nodes.get('/mddriver',{})
    return {'total_size':total,'node_count':len(nodes),'memory_nodes':memory,'memreserve':rs,
        'reserved_memory':reserved,'chosen_properties':sorted(nodes.get('/chosen',{})),
        'memory_status':memory_status,
        'reserved_memory_identity':('/reserved-memory' not in nodes or
            (rm.get('ranges')==b'' and rac==ac and rsc==sc)),
        'nested_reservations':any(p.startswith('/reserved-memory/') and p.count('/')>2 for p in nodes),
        'reserved_memory_status':rm.get('status',b'okay\0').rstrip(b'\0').decode('ascii','replace'),
        'md_generation':first(md,'mediatek,md_generation',None)}

def dt_container(raw):
    if raw[:4]==bytes.fromhex('d00dfeed'):return {'format':'FDT','entries':[fdt(raw)]}
    need(len(raw)>=32,'truncated DT table')
    magic,total,hs,es,count,off,page,version=struct.unpack_from('>8I',raw)
    need(magic==0xd7b7ab1e and hs==32 and es>=32 and version==0,'unsupported DT table')
    need(32<=off<=total<=len(raw) and count>0 and count*es<=total-off,'DT table bounds')
    results=[]
    for i in range(count):
        size,start,id,rev=struct.unpack_from('>4I',raw,off+i*es)
        need(start>=off+count*es and size<=total-start,'DT entry bounds')
        results.append({'offset':start,'entry_size':size,'id':id,'rev':rev,**fdt(section(raw,start,size))})
    return {'format':'Android DT table','total_size':total,'table_page_size':page,'entries':results}

def main():
    p=argparse.ArgumentParser();p.add_argument('kind',choices=['boot','vendor_boot','dt']);p.add_argument('file',type=Path)
    a=p.parse_args();b=a.file.read_bytes()
    f={'boot':boot,'vendor_boot':vendor_boot,'dt':dt_container}[a.kind]
    print(json.dumps(f(b),indent=2))
if __name__=='__main__': main()
