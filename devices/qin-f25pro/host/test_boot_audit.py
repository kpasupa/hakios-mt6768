import gzip
import struct
import unittest
from boot_audit import boot, vendor_boot, dt_container, Invalid, aligned

def pad(b,page=4096):return b+b'\0'*(-len(b)%page)

def fake_image():
    b=bytearray(256);b[56:60]=b'ARM\x64';struct.pack_into('<Q',b,16,4096)
    return bytes(b)

def fake_boot(version=4,kernel=None,sig=b'AVB0fake',size=None):
    # Deliberately non-bootable test data: no executable kernel or real signature.
    k=kernel if kernel is not None else gzip.compress(fake_image(),mtime=0)
    r=b'synthetic ramdisk'
    h=bytearray(4096);h[:8]=b'ANDROID!'
    struct.pack_into('<4I',h,8,len(k),len(r),0,size or (1584 if version==4 else 1580))
    struct.pack_into('<I',h,40,version)
    h[44:56]=b'test=fixture'
    if version==4:struct.pack_into('<I',h,1580,len(sig))
    else:sig=b''
    return bytes(h)+pad(k)+pad(r)+pad(sig)

def fake_vendor(entry_off=0):
    h=bytearray(4096);h[:8]=b'VNDRBOOT'
    r=b'synthetic vendor ramdisk';d=b'fake DTB';table=bytearray(108);bc=b'test=y'
    struct.pack_into('<5I',h,8,4,4096,0x40080000,0x48000000,len(r))
    struct.pack_into('<2IQ4I',h,2096,2128,len(d),0x4bc80000,len(table),1,108,len(bc))
    struct.pack_into('<3I',table,0,len(r),entry_off,1)
    return bytes(h)+pad(r)+pad(d)+pad(table)+pad(bc)

def fake_fdt():
    strings=b'#address-cells\0#size-cells\0reg\0'
    def node(n):return struct.pack('>I',1)+pad(n+b'\0',4)
    def prop(o,b):return struct.pack('>3I',3,len(b),o)+pad(b,4)
    end=struct.pack('>I',2)
    s=node(b'')+prop(0,struct.pack('>I',2))+prop(15,struct.pack('>I',2))
    s+=node(b'memory@40000000')+prop(27,struct.pack('>QQ',0x40000000,0x10000000))+end+end+struct.pack('>I',9)
    st=56+len(s)
    h=struct.pack('>10I',0xd00dfeed,st+len(strings),56,st,40,17,16,0,len(strings),len(s))
    return h+b'\0'*16+s+strings

class Test(unittest.TestCase):
    def test_v4(self):
        x=boot(fake_boot());self.assertEqual(x['version'],4)
        self.assertEqual(x['sections']['kernel']['offset'],4096)
        self.assertEqual(x['kernel_encoding'],'gzip')
        self.assertFalse(x['boot_signature_verified'])
    def test_v3(self):self.assertEqual(boot(fake_boot(3))['sections']['boot_signature']['size'],0)
    def test_lz4_legacy(self):self.assertEqual(boot(fake_boot(kernel=b'\x02\x21\x4c\x18'+b'evil'))['kernel_encoding'],'lz4-legacy')
    def test_lz4_frame(self):self.assertEqual(boot(fake_boot(kernel=b'\x04\x22\x4d\x18'+b'x'))['kernel_encoding'],'lz4-frame')
    def test_image(self):self.assertEqual(boot(fake_boot(kernel=fake_image()))['kernel_encoding'],'arm64-Image')
    def test_bad_magic(self):
        with self.assertRaises(Invalid):boot(b'x'*4096)
    def test_bad_header_size(self):
        with self.assertRaises(Invalid):boot(fake_boot(size=1580))
    def test_truncated_section(self):
        with self.assertRaises(Invalid):boot(fake_boot()[:8192])
    def test_partition_limit(self):
        with self.assertRaises(Invalid):boot(fake_boot(),4096)
    def test_avb_footer(self):
        b=fake_boot();v=b'AVB0'+b'x'*60
        f=struct.pack('>4sIIQQQ',b'AVBf',1,0,len(b),len(b),len(v))+b'\0'*28
        self.assertEqual(boot(b+v+f)['avb_footer']['vbmeta_offset'],len(b))
    def test_bad_footer(self):
        b=fake_boot(); f=struct.pack('>4sIIQQQ',b'AVBf',1,0,len(b),len(b)+999,128)+b'\0'*28
        with self.assertRaises(Invalid):boot(b+f)
    def test_vendor_header(self):
        x=vendor_boot(fake_vendor());self.assertEqual(x['dtb_addr'],0x4bc80000)
        self.assertEqual(x['ramdisk_entries'],1)
    def test_vendor_invalid_fragment(self):
        with self.assertRaises(Invalid):vendor_boot(fake_vendor(entry_off=99))
    def test_fdt(self):
        x=dt_container(fake_fdt())
        self.assertEqual(x['entries'][0]['memory_nodes']['/memory@40000000'],[[0x40000000,0x10000000]])
    def test_dt_table(self):
        d=fake_fdt();h=struct.pack('>8I',0xd7b7ab1e,64+len(d),32,32,1,32,2048,0)
        e=struct.pack('>8I',len(d),64,0,0,0,0,0,0)
        self.assertEqual(dt_container(h+e+d)['entries'][0]['offset'],64)
    def test_bad_dt_entry(self):
        d=fake_fdt();h=struct.pack('>8I',0xd7b7ab1e,64+len(d),32,32,1,32,2048,0)
        e=struct.pack('>8I',len(d),100000,0,0,0,0,0,0)
        with self.assertRaises(Invalid):dt_container(h+e+d)

if __name__=='__main__':unittest.main()
