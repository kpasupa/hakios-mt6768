# SPDX-License-Identifier: MIT
import os,struct,unittest,gzip,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import bootlab as b

def arm(size=1217,extent=None):
    # Header fixture only; deliberately not executable ARM instructions.
    data=bytearray(b'\x55'*size);data[:64]=bytes(64)
    struct.pack_into('<QQQ',data,8,0x80000,extent or size,0)
    data[56:60]=b'ARM\x64'
    return bytes(data)

def fixture(kernel,ramdisk=b'RAMDISK'*129,signature=b'',trailer=b''):
    # Independent fixed-offset AOSP v4 layout fixture.
    header=bytearray(4096);header[:8]=b'ANDROID!'
    struct.pack_into('<IIII',header,8,len(kernel),len(ramdisk),0x12345678,1584)
    struct.pack_into('<I',header,40,4);header[44:53]=b'lab-only\0'
    struct.pack_into('<I',header,1580,len(signature))
    result=bytes(header)
    for section in (kernel,ramdisk,signature):result+=section+b'\0'*((-len(section))%4096)
    return result+trailer

class BootTests(unittest.TestCase):
    def test_layout(self):
        x=fixture(arm(5000),b'R'*10,b'Z'*4096,b'foot')
        p=b.parse(x)
        self.assertEqual(p.offsets,(4096,12288,16384));self.assertEqual(p.trailer,b'foot')
        self.assertEqual(p.audit()['version'],4);self.assertFalse(p.audit()['unsigned_layout_only'])
    def test_raw_chain(self): self.chain('raw-arm64')
    def test_gzip_chain(self): self.chain('gzip')
    def test_lz4_chain(self): self.chain('lz4-legacy')
    def chain(self,kind):
        orig=arm(5001,extent=8192);loader=arm(111);payload=b'MOCK_XNUP_NOT_EXECUTABLE'
        stock=fixture(b.encode(orig,kind));out,report=b.assemble(stock,loader,payload,reserve=8192)
        q=b.parse(out);raw=b.decode(q.kernel)
        self.assertEqual(q.ramdisk,b.parse(stock).ramdisk)
        self.assertEqual(q.header[:8],stock[:8]);self.assertEqual(q.header[12:],stock[12:4096])
        self.assertEqual(b.codec(q.kernel),kind)
        self.assertEqual(raw[b.CHAIN_OFFSET:b.CHAIN_OFFSET+len(orig)],orig)
        self.assertEqual(struct.unpack_from('<Q',raw,40)[0],len(orig))
        at=struct.unpack_from('<Q',raw,48)[0];self.assertEqual(at%16,0);self.assertEqual(raw[at:],payload)
        self.assertGreaterEqual(struct.unpack_from('<Q',raw,16)[0],len(raw))
        self.assertEqual(report['status'],'LAB_LAYOUT_ONLY_NOT_FLASHABLE')
        self.assertEqual(report['headroom_bytes'],b.PARTITION-8192-len(out))
    def test_without_payload(self):
        orig=arm();out,_=b.assemble(fixture(orig),arm(97));raw=b.decode(b.parse(out).kernel)
        self.assertEqual(struct.unpack_from('<Q',raw,48)[0],0);self.assertEqual(raw[b.CHAIN_OFFSET:],b.padded(orig,8))
    def test_lz4_multi_block(self):
        raw=arm(b.LZ4_BLOCK+123)
        enc=b.legacy_encode(raw);self.assertEqual(enc[:4],bytes.fromhex('02214c18'))
        self.assertEqual(b.legacy_decode(enc),raw)
    def test_lz4_independent_literal_vector(self):
        # Standard LZ4 block: token 0x50 (five trailing literals), bytes 'hello'.
        vec=bytes.fromhex('02214c18060000005068656c6c6f')
        self.assertEqual(b.legacy_decode(vec),b'hello')
    def test_lz4_short_nonfinal(self):
        block=bytes.fromhex('060000005068656c6c6f')
        with self.assertRaises(b.LabError):b.legacy_decode(b.LEGACY_MAGIC+block+block)
    def test_lz4_truncated(self):
        with self.assertRaises(b.LabError):b.legacy_decode(b.legacy_encode(b'hello')[:-1])
    def test_lz4_invalid_size(self):
        for n in (0,0xffffffff):
            with self.assertRaises(b.LabError):b.legacy_decode(b.LEGACY_MAGIC+struct.pack('<I',n))
    def test_lz4_expansion_limit(self):
        with self.assertRaises(b.LabError):b.legacy_decode(b.legacy_encode(b'x'*1024),100)
    def test_gzip_expansion_limit(self):
        with self.assertRaises(b.LabError):b.decode(gzip.compress(b'x'*1024),100)
    def test_gzip_concatenated(self):
        with self.assertRaises(b.LabError):b.decode(gzip.compress(b'one')+gzip.compress(b'two'))
    def test_signed_input_refused(self):
        with self.assertRaisesRegex(b.LabError,'signed or trailed'):b.assemble(fixture(arm(),signature=b'X'),arm())
    def test_trailer_refused(self):
        with self.assertRaisesRegex(b.LabError,'signed or trailed'):b.assemble(fixture(arm(),trailer=b'X'),arm())
    def test_wrong_header_version(self):
        x=bytearray(fixture(arm()));struct.pack_into('<I',x,40,3)
        with self.assertRaises(b.LabError):b.parse(bytes(x))
    def test_header_size(self):
        x=bytearray(fixture(arm()));struct.pack_into('<I',x,20,1580)
        with self.assertRaises(b.LabError):b.parse(bytes(x))
    def test_truncated_v4(self):
        with self.assertRaises(b.LabError):b.parse(fixture(arm())[:-1])
    def test_nonzero_padding(self):
        x=bytearray(fixture(arm()));x[4095]=1
        with self.assertRaises(b.LabError):b.parse(bytes(x))
    def test_reserved_fields(self):
        x=bytearray(fixture(arm()));x[24]=1
        with self.assertRaises(b.LabError):b.parse(bytes(x))
    def test_impossible_budget(self):
        with self.assertRaisesRegex(b.LabError,'budget'):b.assemble(fixture(arm()),arm(),capacity=4096)
    def test_budget_exact(self):
        src=fixture(arm());loader=arm();candidate,_=b.assemble(src,loader)
        x,_=b.assemble(src,loader,capacity=len(candidate)+23,reserve=23);self.assertEqual(x,candidate)
        with self.assertRaises(b.LabError):b.assemble(src,loader,capacity=len(candidate)+22,reserve=23)
    def test_loader_limit(self):
        with self.assertRaises(b.LabError):b.assemble(fixture(arm()),arm(b.CHAIN_OFFSET+1))
    def test_bad_kernel_arm_header(self):
        with self.assertRaises(b.LabError):b.assemble(fixture(gzip.compress(b'not ARM')),arm())
    def test_bad_extent(self):
        with self.assertRaises(b.LabError):b.assemble(fixture(arm(200,extent=100)),arm())
    def test_reserved_loader_fields(self):
        x=bytearray(arm());x[40]=1
        with self.assertRaises(b.LabError):b.assemble(fixture(arm()),bytes(x))
    def test_unsupported_lz4_frame(self):
        with self.assertRaisesRegex(b.LabError,'unsupported'):b.assemble(fixture(bytes.fromhex('04224d18')),arm())
    def test_wrong_loader_magic(self):
        with self.assertRaises(b.LabError):b.assemble(fixture(arm()),b'\0'*64)

if __name__=='__main__':unittest.main()
