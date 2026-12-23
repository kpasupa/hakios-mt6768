import unittest
from memory_guard import validate_candidate,Invalid
from boot_audit import dt_container
from test_boot_audit import fake_fdt

class GuardTest(unittest.TestCase):
    def setUp(self):
        self.e={'memory_nodes':{'/memory':[[0x40000000,0x40000000]]},
                'memreserve':[[0x45000000,0x4000]],
                'reserved_memory':{'/reserved-memory/modem':{'reg':[[0x70000000,0x02000000]]}}}
        self.extra={'loader':[[0x40080000,0x100000]],'runtime_dtb':[[0x4bc80000,0x10000]]}
    def run_guard(self,addr=0x50000000,size=0x04000000,live=True,extra=None):
        return validate_candidate(self.e,addr,size,self.extra if extra is None else extra,live_capture_confirmed=live)
    def test_good_synthetic(self):
        self.assertFalse(self.run_guard()['device_boot_authorized'])
    def test_static_refused(self):
        with self.assertRaisesRegex(Invalid,'static'):self.run_guard(live=False)
    def test_reserved_overlap(self):
        with self.assertRaisesRegex(Invalid,'modem'):self.run_guard(0x70000000,0x4000)
    def test_memreserve_overlap(self):
        with self.assertRaisesRegex(Invalid,'memreserve'):self.run_guard(0x45000000,0x4000)
    def test_extra_overlap(self):
        with self.assertRaisesRegex(Invalid,'loader'):self.run_guard(0x40080000,0x4000)
    def test_unresolved_dynamic(self):
        self.e['reserved_memory']['dynamic']={'size':0x100000}
        with self.assertRaisesRegex(Invalid,'unresolved'):self.run_guard()
    def test_range_outside(self):
        with self.assertRaisesRegex(Invalid,'not contained'):self.run_guard(0xc0000000)
    def test_extra_missing(self):
        with self.assertRaisesRegex(Invalid,'protected'):self.run_guard(extra={})
    def test_alignment(self):
        with self.assertRaisesRegex(Invalid,'aligned'):self.run_guard(0x50000001)
    def test_overflow(self):
        with self.assertRaisesRegex(Invalid,'invalid physical'):self.run_guard(1<<64)
if __name__=='__main__':unittest.main()
