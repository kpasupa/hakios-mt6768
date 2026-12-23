# SPDX-License-Identifier: MIT
"""Regression tests use non-executable ARM64 headers and unsigned v4 fixtures."""
import gzip
import struct
import unittest

import bootlab as b
from test_bootlab import arm, fixture


class QinLayoutTests(unittest.TestCase):
    def test_payload_outside_runtime_extent(self):
        original = arm(5001, extent=0x200000)
        stock = fixture(gzip.compress(original, mtime=0))
        candidate, report = b.assemble(stock, arm(97), b'MOCK_PAYLOAD')
        raw = b.decode(b.parse(candidate).kernel)
        at = report['payload_offset']
        self.assertGreaterEqual(at, b.CHAIN_OFFSET + 0x200000)
        self.assertEqual(at % 16, 0)
        self.assertEqual(raw[b.CHAIN_OFFSET:b.CHAIN_OFFSET + len(original)], original)
        self.assertFalse(any(raw[b.CHAIN_OFFSET + len(original):at]))
        self.assertEqual(raw[at:], b'MOCK_PAYLOAD')
        self.assertEqual(struct.unpack_from('<Q', raw, 48)[0], at)
        self.assertGreaterEqual(struct.unpack_from('<Q', raw, 16)[0], at + 12)

    def test_full_v4_cmdline_is_preserved(self):
        stock = bytearray(fixture(arm()))
        stock[44:1580] = bytes(range(256)) * 6
        candidate, _ = b.assemble(bytes(stock), arm(97))
        self.assertEqual(candidate[44:1580], stock[44:1580])


if __name__ == '__main__':
    unittest.main()
