# SPDX-License-Identifier: MIT
import copy
import struct
import unittest

from boot_audit import Invalid
from lk_memory import REQUIRED, check_plan, diagnose


def fixture(*, dynamic=False, translation=b'', status=b'okay\0', cells=2,
            overlap=False, nested=False):
    """Synthetic FDT with invented host-only ranges, no device provenance."""
    strings = bytearray()
    def prop(name, value):
        offset = len(strings)
        strings.extend(name.encode() + b'\0')
        return struct.pack('>III', 3, len(value), offset) + value + bytes(-len(value) % 4)
    def node(name, props=b'', children=b''):
        name = name.encode() + b'\0'
        return struct.pack('>I', 1) + name + bytes(-len(name) % 4) + props + children + struct.pack('>I', 2)
    root_props = prop('#address-cells', struct.pack('>I', cells)) + prop('#size-cells', struct.pack('>I', 2))
    memory = node('memory', prop('reg', struct.pack('>QQ', 0x10000, 0x1000000)) + prop('status', status))
    if overlap:
        memory += node('memory@20000', prop('reg', struct.pack('>QQ', 0x20000, 0x10000)))
    reservation = (prop('size', struct.pack('>Q', 0x4000)) if dynamic
                   else prop('reg', struct.pack('>QQ', 0x20000, 0x4000)))
    child = node('pool') if nested else b''
    reserved = node('reserved-memory', prop('ranges', translation), node('modem', reservation, child))
    structure = node('', root_props, memory + reserved) + struct.pack('>I', 9)
    string_offset = 56 + len(structure)
    header = struct.pack('>10I', 0xd00dfeed, string_offset + len(strings), 56,
                         string_offset, 40, 17, 16, 0, len(strings), len(structure))
    return header + bytes(16) + structure + strings


def plan():
    # All addresses are synthetic and used only in this test fixture.
    return {'protected': {name: [[0x40000 + index * 0x4000, 0x4000]]
                          for index, name in enumerate(sorted(REQUIRED))},
            'candidates': [{'name': 'xnu', 'base': 0x100000, 'size': 0x40000}]}


class MemoryPlanTests(unittest.TestCase):
    def test_success_is_still_hold(self):
        report = check_plan(fixture(), plan())
        self.assertEqual(report['candidates']['xnu'], [0x100000, 0x140000])
        self.assertEqual(report['status'], 'HOLD_OFFLINE_INTERVALS_CHECKED')
        self.assertFalse(report['device_boot_authorized'])
        self.assertFalse(report['runtime_verified'])

    def test_each_boot_component_required(self):
        for role in REQUIRED:
            with self.subTest(role=role):
                value = plan()
                del value['protected'][role]
                with self.assertRaises(Invalid):
                    check_plan(fixture(), value)

    def test_empty_component_refused(self):
        value = plan()
        value['protected']['stack'] = []
        with self.assertRaises(Invalid):
            check_plan(fixture(), value)

    def test_candidates_cannot_overlap(self):
        value = plan()
        value['candidates'].append({'name': 'other', 'base': 0x110000, 'size': 0x4000})
        with self.assertRaisesRegex(Invalid, 'overlaps xnu'):
            check_plan(fixture(), value)

    def test_input_is_not_mutated(self):
        value = plan()
        saved = copy.deepcopy(value)
        check_plan(fixture(), value)
        self.assertEqual(value, saved)

    def test_dynamic_refused(self):
        with self.assertRaisesRegex(Invalid, 'unresolved reservation'):
            check_plan(fixture(dynamic=True), plan())

    def test_translated_reserved_memory_refused(self):
        with self.assertRaisesRegex(Invalid, 'translation'):
            check_plan(fixture(translation=bytes(24)), plan())

    def test_disabled_ram_refused(self):
        with self.assertRaisesRegex(Invalid, 'RAM bank'):
            check_plan(fixture(status=b'disabled\0'), plan())

    def test_overlapping_ram_banks_refused(self):
        with self.assertRaisesRegex(Invalid, 'overlapping RAM'):
            check_plan(fixture(overlap=True), plan())

    def test_nested_reservations_refused(self):
        with self.assertRaisesRegex(Invalid, 'nested reservations'):
            check_plan(fixture(nested=True), plan())

    def test_invalid_cells_refused(self):
        with self.assertRaisesRegex(Invalid, 'cell widths'):
            diagnose(fixture(cells=0))

    def test_empty_cells_refused(self):
        raw = bytearray(fixture())
        struct.pack_into('>I', raw, 68, 0)  # root #address-cells property length
        with self.assertRaises(Invalid):
            diagnose(raw)

    def test_truncations_rejected(self):
        raw = fixture()
        for end in range(len(raw)):
            with self.subTest(end=end), self.assertRaises(Invalid):
                diagnose(raw[:end])

    def test_boolean_address_refused(self):
        value = plan()
        value['candidates'][0]['base'] = True
        with self.assertRaises(Invalid):
            check_plan(fixture(), value)


if __name__ == '__main__':
    unittest.main()
