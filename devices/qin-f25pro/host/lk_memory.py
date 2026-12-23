# SPDX-License-Identifier: MIT
"""Bounded LK FDT diagnostics and offline placement checks. No physical access.

The caller supplies a saved FDT and every protected boot component. A parsed
FDT cannot establish map completeness or authenticity. No result authorizes boot.
"""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

from boot_audit import Invalid, fdt, need
from memory_guard import interval, validate_candidate


REQUIRED = frozenset(('loader', 'stack', 'chain_source', 'chain_destination',
                      'payload', 'ramdisk', 'dtb', 'framebuffer', 'firmware',
                      'modem', 'secure'))
MAX_RANGES = 1024


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) |
                 getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size <= limit,
             'expected a bounded regular file')
        data = stream.read(limit + 1)
        need(len(data) <= limit, 'file grew beyond limit')
        return data


def ranges(values):
    need(isinstance(values, list) and 0 < len(values) <= MAX_RANGES,
         'missing or excessive interval list')
    for value in values:
        need(isinstance(value, list) and len(value) == 2, 'expected [base, size]')
        interval(*value)
    return values


def diagnose(raw):
    report = fdt(raw)
    report['fdt_sha256'] = hashlib.sha256(raw).hexdigest()
    report['status'] = 'HOLD_OFFLINE_DIAGNOSTIC'
    report['runtime_verified'] = False
    report['device_boot_authorized'] = False
    return report


def check_plan(raw, plan):
    """Validate explicit destinations against this snapshot; never choose addresses."""
    entry = diagnose(raw)
    need(isinstance(plan, dict), 'expected plan object')
    protected = plan.get('protected')
    need(isinstance(protected, dict) and REQUIRED <= protected.keys() and
         len(protected) <= MAX_RANGES, 'all protected boot component roles are required')
    for name, values in protected.items():
        need(isinstance(name, str) and name, 'invalid protected role')
        ranges(values)
    need(sum(map(len, protected.values())) <= MAX_RANGES, 'too many protected intervals')
    need(entry['reserved_memory_identity'], 'reserved-memory translation is unresolved')
    need(not entry['nested_reservations'], 'nested reservations are unsupported')
    need(entry['reserved_memory_status'] in ('ok', 'okay'), 'reserved-memory status is unresolved')
    need(entry['memory_nodes'], 'RAM banks missing')
    banks = []
    for name, values in entry['memory_nodes'].items():
        need(entry['memory_status'][name] in ('ok', 'okay'), 'RAM bank is disabled or unresolved')
        banks.extend(interval(*value) for value in ranges(values))
    need(len(banks) <= MAX_RANGES, 'too many RAM banks')
    banks.sort()
    need(all(left[1] <= right[0] for left, right in zip(banks, banks[1:])),
         'overlapping RAM banks')
    for node in entry['reserved_memory'].values():
        need(node['status'] in ('ok', 'okay', 'disabled'), 'unknown reservation status')
    candidates = plan.get('candidates')
    need(isinstance(candidates, list) and 0 < len(candidates) <= 64,
         'missing or excessive candidates')
    accepted = {}
    obstacles = dict(protected)
    for candidate in candidates:
        need(isinstance(candidate, dict) and set(candidate) == {'name', 'base', 'size'},
             'expected candidate name, base and size')
        name = candidate['name']
        need(isinstance(name, str) and name and name not in obstacles and
             name not in accepted, 'duplicate or invalid candidate name')
        # This legacy flag only enables interval math; it does not authenticate input.
        result = validate_candidate(entry, candidate['base'], candidate['size'],
                                    obstacles, live_capture_confirmed=True)
        accepted[name] = result['candidate']
        obstacles[name] = [[candidate['base'], candidate['size']]]
    return {'status': 'HOLD_OFFLINE_INTERVALS_CHECKED', 'fdt_sha256': entry['fdt_sha256'],
            'candidates': accepted, 'runtime_verified': False,
            'device_boot_authorized': False,
            'unresolved': ['same-boot capture authenticity', 'reservation completeness',
                           'LK acceptance and hardware execution', 'MMIO and DMA ownership']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fdt', type=Path, help='saved binary FDT, never a physical pointer')
    parser.add_argument('--plan', type=Path, help='explicit integer intervals; no defaults')
    args = parser.parse_args()
    try:
        raw = read_regular(args.fdt, 2 << 20)
        result = (check_plan(raw, json.loads(read_regular(args.plan, 1 << 20)))
                  if args.plan else diagnose(raw))
        print(json.dumps(result, indent=2))
    except (OSError, ValueError) as error:
        parser.exit(2, str(error) + '\n')


if __name__ == '__main__':
    main()
