# SPDX-License-Identifier: MIT
"""Run preserved and Qin regression tests; report missing legacy-LZ4 coverage."""
from pathlib import Path
import unittest

import bootlab


def tests(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from tests(test)
        else:
            yield test


def main():
    here = Path(__file__).resolve().parent
    suite = unittest.TestSuite()
    for directory in (here, here / 'tests'):
        suite.addTests(unittest.TestLoader().discover(str(directory)))
    try:
        bootlab._liblz4()
    except (ValueError, OSError):
        for test in tests(suite):
            if (test.__class__.__module__ == 'test_bootlab' and
                    test._testMethodName.startswith('test_lz4_')):
                name = test._testMethodName
                setattr(test, name, unittest.skip('liblz4 unavailable; codec case unverified')(
                    getattr(test, name)))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
