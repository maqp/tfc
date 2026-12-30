#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

import shutil
import subprocess
import sys
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory


REPO_ROOT = Path(__file__).resolve().parents[2]

E2E_CASES = '''\
import unittest
from pathlib import Path

class TestAttempts(unittest.TestCase):
    def setUp(self):
        self.assertFalse(hasattr(self, 'attempt'))
        counter = Path(f'{self._testMethodName}.attempts')
        self.attempt = int(counter.read_text()) + 1 if counter.exists() else 1
        counter.write_text(str(self.attempt))
        self.addCleanup(Path(f'{self._testMethodName}.{self.attempt}.cleaned').touch)
        if self._testMethodName == 'test_setup_recovers':
            self.assertEqual(self.attempt, 11, 'transient setup failure')

    def test_setup_recovers(self):
        pass

    def test_subtest_recovers(self):
        with self.subTest(attempt=self.attempt):
            self.assertEqual(self.attempt, 11, 'transient subtest failure')

    def test_subtest_still_fails(self):
        with self.subTest(attempt=self.attempt):
            self.fail(f'persistent subtest failure {self.attempt}')
'''

UNIT_CASE = '''\
from pathlib import Path

def test_unit_still_fails():
    with Path('unit.attempts').open('a') as counter:
        counter.write('attempt\\n')
    assert False, 'unit failure'
'''


class TestE2EReruns(unittest.TestCase):
    """Exercise the suite policy with real pytest attempts and reports."""

    def test_retry_limit_cleanup_and_final_failure_log(self) -> None:
        """Retry E2E failures up to ten times and log only the persistent failure."""
        for parallel_args in ((), ('-n', '2')):
            with self.subTest(parallel_args=parallel_args), TemporaryDirectory() as directory:
                root      = Path(directory)
                tests     = root / 'tests'
                e2e_tests = tests / 'end_to_end'
                (e2e_tests / 'common').mkdir(parents=True)
                shutil.copyfile(REPO_ROOT / 'pytest.ini', root / 'pytest.ini')
                for path in ('__init__.py', 'end_to_end/__init__.py', 'end_to_end/common/__init__.py',
                             'end_to_end/common/e2e_settings.py'):
                    shutil.copyfile(REPO_ROOT / 'tests' / path, tests / path)
                config = (REPO_ROOT / 'tests/conftest.py').read_text(encoding='utf-8')
                config += "\nE2E_ERROR_LOG_PATH = Path(__file__).with_name('e2e-errors.txt')\n"
                (tests / 'conftest.py').write_text(config, encoding='utf-8')
                (e2e_tests / 'test_attempts.py').write_text(E2E_CASES, encoding='utf-8')
                (tests / 'test_unit.py').write_text(UNIT_CASE, encoding='utf-8')

                result = subprocess.run([sys.executable, '-m', 'pytest', '-q', *parallel_args, 'tests'],
                                        cwd            = root,
                                        capture_output = True,
                                        text           = True,
                                        timeout        = 30)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                self.assertIn('30 rerun', output)
                for case in ('test_setup_recovers', 'test_subtest_recovers', 'test_subtest_still_fails'):
                    self.assertEqual((root / f'{case}.attempts').read_text(), '11')
                    self.assertEqual(len(list(root.glob(f'{case}.*.cleaned'))), 11)
                self.assertEqual((root / 'unit.attempts').read_text(), 'attempt\n')

                failures = (tests / 'e2e-errors.txt').read_text(encoding='utf-8')
                self.assertEqual(sum(line.startswith('=== ') for line in failures.splitlines()), 1, failures)
                self.assertIn('persistent subtest failure 11', failures)
