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

import fcntl
import os
import re
import sys

from datetime import datetime, timezone
from pathlib import Path

import pytest
from _pytest.subtests import failed_subtests_key

from tests.end_to_end.common.e2e_settings import E2E_ERROR_LOG_PATH


E2E_TEST_DIRECTORY = Path(__file__).with_name('end_to_end')
E2E_TEST_RERUNS    = 10


class E2EFailureLog:
    """Keep end-to-end failures and their captured output in one local file."""

    def __init__(self, config: 'pytest.Config') -> None:
        """Track each attempt and let the controller write the failure log."""
        self._config     = config
        self._writes_log = not hasattr(config, 'workerinput')
        self._failed_subtests: dict[tuple[str, str], list[pytest.SubtestReport]] = {}

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_logreport(self, report: 'pytest.TestReport') -> None:
        """Record failures from the final attempt, including failed subtests."""
        test_file = self._config.rootpath / report.nodeid.partition('::')[0]
        if not test_file.is_relative_to(E2E_TEST_DIRECTORY):
            return

        test = (str(getattr(report, 'worker_id', '')), report.nodeid)
        if str(report.outcome) == 'rerun':
            self._failed_subtests.pop(test, None)
            return
        if isinstance(report, pytest.SubtestReport):
            if report.failed:
                self._record_subtest(test, report)
            return

        if report.when == 'teardown':
            subtests = self._failed_subtests.pop(test, [])
            if self._writes_log:
                for subtest in subtests:
                    self._append_failure(subtest)
        if report.failed and self._writes_log and not self._is_subtest_summary(test, report):
            self._append_failure(report)

    def _record_subtest(self, test: tuple[str, str], report: 'pytest.SubtestReport') -> None:
        """Make failed unittest subtests visible to the rerun plugin before teardown."""
        reports = self._failed_subtests.setdefault(test, [])
        reports.append(report)

        # Forwarded xdist reports arrive after the worker has decided whether to retry.
        if getattr(report, 'node', None) is None:
            counts = self._config.stash[failed_subtests_key]
            key    = getattr(report, 'id', report.nodeid)
            # Pytest counts its own subtests here but does not count unittest subtests.
            counts[key] = max(counts.get(key, 0), len(reports))

    def _is_subtest_summary(self, test: tuple[str, str], report: 'pytest.TestReport') -> bool:
        """Recognize the aggregate report when individual failures are already queued."""
        return (bool(self._failed_subtests.get(test)) and isinstance(report.longrepr, str)
                and re.fullmatch(r'contains \d+ failed subtests?', report.longrepr) is not None)

    @staticmethod
    def _append_failure(report: 'pytest.TestReport') -> None:
        """Append the traceback and captured output to the E2E failure log."""
        timestamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
        sections  = [f'--- {title} ---\n{output.rstrip()}' for title, output in report.sections]
        entry     = '\n\n'.join([f'=== {timestamp} {report.nodeid} ({report.when}) ===', report.longreprtext, *sections])
        path      = E2E_ERROR_LOG_PATH.expanduser()

        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(descriptor, 'a', encoding='utf-8', errors='backslashreplace') as log:
                # Prevent concurrent pytest runs from interleaving reports.
                fcntl.flock(log, fcntl.LOCK_EX)
                log.write(f'{entry}\n\n')
        except OSError as error:
            print(f'Could not append end-to-end failure to {path}: {error}', file=sys.stderr)


def pytest_collection_modifyitems(config: 'pytest.Config', items: list['pytest.Item']) -> None:
    """Apply the default retry limit to E2E tests."""
    if config.getoption('usepdb'):
        return

    for item in items:
        if item.path.is_relative_to(E2E_TEST_DIRECTORY) and item.get_closest_marker('flaky') is None:
            item.add_marker(pytest.mark.flaky(reruns=E2E_TEST_RERUNS))


def pytest_configure(config: 'pytest.Config') -> None:
    """Set up the test environment and register the E2E failure log."""
    environment = pytest.MonkeyPatch()
    config.add_cleanup(environment.undo)
    if 'QT_QPA_PLATFORM' not in os.environ:
        environment.setenv('QT_QPA_PLATFORM', 'offscreen')

    config.pluginmanager.register(E2EFailureLog(config))
