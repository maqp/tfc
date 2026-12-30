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

import os
import subprocess
import sys
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import KeyLength, ProgramID, ProgramName, TFCSettingKey
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, IntAutoLockTimeout
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from tests.end_to_end.common import e2e_settings
from tests.end_to_end.common.functionality_worker import disable_prepared_user_auto_lock
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney
from tests.end_to_end.common.statics import User


class TestE2EPreparedUserSettings(unittest.TestCase):
    """Check inactivity settings for newly built and cached E2E users."""

    def test_prepared_users_store_auto_lock_as_off(self) -> None:
        """Turn off auto-lock for both endpoints and allow later saves to persist."""
        endpoints = ((ProgramID.TX, ProgramName.TRANSMITTER), (ProgramID.RX, ProgramName.RECEIVER))
        for program_id, program_name in endpoints:
            arguments = LaunchArgumentsTCB(program_name       = program_name,
                                           program_id         = program_id,
                                           local_test         = BoolLocalTest(True),
                                           data_diode_sockets = BoolDataDiodeSockets(False),
                                           qubes              = BoolQubes(False))
            master_key = object.__new__(MasterKey)
            master_key.replace_active_key(os.urandom(KeyLength.SYMMETRIC_KEY))

            for initial_timeout in (None, 0, 300):
                with self.subTest(program=program_id, initial_timeout=initial_timeout), TemporaryDirectory() as directory, \
                        patch.dict(os.environ, {TFC_WORKING_DIR_ENV: directory}):
                    if initial_timeout is not None:
                        cached_settings = Settings(master_key, arguments)
                        cached_settings.set_setting_value(TFCSettingKey.AUTO_LOCK_TIMEOUT, IntAutoLockTimeout(initial_timeout))
                        cached_settings.store_settings()

                    with disable_prepared_user_auto_lock():
                        self.assertEqual(Settings(master_key, arguments).auto_lock_timeout, 0)
                        settings = Settings(master_key, arguments)
                        self.assertEqual(settings.auto_lock_timeout, 0)
                        settings.set_setting_value(TFCSettingKey.AUTO_LOCK_TIMEOUT, IntAutoLockTimeout(8))
                        settings.store_settings()
                        self.assertEqual(Settings(master_key, arguments).auto_lock_timeout, 8)

                    self.assertEqual(Settings(master_key, arguments).auto_lock_timeout, 8)


class TestE2EStageTimeout(unittest.TestCase):
    """Check that each wait has its own budget within the journey deadline."""

    def test_wait_keeps_its_deadline_across_polls(self) -> None:
        """Allow successive stages to make progress until either deadline expires."""
        timeout = e2e_settings.STAGE_TIMEOUT_SECONDS
        for journey_deadline in (timeout + 5, 3 * timeout):
            with self.subTest(journey_deadline=journey_deadline), TemporaryDirectory() as directory:
                journey = HybridJourney(User.Alice, Path(directory), journey_deadline)
                ready   = Mock(return_value=False)
                finish  = Mock()
                with patch('tests.end_to_end.common.hybrid_kex_worker.time.monotonic', return_value=0.0) as clock, \
                        patch.object(journey, 'later') as later:
                    journey.wait('first stage', ready, finish)
                    clock.return_value = timeout - 1
                    ready.return_value = True
                    later.call_args.args[0]()
                    finish.assert_called_once_with()

                    ready.return_value = False
                    journey.wait('second stage', ready, finish)
                    deadline = min(journey_deadline, 2 * timeout - 1)
                    clock.return_value = deadline - 1
                    later.call_args.args[0]()
                    clock.return_value = deadline
                    with self.assertRaisesRegex(TimeoutError, 'timed out during second stage'):
                        later.call_args.args[0]()


class TestE2EReceiverRefresh(unittest.TestCase):
    """Check that faster Receiver refreshes stay within the E2E GUI run."""

    def test_receiver_refresh_interval_is_scoped_to_the_e2e_gui(self) -> None:
        """Use the faster interval during the GUI run and restore the app value afterward."""
        ready = Mock()
        with patch('src.gui.local_testing.local_testing.run_local_test_gui',
                   side_effect=lambda **_: ReceiverWindowShell.CONVERSATION_REFRESH_INTERVAL_MS) as run_gui:
            self.assertEqual(e2e_settings.run_e2e_local_test_gui(ready), 150)
        run_gui.assert_called_once_with(on_window_ready=ready)
        self.assertEqual(ReceiverWindowShell.CONVERSATION_REFRESH_INTERVAL_MS, 250)


class TestE2EQtPlatform(unittest.TestCase):
    """Check that the E2E backend configures Qt before QApplication starts."""

    def test_minimal_platform_uses_unscaled_coordinates(self) -> None:
        """Start the native drag backend with desktop scaling in its inherited environment."""
        env = dict(os.environ,
                   TFC_E2E_QT_PLATFORM     = 'minimal',
                   QT_SCALE_FACTOR         = '2',
                   QT_SCREEN_SCALE_FACTORS = '2',
                   QT_FONT_DPI             = '192')
        worker = """
from tests.end_to_end.common import e2e_settings
e2e_settings.SHOW_WINDOW = True
e2e_settings.configure_qt_platform()
from PySide6.QtWidgets import QApplication

app = QApplication([])
print(app.platformName(), app.primaryScreen().devicePixelRatio())
"""
        for interactive in ('0', '1'):
            with self.subTest(interactive=interactive):
                result = subprocess.run([sys.executable, '-c', worker],
                                        cwd            = Path(__file__).resolve().parents[2],
                                        env            = dict(env, TFC_E2E_INTERACTIVE=interactive),
                                        capture_output = True,
                                        text           = True,
                                        check          = True,
                                        timeout        = 10)
                self.assertEqual(result.stdout.strip(), 'minimal 1.0')

    def test_other_platforms_keep_the_requested_scaling(self) -> None:
        """Honor caller-supplied scaling on offscreen and visible backends."""
        configurations = ((True,  None, 'linux', 'offscreen', 'xcb'),
                          (False, None, 'linux', 'xcb',       'offscreen'),
                          (True,  '0', 'linux',  'xcb',       'offscreen'),
                          (False, '1', 'linux',  'xcb',       'offscreen'),
                          (True,  '1', 'linux',  'wayland',   'xcb'),
                          (True,  '1', 'darwin', 'offscreen', None),
                          (True,  '1', 'darwin', 'cocoa',     'cocoa'))
        for show_window, interactive, system, inherited_platform, expected_platform in configurations:
            env = {'TFC_E2E_QT_PLATFORM' : 'offscreen',
                   'QT_SCALE_FACTOR'     : '2',
                   'QT_QPA_PLATFORM'    : inherited_platform}
            if interactive is not None:
                env[e2e_settings.E2E_INTERACTIVE_ENV] = interactive
            with self.subTest(show_window=show_window, interactive=interactive, system=system,
                              inherited_platform=inherited_platform), \
                    patch.dict(os.environ, env, clear=True), patch.object(e2e_settings, 'SHOW_WINDOW', show_window), \
                    patch.object(sys, 'platform', system):
                e2e_settings.configure_qt_platform()
                self.assertEqual(os.environ.get('QT_QPA_PLATFORM'), expected_platform)
                self.assertEqual(os.environ['QT_SCALE_FACTOR'], '2')

    def test_importing_e2e_workers_preserves_the_qt_backend(self) -> None:
        """Import shared E2E GUI helpers without reconfiguring the unit-test process."""
        env = dict(os.environ, TFC_E2E_INTERACTIVE='1', QT_QPA_PLATFORM='offscreen')
        worker = """
import os
from importlib import import_module
from tests.end_to_end.common import e2e_settings

e2e_settings.SHOW_WINDOW = True
import_module('tests.end_to_end.local_keys.initial_setup_steps')
print(os.environ['QT_QPA_PLATFORM'])
"""
        result = subprocess.run([sys.executable, '-c', worker],
                                cwd            = Path(__file__).resolve().parents[2],
                                env            = env,
                                capture_output = True,
                                text           = True,
                                check          = True,
                                timeout        = 10)
        self.assertEqual(result.stdout.strip(), 'offscreen')
