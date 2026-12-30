"""Test Transmitter identity and launch-argument binding on the shared login surface.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from dataclasses import replace
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit

from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, IntLocalTestProfile
from src.gui.transmitter.startup_flow.login_page import LoginPage


class TestTransmitterLoginPage(unittest.TestCase):
    """Keep real login widgets while isolating access to the profile-specific login database."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for the Transmitter login page."""
        cls.app = QApplication.instance() or QApplication([])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_transmitter_title_and_address_mode_use_exact_transmitter_launch_arguments(self) -> None:
        """Transmitter role, local profile, socket and Qubes options reach database detection unchanged."""
        arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX,
                                       BoolLocalTest(False), BoolDataDiodeSockets(False), BoolQubes(False))
        local = replace(arguments, local_test=BoolLocalTest(True), data_diode_sockets=BoolDataDiodeSockets(True),
                        local_test_profile=IntLocalTestProfile(3))
        qubes = replace(arguments, qubes=BoolQubes(True))
        for launch in (arguments, local, qubes):
            for new_install in (False, True):
                with self.subTest(arguments=launch, new_install=new_install):
                    with patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=not new_install) as exists:
                        page = LoginPage(launch)
                    try:
                        exists.assert_called_once_with(launch)
                        self.assertIs(page._launch_arguments, launch)
                        subtitle = page.findChild(QLabel, 'pageSubtitle')
                        self.assertIsInstance(subtitle, QLabel)
                        self.assertEqual(subtitle.text(), 'Transmitter Program')
                        self.assertEqual(page._new_install, new_install)
                        self.assertEqual(page._password.echoMode(), QLineEdit.EchoMode.NoEcho)
                        self.assertEqual(page._password_confirm.echoMode(), QLineEdit.EchoMode.NoEcho)
                        self.assertEqual(page._password_confirm.isHidden(), not new_install)
                        self.assertEqual(page._unlock_button.text(), 'Create Account' if new_install else 'Unlock')
                        self.assertEqual(page._force_compact_login_layout, bool(launch.local_test))
                        self.assertIsNone(page._authenticated_master_key)
                        self.assertIsNone(page._login_thread)
                        self.assertIsNone(page._login_worker)
                    finally:
                        page.deleteLater()
                        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_separate_transmitter_launch_profiles_do_not_share_login_fields_or_about_requests(self) -> None:
        """Each Transmitter login surface retains its profile arguments and emits only its own About request."""
        arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX,
                                       BoolLocalTest(True), BoolDataDiodeSockets(True), BoolQubes(False))
        other_arguments = replace(arguments, local_test_profile=IntLocalTestProfile(2))
        with patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=True):
            first = LoginPage(arguments)
            second = LoginPage(other_arguments)
        try:
            first_about, second_about = QSignalSpy(first.about_requested), QSignalSpy(second.about_requested)
            first_unlocked, second_unlocked = QSignalSpy(first.unlocked), QSignalSpy(second.unlocked)
            first._password.setText('first profile password')
            first._logo.clicked.emit()
            self.assertEqual(first_about.count(), 1)
            self.assertEqual(second_about.count(), 0)
            self.assertEqual(second._password.text(), '')
            self.assertIs(first._launch_arguments, arguments)
            self.assertIs(second._launch_arguments, other_arguments)
            self.assertEqual(first_unlocked.count(), 0)
            self.assertEqual(second_unlocked.count(), 0)
        finally:
            first.deleteLater()
            second.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


if __name__ == '__main__':
    unittest.main()
