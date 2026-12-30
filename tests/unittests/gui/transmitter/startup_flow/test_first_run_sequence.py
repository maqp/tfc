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

import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QStackedWidget, QWidget

from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.local_key_setup.local_key_flow import LocalKeySetupStartup
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.onion_service_setup.relay_setup_startup import RelaySetupStartup
from src.gui.transmitter.startup_flow.first_run_sequence import FirstRunSequence


class TestFirstRunSequence(unittest.TestCase):
    """Follow backend prerequisites and preserve the setup step when opening help."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for startup navigation and help windows."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create real navigation surfaces and isolate downstream setup controllers."""
        self.stack = QStackedWidget()
        self.initial = QWidget()
        self.page = TransmitterMainWindow()
        self.stack.addWidget(self.initial)
        self.stack.addWidget(self.page)
        self.relay = Mock(spec=RelaySetupStartup)
        self.local = Mock(spec=LocalKeySetupStartup)
        self.show_conversation = Mock()
        self.sequence = FirstRunSequence(self.stack, self.page, self.relay, self.local, self.show_conversation)

    def tearDown(self) -> None:
        """Delete navigation surfaces and their owned popovers."""
        # Drain the conversation page's queued initial scroll while its viewport exists.
        QApplication.processEvents()
        self.stack.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_conversations_require_both_backend_startup_prerequisites(self) -> None:
        """Only a stored local key and delivered Onion Service together bypass Relay setup."""
        for has_key in (False, True):
            for delivered in (False, True):
                with self.subTest(has_key=has_key, delivered=delivered):
                    backend = Mock(spec=TransmitterBackend)
                    backend.has_local_key = has_key
                    backend.is_onion_service_delivered = delivered
                    self.relay.reset_mock()
                    self.show_conversation.reset_mock()
                    self.sequence.continue_after_backend_startup(backend)
                    if has_key and delivered:
                        self.show_conversation.assert_called_once_with()
                        self.relay.start.assert_not_called()
                    else:
                        self.relay.start.assert_called_once_with(backend)
                        self.show_conversation.assert_not_called()
                    self.local.start.assert_not_called()

    def test_relay_completion_refreshes_conversations_only_with_an_existing_local_key(self) -> None:
        """Relay completion with a stored local key opens conversations with contact refresh."""
        backend = Mock(spec=TransmitterBackend)
        backend.has_local_key = True
        self.sequence.continue_after_relay_setup(backend)
        self.show_conversation.assert_called_once_with(refresh_contacts=True)
        self.local.start.assert_not_called()
        self.relay.start.assert_not_called()
        self.assertIs(self.stack.currentWidget(), self.initial)

    def test_existing_help_marker_starts_required_local_key_setup_immediately(self) -> None:
        """A previously shown help page never skips the required initial local-key exchange."""
        backend = Mock(spec=TransmitterBackend)
        backend.has_local_key = False
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'help-shown'
            marker.touch()
            with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.TRANSMITTER_HELP_SHOWN_MARKER', marker):
                self.sequence.continue_after_relay_setup(backend)
        self.assertIs(self.stack.currentWidget(), self.page)
        self.local.start.assert_called_once_with(backend)
        self.show_conversation.assert_not_called()
        self.relay.start.assert_not_called()
        self.assertIsNone(self.page._help_popover)

    def test_help_close_starts_only_its_captured_backend_once(self) -> None:
        """Closing first-launch help continues the pending identity-bound setup without another backend."""
        backend = Mock(spec=TransmitterBackend)
        other_backend = Mock(spec=TransmitterBackend)
        other_page = TransmitterMainWindow()
        self.stack.addWidget(other_page)
        other_local = Mock(spec=LocalKeySetupStartup)
        other_sequence = FirstRunSequence(self.stack, other_page, self.relay, other_local, self.show_conversation)
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'help-shown'
            with patch('src.gui.transmitter.shared_ui_infrastructure.shared_popovers.TRANSMITTER_HELP_SHOWN_MARKER', marker):
                self.sequence.start_initial_local_key_setup(backend)
                self.assertTrue(marker.is_file())
                self.assertIs(self.stack.currentWidget(), self.page)
                marker.unlink()
                other_sequence.start_initial_local_key_setup(other_backend)
                self.local.start.assert_not_called()
                other_local.start.assert_not_called()
                help_popover = self.page._help_popover
                other_help = other_page._help_popover
                self.assertIsInstance(help_popover, TransmitterHelpPopover)
                self.assertIsInstance(other_help, TransmitterHelpPopover)
                help_popover.close()
                help_popover.close()
                self.local.start.assert_called_once_with(backend)
                other_local.start.assert_not_called()
                other_help.close()
        self.local.start.assert_called_once_with(backend)
        other_local.start.assert_called_once_with(other_backend)
        self.assertEqual(other_backend.mock_calls, [])
        self.show_conversation.assert_not_called()
        self.relay.start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
