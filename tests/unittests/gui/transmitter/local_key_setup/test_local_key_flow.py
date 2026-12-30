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

import unittest

from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QStackedWidget, QWidget

from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.local_key_setup.local_key_flow import LocalKeySetupReplacement, LocalKeySetupStartup
from src.gui.transmitter.local_key_setup.local_key_page import LocalKeyPage


class TestLocalKeyFlow(unittest.TestCase):
    """Exercise setup navigation through real pages up to the backend boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application while local-key pages exist."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create separate stacks, pages, and backend sessions."""
        self.stacks = [QStackedWidget(), QStackedWidget()]
        self.pages = []
        self.backends = []
        for stack in self.stacks:
            stack.addWidget(QWidget())
            with patch('src.gui.transmitter.local_key_setup.local_key_page.saved_gui_accent_color', return_value='#5798e8'):
                page = LocalKeyPage()
            stack.addWidget(page)
            self.pages.append(page)
            backend = Mock(spec=TransmitterBackend)
            backend.settings = Mock(local_testing_mode=False)
            self.backends.append(backend)

    def tearDown(self) -> None:
        """Delete stacks and their owned secret-bearing pages."""
        for stack in self.stacks:
            stack.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_startup_and_replacement_bind_exact_backend_and_cancel_policy(self) -> None:
        """Show the bound page with saved appearance before beginning its own session."""
        for flow_type, cancellable in ((LocalKeySetupStartup, False), (LocalKeySetupReplacement, True)):
            for index, accent in enumerate(('#5798e8', '#b77cda')):
                with self.subTest(flow=flow_type, session=index):
                    stack, page, backend = self.stacks[index], self.pages[index], self.backends[index]
                    other_backend = self.backends[1 - index]
                    backend.reset_mock()
                    other_backend.reset_mock()
                    flow = flow_type(stack, page)

                    def observe_session_start() -> None:
                        """Verify the page is selected and styled before the backend is touched."""
                        self.assertIs(stack.currentWidget(), page)
                        self.assertEqual(page._accent_color, accent)

                    backend.cancel_local_key_exchange.side_effect = observe_session_start
                    with patch('src.gui.transmitter.local_key_setup.local_key_flow.saved_gui_accent_color', return_value=accent):
                        flow.start(backend)

                    self.assertIs(page._backend, backend)
                    self.assertEqual(page._allow_cancel, cancellable)
                    self.assertEqual(page._cancel_button.isHidden(), not cancellable)
                    self.assertFalse(page._resend_button.isEnabled())
                    self.assertFalse(page._confirmation_code.isEnabled())
                    self.assertEqual(page._local_key_protection_key_text, '')
                    backend.cancel_local_key_exchange.assert_called_once_with()
                    self.assertEqual(other_backend.mock_calls, [])

    def test_backend_failure_raises_an_error_before_reporting_exchange_started(self) -> None:
        """Keep failure handling with the owning startup layer and never generate a key."""
        backend = self.backends[0]
        backend.cancel_local_key_exchange.side_effect = OSError('session unavailable')
        flow = LocalKeySetupStartup(self.stacks[0], self.pages[0])
        with patch('src.gui.transmitter.local_key_setup.local_key_flow.saved_gui_accent_color', return_value='#5798e8'):
            with self.assertRaisesRegex(OSError, 'session unavailable'):
                flow.start(backend)
        self.assertIsNone(self.pages[0]._backend)
        backend.begin_local_key_exchange.assert_not_called()


if __name__ == '__main__':
    unittest.main()
