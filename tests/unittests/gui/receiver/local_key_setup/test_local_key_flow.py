"""Test Receiver local-key setup routing, completion, cancellation and abort transitions.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from contextlib import ExitStack
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QStackedWidget

from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.local_key_setup.local_key_flow import ReceiverLocalKeySetupFlow
from src.gui.receiver.local_key_setup.local_key_page import LocalKeySetupPage
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow


class TestReceiverLocalKeySetupFlow(unittest.TestCase):
    """Use real pages/signals/stack and mock only their backend-facing operations."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for the real page graph."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Connect one setup page to one conversation page and authenticated backend."""
        self.stack = QStackedWidget()
        self.page = LocalKeySetupPage()
        self.conversations = ReceiverMainWindow()
        self.stack.addWidget(self.conversations)
        self.stack.addWidget(self.page)
        self.backend = Mock(spec=ReceiverBackend)
        self.backend.cache_pending_local_key_datagrams.return_value = True
        self.backend.has_local_key = True
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.start_setup = patches.enter_context(patch.object(self.page, 'start_setup'))
        self.abort_setup = patches.enter_context(patch.object(self.page, 'abort'))
        self.refresh     = patches.enter_context(patch.object(self.conversations,
                                                              self.conversations.refresh_conversations.__name__))

        self.flow = ReceiverLocalKeySetupFlow()
        self.flow._backend = self.backend
        self.flow._stack = self.stack
        self.flow._local_key_page = self.page
        self.flow._conversation_page = self.conversations
        self.flow._initialize_local_key_setup_flow()

    def tearDown(self) -> None:
        """Release the page graph without leaving any timers or deferred widgets."""
        self.page._completion_timer.stop()
        self.stack.close()
        self.stack.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_unavailable_backend_active_setup_and_absent_packets_do_not_start_setup(self) -> None:
        """Polling cannot open a setup without authenticated state, restart an active attempt or open an empty queue."""
        self.assertFalse(self.flow._local_key_setup_active)
        self.start_setup.assert_not_called()
        self.flow._backend = None
        self.flow._open_local_key_setup_if_needed()
        self.backend.cache_pending_local_key_datagrams.assert_not_called()
        self.flow._backend = self.backend
        self.flow._local_key_setup_active = True
        self.flow._open_local_key_setup_if_needed()
        self.backend.cache_pending_local_key_datagrams.assert_not_called()
        self.flow._local_key_setup_active = False
        self.backend.cache_pending_local_key_datagrams.return_value = False
        self.flow._open_local_key_setup_if_needed()
        self.backend.cache_pending_local_key_datagrams.assert_called_once_with()
        self.start_setup.assert_not_called()
        self.assertFalse(self.flow._local_key_setup_active)
        self.assertIs(self.stack.currentWidget(), self.conversations)

    def test_pending_setup_uses_current_backend_and_permits_cancel_only_for_replacement_key(self) -> None:
        """Initial key setup cannot offer cancellation; replacement setup can return to the existing conversation state."""
        for has_key in (False, True):
            with self.subTest(existing_key=has_key):
                self.backend.has_local_key = has_key
                self.backend.cache_pending_local_key_datagrams.reset_mock()
                self.start_setup.reset_mock()
                self.start_setup.side_effect = lambda _backend, allow_cancel: self.assertIs(self.stack.currentWidget(), self.page)
                self.flow._open_local_key_setup_if_needed()
                self.assertTrue(self.flow._local_key_setup_active)
                self.start_setup.assert_called_once_with(self.backend, allow_cancel=has_key)
                self.backend.cache_pending_local_key_datagrams.assert_called_once_with()
                self.assertIs(self.stack.currentWidget(), self.page)
                self.flow._open_local_key_setup_if_needed()
                self.assertEqual(self.start_setup.call_count, 1)
                self.page.completed.emit()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_completion_signal_refreshes_conversations_once_and_late_completion_is_ignored(self) -> None:
        """A repeated completion cannot cause duplicate conversation reloads."""
        self.page.completed.emit()
        self.refresh.assert_not_called()
        self.flow._open_local_key_setup_if_needed()
        self.page.completed.emit()
        self.assertFalse(self.flow._local_key_setup_active)
        self.assertIs(self.stack.currentWidget(), self.conversations)
        self.refresh.assert_called_once_with()
        self.page.completed.emit()
        self.refresh.assert_called_once_with()

    def test_replacement_cancel_signal_returns_to_and_refreshes_conversation_page(self) -> None:
        """Cancelling a replacement key leaves the current authenticated backend attached."""
        self.flow._open_local_key_setup_if_needed()
        self.page.cancelled.emit()
        self.assertFalse(self.flow._local_key_setup_active)
        self.assertIs(self.stack.currentWidget(), self.conversations)
        self.assertIs(self.flow._backend, self.backend)
        self.refresh.assert_called_once_with()

    def test_abort_requests_page_cleanup_once_and_return_to_conversation_is_explicit(self) -> None:
        """Lock/shutdown can abort in place; an explicit return switches pages without refreshing conversations."""
        for return_to_conversation in (False, True):
            with self.subTest(return_to_conversation=return_to_conversation):
                self.abort_setup.reset_mock()
                self.flow._open_local_key_setup_if_needed()
                self.flow._abort_local_key_setup_page(return_to_conversation=return_to_conversation)
                self.assertFalse(self.flow._local_key_setup_active)
                self.abort_setup.assert_called_once_with()
                self.assertIs(self.stack.currentWidget(), self.conversations if return_to_conversation else self.page)
                self.refresh.assert_not_called()
                self.flow._abort_local_key_setup_page(return_to_conversation=return_to_conversation)
                self.abort_setup.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
