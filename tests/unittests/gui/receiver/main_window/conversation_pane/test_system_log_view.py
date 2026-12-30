"""Test Receiver system-event accumulation and contact-to-System-Log transitions.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication

from src.common.entities.window_uid import WindowUID
from src.gui.common.theme.colors import TEXT_DANGER
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import SYSTEM_LOG_TITLE, SYSTEM_LOG_UID
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_dialogs import PSKImportPasswordPopover
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from tests.factories import create_contact


class TestReceiverSystemLogView(unittest.TestCase):
    """Use real state, header, transcript and PSK surfaces, with spies on the separate renderer boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive for each Receiver page graph."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Give Alice a distinct transcript and confirmation code that must never become System Log content."""
        self.window = ReceiverMainWindow()
        self.window.resize(1200, 800)
        self.window.show()
        self.app.processEvents()
        self.state = self.window._conversation_state
        self.uid = str(WindowUID.for_contact(create_contact()))
        self.contact = ConversationDisplay(self.uid, 'Alice', 'contact', '', True, uses_psk=True)
        self.state.conversations_by_uid[self.uid] = self.contact
        self.now = datetime(2026, 1, 1)
        self.private_message = MessageDisplay(self.now, 'Alice', 'private conversation text', False, False, False)
        self.system_event = MessageDisplay(self.now, 'System', 'Receiver connected', False, True, False)
        self.code = MessageDisplay(self.now, 'System', 'Confirmation code: a1', False, True, False)
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.render = patches.enter_context(patch.object(self.window, self.window._render_messages.__name__,
                                                         wraps=self.window._render_messages))
        self.html = patches.enter_context(patch.object(self.window, self.window._set_messages_html.__name__,
                                                       wraps=self.window._set_messages_html))

    def tearDown(self) -> None:
        """Run outstanding focus callbacks before deleting their surfaces."""
        self.app.processEvents()
        self.window._close_psk_import_popover()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select_contact(self) -> None:
        """Prepare current contact UI without exercising the separate conversation-selection workflow."""
        self.state.active_uid = self.uid
        self.state.live_messages_by_uid[self.uid] = [self.private_message]
        self.state.confirmation_code_by_uid[self.uid] = self.code
        self.window._render_messages([self.private_message])
        self.render.reset_mock()
        self.html.reset_mock()
        self.window._conversation_title.setText('Alice')
        self.window._conversation_title.set_managed_notice_enabled(True)
        self.window._conversation_meta.setText('Alice address')
        self.window._conversation_meta.show()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_log_switches_identity_clears_contact_metadata_and_replaces_private_transcript(self) -> None:
        """An empty System Log cannot retain the previous contact's visible messages or identity controls."""
        self.select_contact()
        self.window._render_system_log(preserve_scroll=True)
        self.assertEqual(self.state.active_uid, SYSTEM_LOG_UID)
        self.assertTrue(self.window._system_log_indicator.isChecked())
        self.assertEqual(self.window._conversation_title.text(), SYSTEM_LOG_TITLE)
        self.assertFalse(self.window._conversation_title._managed_notice_enabled)
        self.assertEqual(self.window._conversation_meta.text(), '')
        self.assertTrue(self.window._conversation_meta.isHidden())
        self.assertEqual(self.state.rendered_messages, [])
        self.html.assert_called_once_with('System events will appear here.', preserve_scroll=True)
        self.render.assert_not_called()
        self.assertEqual(self.window._messages.toPlainText(), 'System events will appear here.')
        self.assertEqual(self.state.live_messages_by_uid[self.uid], [self.private_message])
        self.assertIs(self.state.confirmation_code_by_uid[self.uid], self.code)

    def test_nonempty_log_renders_system_events_in_order_and_excludes_contact_messages_and_codes(self) -> None:
        """System Log takes its content exclusively from the system-event list and forwards scroll policy."""
        for preserve_scroll in (False, True):
            with self.subTest(preserve_scroll=preserve_scroll):
                self.select_contact()
                other = MessageDisplay(self.now, 'System', 'Receiver locked', False, True, False)
                self.state.system_log_messages = [self.system_event, other]
                self.render.reset_mock()
                self.window._render_system_log(preserve_scroll=preserve_scroll)
                self.render.assert_called_once_with(self.state.system_log_messages, preserve_scroll=preserve_scroll)
                self.assertEqual(self.state.rendered_messages, [self.system_event, other])
                transcript = self.window._messages.toPlainText()
                self.assertIn('Receiver connected', transcript)
                self.assertIn('Receiver locked', transcript)
                self.assertNotIn(self.private_message.content, transcript)
                self.assertNotIn(self.code.content, transcript)
                self.assertLess(transcript.index('Receiver connected'), transcript.index('Receiver locked'))

    def test_switching_to_log_closes_psk_controls_and_clears_passwords_without_importing(self) -> None:
        """Neither printed credentials nor a contact-anchored password surface can remain under the System Log title."""
        self.select_contact()
        backend = Mock(spec=ReceiverBackend)
        backend.settings = Mock(message_text_contrast=87)
        self.window._backend = backend
        self.window._open_printed_psk_import_view()
        self.window._printed_psk_import._password.setText('private printed password')
        self.window._open_contact_psk_password_popover(self.contact, '/media/Alice.psk')
        self.app.processEvents()
        popover = self.window._psk_import_popover
        self.assertIsInstance(popover, PSKImportPasswordPopover)
        rejected = QSignalSpy(popover.rejected)
        popover._password.setText('private file password')
        self.window._render_system_log()
        self.assertEqual(rejected.count(), 1)
        self.assertIsNone(self.window._psk_import_popover)
        self.assertIsNone(self.window._psk_import_uid)
        self.assertIsNone(self.window._printed_psk_import_uid)
        self.assertEqual(self.window._printed_psk_import._password.text(), '')
        self.assertEqual(self.window._conversation_title.text(), SYSTEM_LOG_TITLE)
        self.assertIs(self.window._conversation_pane.body_stack.currentWidget(), self.window._messages)
        self.assertNotIn('private', self.window._messages.toPlainText())
        backend.import_contact_psk.assert_not_called()
        backend.import_printed_contact_psk.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_event_batch_does_not_render_or_replace_current_transcript(self) -> None:
        """Idle worker polling must not replace or restyle the current system document."""
        self.window.add_system_events([])
        self.render.assert_not_called()
        self.html.assert_not_called()
        self.assertEqual(self.state.system_log_messages, [])

    def test_system_events_while_contact_is_active_accumulate_without_changing_contact_view(self) -> None:
        """Background system events cannot be routed into an active private conversation."""
        self.select_contact()
        self.window.add_system_events([self.system_event])
        self.assertEqual(self.state.system_log_messages, [self.system_event])
        self.assertEqual(self.state.active_uid, self.uid)
        self.assertIn(self.private_message.content, self.window._messages.toPlainText())
        self.assertEqual(self.window._conversation_title.text(), 'Alice')
        self.render.assert_not_called()
        self.html.assert_not_called()

    def test_new_events_refresh_active_system_log_once_with_scroll_preserved(self) -> None:
        """Worker batches append in order and cause one render rather than one render per event."""
        self.state.system_log_messages.append(self.system_event)
        other = MessageDisplay(self.now, 'System', 'New event', False, True, True)
        self.window.add_system_events([other, self.code])
        self.assertEqual(self.state.system_log_messages, [self.system_event, other, self.code])
        self.render.assert_called_once_with(self.state.system_log_messages, preserve_scroll=True)
        self.assertEqual(self.state.rendered_messages, self.state.system_log_messages)

    def test_alert_priority_unread_tracking_and_visible_log_acknowledgement(self) -> None:
        """Danger wins a batch; only reading a visible log acknowledges its alerts."""
        caution = replace(self.system_event, content='Warning: caution')
        danger = replace(self.system_event, content='Error: danger')
        alert = QSignalSpy(self.window.system_alert_requested)
        self.select_contact()
        self.window.add_system_events([caution, caution, danger, caution])
        self.assertEqual(alert.count(), 1)
        self.assertEqual(alert.at(0), ['Error: danger', TEXT_DANGER])
        self.assertEqual(self.window.system_log_indicator._unread_color, TEXT_DANGER)
        self.window.hide()
        self.window._render_system_log()
        self.assertEqual(self.window.system_log_indicator._unread_color, TEXT_DANGER)
        self.window.add_system_events([caution])
        self.assertEqual(alert.count(), 2)
        self.window.show()
        self.window._render_system_log()
        self.assertIsNone(self.window.system_log_indicator._unread_color)
        self.window.add_system_events([caution])
        self.assertEqual(alert.count(), 3)
        self.assertIsNone(self.window.system_log_indicator._unread_color)
        self.assertEqual(self.state.rendered_messages, self.state.system_log_messages)

    def test_local_system_message_preserves_literal_content_and_system_flags(self) -> None:
        """GUI notices become system messages without claiming a contact sender or triggering contact rendering."""
        self.select_contact()
        text = '<b>Warning from Receiver</b>'
        before = datetime.now()
        self.window.add_local_system_message(text)
        message, = self.state.system_log_messages
        self.assertEqual((message.sender, message.content, message.system, message.event, message.whisper),
                         ('System', text, True, False, False))
        self.assertGreaterEqual(message.timestamp, before)
        self.assertLessEqual(message.timestamp, datetime.now())
        self.render.assert_not_called()
        self.html.assert_not_called()
        self.assertEqual(self.state.active_uid, self.uid)


if __name__ == '__main__':
    unittest.main()
