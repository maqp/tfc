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
import unittest

from collections.abc import Callable
from datetime import datetime
from types import SimpleNamespace
from typing import cast, ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QContextMenuEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QListWidget, QMenu, QProgressBar, QPushButton, QSplitter, QWidget, QWidgetAction

from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupProgress, RatchetCatchupRequest
from src.common.gateway.gateway import Gateway
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_NORMAL
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.dialogs import AboutPopover, ChangeMasterPasswordPopover
from src.gui.common.widgets.popover import PopoverBase
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.main_window.conversation_pane.conversation_selection import ReceiverConversationSelectionMixin
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer import ReceiverEphemeralMsgLogMixin
from src.gui.receiver.main_window.conversation_pane.file_transfers_view import ReceiverFileReceptionMixin
from src.gui.receiver.main_window.conversation_pane.message_search_popover import ReceiverMessageSearchPopover
from src.gui.receiver.main_window.conversation_pane.ratchet_catchup_popover import RatchetCatchupPopover
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from src.gui.transmitter.main_window.wipe_confirmation_popover import WipeConfirmationPopover


class TestReceiverMainWindow(unittest.TestCase):
    """Use real owned controls/popovers and mock only backend data or explicitly delegated boundaries."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for Receiver pages."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Display an unattached Receiver page."""
        self.page = ReceiverMainWindow()
        self.page.resize(1200, 800)
        self.page.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Finish pending layout callbacks before destroying the page's Qt graph."""
        self.app.processEvents()
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_ratchet_confirmation_switches_to_cancellable_conversation_progress(self) -> None:
        """Show the authenticated nickname, and scope user actions to the request ID."""
        backend = Mock(spec=ReceiverBackend)
        request = RatchetCatchupRequest(b'request', b'contact', 'Alice', 50_000, 63, False)
        self.page.apply_ratchet_catchup_event(request, backend)

        popover = self.page.findChild(RatchetCatchupPopover)
        assert popover is not None
        warning = popover.findChild(QLabel)
        assert warning is not None
        self.assertIn('50,000 messages have been lost', warning.text())
        self.assertIn('1m 3s', warning.text())
        self.assertIn('Alice may be attempting a denial of service attack', warning.text())
        self.assertIn(f'color: {TEXT_CAUTION}', warning.styleSheet())
        self.assertIn('background: transparent', warning.styleSheet())

        buttons  = {button.text(): button for button in popover.findChildren(QPushButton)}
        progress = popover.findChild(QProgressBar)
        assert progress is not None
        self.assertFalse(progress.isVisible())

        with patch.object(ReceiverConversationSelectionMixin, 'set_active_window') as select:
            QTest.mouseClick(buttons['Catch Up'], Qt.MouseButton.LeftButton)
        select.assert_called_once_with(request.window_uid)
        backend.reply_to_ratchet_catchup.assert_called_once_with(request.request_id, True)
        self.assertTrue(progress.isVisible())
        self.assertIn(f'color: {TEXT_NORMAL}', warning.styleSheet())
        self.assertIn('background: transparent', warning.styleSheet())

        self.page.apply_ratchet_catchup_event(RatchetCatchupProgress(b'unrelated', 50), backend)
        self.assertEqual(progress.value(), 0)
        self.page.apply_ratchet_catchup_event(RatchetCatchupProgress(request.request_id, 20), backend)
        self.assertEqual(progress.value(), 20)

        QTest.mouseClick(buttons['Cancel'], Qt.MouseButton.LeftButton)
        backend.reply_to_ratchet_catchup.assert_called_with(request.request_id, False)
        self.assertFalse(popover.isVisible())

    def test_ratchet_completion_closes_progress_without_sending_cancellation(self) -> None:
        """Treat an output-worker completion as a dismissal."""
        backend = Mock(spec=ReceiverBackend)
        request = RatchetCatchupRequest(b'request', b'contact', 'Alice', 400_000, 1, True)
        self.page.apply_ratchet_catchup_event(request, backend)
        popover = self.page.findChild(RatchetCatchupPopover)
        assert popover is not None
        warning = popover.findChild(QLabel)
        assert warning is not None
        self.assertNotIn('denial of service attack', warning.text())

        self.page.apply_ratchet_catchup_event(RatchetCatchupProgress(request.request_id, None), backend)
        self.assertFalse(popover.isVisible())
        backend.reply_to_ratchet_catchup.assert_not_called()

    def test_page_binds_distinct_navigation_and_transcript_controls_in_noncollapsible_splitter(self) -> None:
        """Aliases used by backend adapters must refer to the actual visible child graph."""
        splitter = cast(QSplitter, self.page.findChild(QSplitter))
        self.assertIsInstance(splitter, QSplitter)
        self.assertEqual(splitter.orientation(), Qt.Orientation.Horizontal)
        self.assertFalse(splitter.childrenCollapsible())
        self.assertEqual(splitter.count(), 2)
        pane = self.page._conversation_pane
        self.assertIs(self.page._conversation_title, pane.conversation_title)
        self.assertIs(self.page._conversation_meta, pane.conversation_meta)
        self.assertIs(self.page._messages, pane.messages)
        self.assertIs(self.page._messages_viewport, pane.messages.viewport())
        self.assertIs(self.page._printed_psk_import, pane.printed_psk_import)
        self.assertIs(self.page._header_logo, self.page._header_bar.logo_label)
        self.assertIs(self.page._info_button, self.page._header_bar.connection_button)
        self.assertIs(self.page._main_menu_button, self.page._header_bar.menu_button)
        self.assertTrue(self.page._messages_viewport.hasMouseTracking())
        self.assertTrue(self.page._system_log_indicator.isChecked())
        self.assertIsNone(self.page._backend)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_search_results_replace_anchor_resize_select_and_close_owned_popovers(self) -> None:
        """Connect selection handlers once and release only the current result snapshot."""
        message = MessageDisplay(datetime(2026, 7, 16, 14, 2, 31), 'Alice', 'Matching message', False, False, False)
        with patch.object(ReceiverEphemeralMsgLogMixin, 'jump_to_search_message') as jump:
            self.page.show_message_search_results('First query', [message])
            first = self.page._message_search_handle.popover
            if not isinstance(first, ReceiverMessageSearchPopover):
                self.fail('Expected a Receiver message search popover.')
            self.assertTrue(self.page._message_search_handle.is_open_for(self.page._conversation_title))
            self.assertEqual(first.query_input.text(), 'First query')
            self.page.show_message_search_results('  Next query 🧅  ', [message])
            current = self.page._message_search_handle.popover
            if not isinstance(current, ReceiverMessageSearchPopover):
                self.fail('Expected a Receiver message search popover.')
            self.assertIsNot(current, first)
            self.assertTrue(first.isHidden())
            self.page._message_search_handle.clear_if_same(first)
            self.assertIs(self.page._message_search_handle.popover, current)
            self.page.resize(1050, 750)
            self.app.processEvents()
            title = self.page._conversation_title
            self.assertEqual(current.mapToGlobal(QPoint(current._arrow_tip_x, 0)),
                             title.mapToGlobal(QPoint(title.width() // 2, title.height())))
            self.assertEqual(current.query_input.text(), '  Next query 🧅  ')
            item = current.results.item(0)
            QTest.mouseClick(current.results.viewport(), Qt.MouseButton.LeftButton,
                             pos=current.results.visualItemRect(item).center())
            jump.assert_called_once_with(message)
            self.assertIs(jump.call_args.args[0], message)
            self.page.close_message_search()
            self.assertTrue(current.isHidden())
            self.assertIsNone(self.page._message_search_handle.popover)
            self.assertFalse(self.page._message_search_handle.is_open_for(self.page._conversation_title))
            self.page.close_message_search()

    def test_show_preserves_system_alerts_when_a_contact_is_selected(self) -> None:
        """Leave unread System Log alerts alone when reopening a contact conversation."""
        self.page.hide()
        self.page._conversation_state.active_uid = 'alice'
        with patch.object(type(self.page._system_log_indicator), 'clear_unread_alerts') as clear:
            self.page.show()
            self.app.processEvents()
        clear.assert_not_called()

    def test_search_expiry_releases_results_and_ignores_absent_or_other_surfaces(self) -> None:
        """Prune the owned snapshot at its deadline and leave other anchored widgets alone."""
        message = MessageDisplay(datetime(2026, 7, 16, 14, 2, 31), 'Alice', 'Timed message', False, False, False,
                                 delete_at=100)
        self.page.prune_message_search_results(100)
        self.page.show_message_search_results('Timed', [message])
        popover = self.page._message_search_handle.popover
        if not isinstance(popover, ReceiverMessageSearchPopover):
            self.fail('Expected a Receiver message search popover.')
        self.page.prune_message_search_results(99)
        self.assertIs(self.page._message_search_handle.popover, popover)
        self.assertTrue(popover.isVisible())
        self.page.prune_message_search_results(100)
        self.assertTrue(popover.isHidden())
        self.assertIsNone(self.page._message_search_handle.popover)
        self.page.prune_message_search_results(101)
        other = PopoverBase(self.page)
        self.page._message_search_handle.open(other, self.page._conversation_title)
        self.page.prune_message_search_results(101)
        self.assertIs(self.page._message_search_handle.popover, other)
        self.assertTrue(other.isVisible())
        self.page.close_message_search()

    def test_search_selection_connection_requires_a_search_result_surface(self) -> None:
        """Respect the generic anchored handle's QWidget return type before connecting search signals."""
        other = QWidget(self.page)
        with patch.object(AnchoredPopoverHandle, 'open', return_value=other) as open_popover:
            self.page.show_message_search_results('Query', [])
        created, anchor = open_popover.call_args.args
        self.assertIsInstance(created, ReceiverMessageSearchPopover)
        self.assertIs(anchor, self.page._conversation_title)
        self.assertIsNone(self.page._message_search_handle.popover)

    def test_session_overlay_dismissal_closes_all_owned_surfaces_without_canceling_password_change(self) -> None:
        """A shell lock must not retain password-bearing popovers or reopen them after unlock."""
        self.page.close_session_overlays()
        self.page._open_about()
        self.page.open_change_master_password_popover()
        self.page._open_contact_psk_password_popover(ConversationDisplay('alice', 'Alice', 'contact', '', True), '/tmp/alice.psk')
        self.page._show_message_history_not_found('alice')
        surfaces = (self.page._about_popover, self.page._change_master_password_popover,
                    self.page._psk_import_popover, self.page._message_history_notice_popover)
        canceled = QSignalSpy(self.page.change_master_password_canceled)
        self.page._open_main_menu()
        menu = cast(QMenu, self.page._main_menu)
        self.assertIsInstance(menu, QMenu)
        self.page.close_session_overlays()
        self.assertEqual(canceled.count(), 0)
        for surface in surfaces:
            self.assertIsInstance(surface, QWidget)
            self.assertTrue(cast(QWidget, surface).isHidden())
        self.assertTrue(menu.isHidden())
        self.assertIsNone(self.page._about_popover)
        self.assertIsNone(self.page._change_master_password_popover)
        self.assertIsNone(self.page._psk_import_popover)
        self.assertIsNone(self.page._message_history_notice_popover)
        self.assertIsNone(self.page._main_menu)
        self.page.close_session_overlays()

    def test_management_requests_from_each_passive_control_show_same_notice_for_exact_anchor(self) -> None:
        """Check that each title, profile, contact, and System Log control uses its own anchor."""
        controls = (self.page._conversation_title, self.page._profiles, self.page._conversations, self.page._system_log_indicator)
        with patch.object(type(self.page._managed_notice), 'show_for') as show:
            for control in controls:
                show.reset_mock()
                anchor = control.viewport() if isinstance(control, QListWidget) else control
                point = QPoint(12, 15)
                control.managed_notice_requested.emit(anchor, point)
                show.assert_called_once_with(anchor, point)

    def test_about_toggle_reuses_surface_and_keeps_gateway_security_notice(self) -> None:
        """An attached local-testing backend must disclose lack of endpoint security in Receiver About."""
        self.page._header_bar.about_requested.emit()
        first = cast(AboutPopover, self.page._about_popover)
        self.assertIsInstance(first, AboutPopover)
        self.assertTrue(first.isVisible())
        self.page._accent_color = '#123456'
        self.page._open_about()
        self.assertIs(self.page._about_popover, first)
        self.page._header_bar.about_requested.emit()
        self.assertIsNone(self.page._about_popover)
        backend = Mock(spec=ReceiverBackend)
        gateway = SimpleNamespace(settings=SimpleNamespace(local_testing_mode=True, qubes=False))
        backend.gateway = cast(Gateway, cast(object, gateway))
        self.page._backend = backend
        self.page._open_about()
        current = cast(AboutPopover, self.page._about_popover)
        self.assertIsInstance(current, AboutPopover)
        notices = [label for label in current.findChildren(QLabel) if label.property('role') == 'aboutSecurityNotice']
        self.assertEqual(len(notices), 1)
        self.assertIn('does NOT provide endpoint security', notices[0].text())
        self.page._clear_about_popover(first)
        self.assertIs(self.page._about_popover, current)
        current.close()
        self.assertIsNone(self.page._about_popover)

    def test_menu_action_opens_password_surface_and_stale_menu_cannot_clear_replacement(self) -> None:
        """Header menu callback owns only its own native menu reference."""
        self.page._header_bar.menu_requested.emit()
        first = cast(QMenu, self.page._main_menu)
        self.assertIsInstance(first, QMenu)
        first.close()
        self.assertIsNone(self.page._main_menu)
        self.page._open_main_menu()
        current = cast(QMenu, self.page._main_menu)
        self.assertIsInstance(current, QMenu)
        self.page._clear_main_menu(first)
        self.assertIs(self.page._main_menu, current)
        action = cast(QWidgetAction, current.actions()[0])
        self.assertIsInstance(action, QWidgetAction)
        button = cast(QPushButton, action.defaultWidget())
        self.assertIsInstance(button, QPushButton)
        button.click()
        self.assertIsNone(self.page._main_menu)
        self.assertIsInstance(self.page._change_master_password_popover, ChangeMasterPasswordPopover)

    def test_wipe_confirmation_reuses_surface_and_only_confirmation_emits_request(self) -> None:
        """Require explicit confirmation and close the Receiver-only warning on session lock."""
        requested = QSignalSpy(self.page.wipe_requested)
        self.page._open_main_menu()
        menu   = cast(QMenu, self.page._main_menu)
        action = cast(QWidgetAction, menu.actions()[1])
        cast(QPushButton, action.defaultWidget()).click()
        popover = self.page._wipe_confirmation_handle.popover
        assert isinstance(popover, WipeConfirmationPopover)
        self.assertTrue(popover.isVisible())
        self.assertIsNone(self.page._main_menu)
        self.assertTrue(self.page._wipe_confirmation_handle.is_open_for(self.page._main_menu_button))
        self.assertIn('Receiver Program data on Destination Computer',
                      ' '.join(label.text() for label in popover.findChildren(QLabel)))
        self.assertEqual(requested.count(), 0)

        self.page._confirm_wipe()
        self.assertIs(self.page._wipe_confirmation_handle.popover, popover)
        popover.cancel_button.click()
        self.assertEqual(requested.count(), 0)
        self.assertIsNone(self.page._wipe_confirmation_handle.popover)

        self.page._confirm_wipe()
        confirmed = self.page._wipe_confirmation_handle.popover
        assert isinstance(confirmed, WipeConfirmationPopover)
        self.assertIsNot(confirmed, popover)
        confirmed.wipe_button.click()
        self.assertEqual(requested.count(), 1)
        self.assertIsNone(self.page._wipe_confirmation_handle.popover)

        self.page._confirm_wipe()
        locked = self.page._wipe_confirmation_handle.popover
        assert isinstance(locked, WipeConfirmationPopover)
        self.page.close_session_overlays()
        self.assertTrue(locked.isHidden())
        self.assertIsNone(self.page._wipe_confirmation_handle.popover)
        self.assertEqual(requested.count(), 1)

    def test_password_surface_reuse_submission_cancel_and_identity_scoped_cleanup(self) -> None:
        """One active password form emits exact credentials once; old dismissal cannot release its successor."""
        submitted = QSignalSpy(self.page.change_master_password_requested)
        canceled = QSignalSpy(self.page.change_master_password_canceled)
        self.page.open_change_master_password_popover()
        first = cast(ChangeMasterPasswordPopover, self.page._change_master_password_popover)
        self.assertIsInstance(first, ChangeMasterPasswordPopover)
        self.page.open_change_master_password_popover()
        self.assertIs(self.page._change_master_password_popover, first)
        first._current_password.setText('old secret')
        first._new_password.setText('new secret')
        first._confirm_password.setText('new secret')
        next(button for button in first.findChildren(QPushButton) if button.text() == 'OK').click()
        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), ['old secret', 'new secret'])
        self.assertEqual(canceled.count(), 0)
        first.reject()
        self.assertEqual(canceled.count(), 1)
        self.assertIsNone(self.page._change_master_password_popover)
        self.page.open_change_master_password_popover()
        second = cast(ChangeMasterPasswordPopover, self.page._change_master_password_popover)
        self.assertIsInstance(second, ChangeMasterPasswordPopover)
        self.page._clear_change_master_password_popover(first)
        self.assertIs(self.page._change_master_password_popover, second)
        second.reject()
        self.assertEqual(canceled.count(), 2)

    def test_password_feedback_updates_current_form_and_ignores_results_after_closure(self) -> None:
        """Progress, rejection and success reach the active owned form without recreating a closed one."""
        self.page.show_master_password_change_error('late error')
        self.page.show_master_password_change_progress('late progress')
        self.page.show_master_password_change_success()
        self.assertIsNone(self.page._change_master_password_popover)
        self.page.open_change_master_password_popover()
        popover = cast(ChangeMasterPasswordPopover, self.page._change_master_password_popover)
        self.assertIsInstance(popover, ChangeMasterPasswordPopover)
        self.page.show_master_password_change_progress('Rekeying Bob')
        self.assertEqual(popover._status.text(), 'Rekeying Bob')
        self.assertFalse(popover._current_password.isEnabled())
        self.page.show_master_password_change_error('Rejected password')
        self.assertEqual(popover._status.text(), 'Rejected password')
        self.assertTrue(popover._current_password.isEnabled())
        self.page.show_master_password_change_success()
        self.assertIn('successfully changed', popover._status.text())
        self.assertTrue(popover._success_timer.isActive())
        popover._success_timer.stop()

    def test_resize_repositions_owned_popovers_and_transcript_filter_returns_only_handler_result(self) -> None:
        """Page resizing keeps visible surfaces anchored, while unrelated Qt events remain unconsumed."""
        self.page._open_about()
        self.page.open_change_master_password_popover()
        self.page.resize(1000, 650)
        self.app.processEvents()
        about = cast(AboutPopover, self.page._about_popover)
        password = cast(ChangeMasterPasswordPopover, self.page._change_master_password_popover)
        self.assertIsInstance(about, AboutPopover)
        self.assertIsInstance(password, ChangeMasterPasswordPopover)
        self.assertTrue(about.isVisible())
        self.assertTrue(password.isVisible())
        event = QEvent(QEvent.Type.FocusIn)
        with patch.object(ReceiverFileReceptionMixin, '_handle_transcript_mouse_event', return_value=True) as handle:
            self.assertTrue(self.page.eventFilter(self.page._messages_viewport, event))
            handle.assert_called_once_with(self.page._messages_viewport, event)
        self.assertFalse(self.page.eventFilter(self.page, event))

    def test_transcript_context_menu_consumes_only_handled_file_requests(self) -> None:
        """Offer file actions on the transcript and let unhandled requests continue normally."""
        event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, QPoint(10, 10), QPoint(20, 20))
        backend = Mock(spec=ReceiverBackend)
        backend.gateway = Mock(spec=Gateway)
        backend.gateway.settings = SimpleNamespace(qubes=False)
        for attached_backend in (None, backend):
            self.page._backend = attached_backend
            for handled in (False, True):
                with self.subTest(backend_attached=attached_backend is not None, handled=handled):
                    with patch.object(ReceiverFileReceptionMixin, '_show_received_file_menu',
                                      return_value=handled) as menu:
                        with patch.object(ReceiverFileReceptionMixin, '_handle_transcript_mouse_event',
                                          return_value=False) as mouse:
                            self.assertEqual(self.page.eventFilter(self.page._messages_viewport, event), handled)
                            menu.assert_called_once_with(event, qubes=False)
                            self.assertEqual(mouse.call_count, 0 if handled else 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_backend_attachment_enables_tracking_and_header_emits_each_request_once(self) -> None:
        """Attaching the supplied backend preserves its identity and does not emit premature global actions."""
        backend = Mock(spec=ReceiverBackend)
        backend.settings = cast(Settings, cast(object, SimpleNamespace(message_text_contrast=35)))
        backend.list_profiles.return_value = []
        backend.list_conversations.return_value = []
        backend.conversation_profile_ids.return_value = {}
        lock = QSignalSpy(self.page.lock_requested)
        connection = QSignalSpy(self.page.connection_view_requested)
        QTest.mouseClick(self.page._header_bar.connection_button, Qt.MouseButton.LeftButton)
        self.assertEqual(connection.count(), 0)
        self.page.set_backend(backend)
        self.assertIs(self.page._backend, backend)
        self.assertTrue(self.page._header_bar.connection_button.isEnabled())
        self.assertEqual(lock.count(), 0)
        self.assertEqual(connection.count(), 0)
        self.page._header_bar.lock_button.click()
        self.page._header_bar.connection_button.click()
        self.assertEqual(lock.count(), 1)
        self.assertEqual(connection.count(), 1)
        self.page.set_connection_packet_warning(True, True)
        self.assertEqual(self.page._info_button.property('packetWarningBlink'), 'true')
        self.page.set_connection_packet_warning(False)
        self.assertEqual(self.page._info_button.property('packetWarning'), 'false')
        self.assertEqual(self.page._info_button.property('packetWarningBlink'), 'false')

    def test_file_decisions_reach_the_attached_backend(self) -> None:
        """Forward each transcript decision with its original file ID once attached."""
        decision = self.page._messages.file_decision_requested
        alerts   = QSignalSpy(self.page.system_alert_requested)
        decision.emit(b'before-attachment', True)

        backend = Mock(spec=ReceiverBackend)
        self.page._backend = backend
        for file_id, accept in ((b'accepted-file', True), (b'rejected-file', False)):
            with self.subTest(accept=accept):
                decision.emit(file_id, accept)
                backend.decide_contact_file.assert_called_once_with(file_id, accept)
                backend.decide_contact_file.reset_mock()
        self.assertEqual(alerts.count(), 0)

    def test_file_decision_failures_show_a_system_alert(self) -> None:
        """Report a failed backend request through the Receiver's system alert signal."""
        backend = Mock(spec=ReceiverBackend)
        self.page._backend = backend
        for error in (OSError, ValueError):
            with self.subTest(error=error.__name__):
                backend.decide_contact_file.side_effect = error('decision queue unavailable')
                alerts = QSignalSpy(self.page.system_alert_requested)
                self.page._messages.file_decision_requested.emit(b'pending-file', True)
                self.assertEqual(alerts.count(), 1)
                self.assertEqual(alerts.at(0), ['File reception', 'Unable to send the file decision to Receiver.'])

    def test_replicated_visibility_changes_refresh_once_and_repeated_scopes_leave_page_unchanged(self) -> None:
        """Only changed preferences rebuild rows; profile privacy reaches the real profile-list property."""
        with patch.object(ReceiverConversationSelectionMixin, 'refresh_conversations') as refresh:
            for method, hidden, shown in ((self.page.set_contact_address_scope, 'nowhere', 'both'),
                                          (self.page.set_group_id_scope, 'nowhere', 'both'),
                                          (self.page.set_profile_address_scope, 'nowhere', 'profile_list')):
                refresh.reset_mock()
                method(hidden)
                refresh.assert_called_once_with(preserve_scroll=True)
                method(hidden)
                self.assertEqual(refresh.call_count, 1)
                method(shown)
                self.assertEqual(refresh.call_count, 2)
            self.assertIs(self.page._show_truncated_contact_address_in, SecondaryIdentifierVisibility.BOTH_VIEWS)
            self.assertIs(self.page._show_group_id_in, SecondaryIdentifierVisibility.BOTH_VIEWS)
            self.assertIs(self.page._show_truncated_profile_address_in, ProfileAddressVisibility.PROFILE_LIST)
            methods: tuple[Callable[[str], None], ...] = (self.page.set_contact_address_scope, self.page.set_group_id_scope,
                                                          self.page.set_profile_address_scope)
            for scope_method in methods:
                with self.assertRaises(ValueError):
                    scope_method('invalid scope')
            self.assertEqual(refresh.call_count, 2)


if __name__ == '__main__':
    unittest.main()
