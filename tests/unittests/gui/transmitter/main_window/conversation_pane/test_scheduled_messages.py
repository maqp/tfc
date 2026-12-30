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

from datetime import datetime
from typing import ClassVar
from unittest.mock import ANY, Mock, PropertyMock, patch
from uuid import UUID

from PySide6.QtCore import QByteArray, QCoreApplication, QDate, QDateTime, QEvent, QPoint, Qt, QTime, QTimeZone
from PySide6.QtGui import QColor, QContextMenuEvent, QPalette
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QSpinBox, QTableView, QToolButton, QWidget

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import FieldLength
from src.database.db_scheduled_messages import ScheduledMessage
from src.database.db_settings import Settings
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import BUTTON_CARD, POPOVER_BACKGROUND, TEXT_NORMAL, WHITE
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.buttons import ActionButton
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.conversation_pane.conversation_state import ConversationStateMixin
from src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLogMixin
from src.gui.transmitter.main_window.conversation_pane.message_composer_actions import ComposerActionsMixin
from src.gui.transmitter.main_window.conversation_pane.scheduled_messages import SchedulePopover
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationMixin
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from tests.factories import create_contact


class UnnamedTimeZone(QTimeZone):
    """Represent a time zone with a local abbreviation and no zone ID."""

    def id(self) -> QByteArray:
        """Return an empty zone ID to exercise the abbreviation fallback."""
        return QByteArray()


class TestScheduledMessages(unittest.TestCase):
    """Exercise real scheduling widgets against a controlled clock and backend."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for the conversation widgets and popup menus."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Provide one selected conversation and a scheduled message with a known delivery time."""
        self.zone = QTimeZone(b'America/New_York')
        self.now  = QDateTime(QDate(2026, 3, 7), QTime(12, 2, 35), self.zone)
        self.enterContext(patch.object(QDateTime, 'currentDateTime', return_value=self.now))
        self.enterContext(patch.object(QTimeZone, 'systemTimeZone', return_value=self.zone))

        contact = create_contact()
        send_at = self.now.addSecs(3600 - self.now.time().second()).toSecsSinceEpoch()

        self.address = contact.onion_pub_key.onion_address
        self.uid     = WindowUID.for_contact(contact)
        self.message = ScheduledMessage(UUID(int=1), send_at, contact.profile_pub_key, self.uid, '<draft> & more\nNext line')
        self.history = MessageHistoryDisplay(datetime(2026, 3, 7, 13, 2), 'You', self.message.text, False)

        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec                         = Settings,
                                     auth_view_scheduled_messages = False,
                                     auth_send_message            = False,
                                     message_text_contrast        = 50)

        self.backend.has_scheduled_messages.return_value  = True
        self.backend.scheduled_window.return_value        = self.uid
        self.backend.scheduled_messages_for.return_value  = (self.message,)
        self.backend.send_scheduled_message.return_value  = self.history
        self.backend.poll_scheduled_messages.return_value = []

        self.window          = TransmitterMainWindow()
        self.window._backend = self.backend
        self.window.resize(1100, 800)
        self.window.set_selected_contact_ready(True)

        self.recipient = self.enterContext(patch.object(ContactListMixin, 'selected_backend_recipient',
                                                        return_value=self.address))
        self.refresh   = self.enterContext(patch.object(ConversationStateMixin, 'update_conversation_state'))
        self.status    = self.enterContext(patch.object(self.window, 'set_status'))
        self.auth      = self.enterContext(patch.object(ActionAuthenticationMixin, 'open_action_authentication'))
        self.append    = self.enterContext(patch.object(EphemeralMsgLogMixin, 'append_message_history'))

        self.ui    = self.window.scheduled_messages
        self.clock = self.window.conversation_pane.composer.scheduled_button
        self.draft = self.window.message_input
        self.draft.setReadOnly(False)
        self.window.send_button.setEnabled(True)

        self.window.show()
        self.app.processEvents()
        self.refresh.reset_mock()

    def tearDown(self) -> None:
        """Release menus, popovers and the window before deferred Qt deletion."""
        self.ui.close()
        self.ui._view.deleteLater()
        self.window._backend = None
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def popover(self) -> SchedulePopover:
        """Return the active calendar popover."""
        popover = self.ui._popover.popover
        assert isinstance(popover, SchedulePopover)
        return popover

    @staticmethod
    def click_action(popover: SchedulePopover, label: str) -> None:
        """Click the named button in a calendar popover."""
        button = next(button for button in popover.findChildren(ActionButton) if button.text() == label)
        button.click()

    def confirm_authentication(self) -> None:
        """Run the callback that the password prompt received."""
        callback = self.auth.call_args.kwargs['on_authenticated']
        callback()

    def show_schedule(self) -> None:
        """Open and populate the scheduled view through its composer button."""
        self.ui.refresh_conversation(None)
        self.clock.click()
        self.assertIs(self.ui.refresh_conversation(None), self.ui._view)

    def send_menu_actions(self, *, schedule: bool = False) -> list[str]:
        """Open the Send button menu and optionally trigger its Schedule action."""
        button = self.window.send_button
        point  = button.rect().center()
        event  = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point, button.mapToGlobal(point))
        QCoreApplication.sendEvent(button, event)
        menu = self.window._send_context_menu
        assert menu is not None
        try:
            actions = menu.actions()
            if schedule:
                next(action for action in actions if action.text() == 'Schedule').trigger()
            return [action.text() for action in actions]
        finally:
            menu.close()

    def test_calendar_suggests_future_minute_and_ignores_expired_saved_time(self) -> None:
        """Start a new or expired schedule five minutes after the current clock minute."""
        accent = '#a346ad'
        for send_at, label in ((None, 'Schedule'), (self.now.toSecsSinceEpoch(), 'Reschedule')):
            with self.subTest(send_at=send_at):
                popover = SchedulePopover(self.window, send_at, accent_color=accent)
                popover.show()
                submitted = QSignalSpy(popover.submitted)
                title     = f'{label} message'
                self.assertEqual(popover.windowTitle(), title)
                self.assertIn(title, [child.text() for child in popover.findChildren(QLabel)])
                for day, color in ((Qt.DayOfWeek.Saturday, TEXT_NORMAL), (Qt.DayOfWeek.Sunday, accent)):
                    day_format = popover._calendar.weekdayTextFormat(day)
                    self.assertEqual(day_format.foreground().color(), QColor(color))
                self.assertEqual(popover._calendar.minimumDate(), self.now.date())
                self.assertEqual(popover._calendar.selectedDate(), self.now.date())
                self.assertEqual(popover._time_edit.time(), QTime(12, 7))

                dates = popover._calendar.findChild(QTableView)
                assert dates is not None
                palette = dates.palette()
                self.assertEqual(palette.color(QPalette.ColorRole.Highlight), QColor(accent))
                self.assertEqual(palette.color(QPalette.ColorRole.HighlightedText), QColor(WHITE))

                self.click_action(popover, label)
                expected = QDateTime(self.now.date(), QTime(12, 7), self.zone)
                self.assertEqual(submitted.count(), 1)
                self.assertEqual(submitted.at(0), [expected.toSecsSinceEpoch()])
                self.assertEqual(popover.result(), QDialog.DialogCode.Accepted)
                self.assertTrue(popover.isHidden())

    def test_calendar_year_editor_and_all_dates_fit_in_the_themed_popover(self) -> None:
        """Keep the title and timezone on the popover surface and the calendar fully visible."""
        apply_dark_theme(self.window, self.window.accent_color)
        self.draft.setPlainText(self.message.text)
        self.send_menu_actions(schedule=True)
        popover = self.popover()
        self.assertEqual(popover.windowTitle(), 'Schedule message')
        self.assertEqual(popover._time_edit.palette().color(QPalette.ColorRole.Base), QColor(BUTTON_CARD))

        image = popover.grab().toImage()
        for text in ('Schedule message', 'America/New_York'):
            label = next(label for label in popover.findChildren(QLabel) if label.text() == text)
            point = label.geometry().bottomLeft() * image.devicePixelRatio()
            self.assertEqual(image.pixelColor(point), QColor(POPOVER_BACKGROUND))

        calendar    = popover._calendar
        header      = calendar.findChild(QWidget, 'qt_calendar_navigationbar')
        year_button = calendar.findChild(QToolButton, 'qt_calendar_yearbutton')
        year_editor = calendar.findChild(QSpinBox, 'qt_calendar_yearedit')
        dates       = calendar.findChild(QTableView)
        assert header is not None and year_button is not None and year_editor is not None and dates is not None

        year_button.click()
        self.assertTrue(year_editor.isVisible())
        self.assertTrue(header.rect().contains(year_editor.geometry()))
        self.assertGreaterEqual(dates.viewport().height(), dates.verticalHeader().length())

    def test_calendar_rejects_elapsed_and_skipped_local_times(self) -> None:
        """Keep the picker open after either validation error and allow cancellation."""
        unnamed_zone = UnnamedTimeZone(b'America/New_York')
        with patch.object(QTimeZone, 'systemTimeZone', return_value=unnamed_zone):
            popover = SchedulePopover(self.window, self.message.send_at, accent_color=self.window.accent_color)
        popover.show()
        submitted = QSignalSpy(popover.submitted)
        self.assertIn('EST', [label.text() for label in popover.findChildren(QLabel)])
        self.assertEqual(popover._time_edit.time(), QTime(13, 2))

        popover._time_edit.setTime(QTime(12, 2))
        self.click_action(popover, 'Reschedule')
        self.assertEqual(popover._status.text(), 'Choose a future date and time.')
        self.assertFalse(popover._status.isHidden())

        popover._calendar.setSelectedDate(QDate(2026, 3, 8))
        popover._time_edit.setTime(QTime(2, 30))
        self.click_action(popover, 'Reschedule')
        self.assertIn('skipped or repeated', popover._status.text())
        self.assertFalse(popover.isHidden())
        self.assertEqual(submitted.count(), 0)

        self.click_action(popover, 'Cancel')
        self.assertTrue(popover.isHidden())
        self.assertEqual(popover.result(), QDialog.DialogCode.Rejected)

    def test_bubble_renders_plaintext_and_routes_each_menu_action_by_id(self) -> None:
        """Preserve draft text as display text and expose its UUID through the three menu actions."""
        self.show_schedule()
        view = self.ui._view
        view.resize(650, 400)
        view.show()
        self.app.processEvents()

        bubbles = view.bubbles
        self.assertTrue(bubbles.isReadOnly())
        self.assertIn('<draft> & more\nNext line', bubbles.toPlainText())
        self.assertIn('2026-03-07 13:02 EST', bubbles.toPlainText())

        point = bubbles._bubble_frame_rects()[0][0].center().toPoint()
        event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point, bubbles.viewport().mapToGlobal(point))
        event.ignore()
        bubbles.contextMenuEvent(event)
        menu = bubbles._message_context_menu
        assert menu is not None
        self.assertTrue(event.isAccepted())
        self.assertEqual([action.text() for action in menu.actions()], ['Send now', 'Reschedule', 'Delete'])

        # Observe the payloads without changing the draft or schedule while exercising the menu.
        bubbles.send_now_requested.disconnect()
        bubbles.reschedule_requested.disconnect()
        bubbles.remove_requested.disconnect()
        spies = (QSignalSpy(bubbles.send_now_requested), QSignalSpy(bubbles.reschedule_requested),
                 QSignalSpy(bubbles.remove_requested))
        for action in menu.actions():
            action.trigger()
        for spy in spies:
            self.assertEqual(spy.count(), 1)
            self.assertEqual(spy.at(0), [self.message.schedule_id])
        menu.close()
        self.assertIsNone(bubbles._message_context_menu)

    def test_context_menu_defers_to_base_for_missing_or_invalid_schedule_anchor(self) -> None:
        """Use the standard text menu outside scheduled bubbles and for invalid IDs."""
        bubbles = self.ui._view.bubbles
        event   = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, QPoint(), QPoint())
        for anchors in ([], ['unrelated', 'scheduled-invalid']):
            with (self.subTest(anchors=anchors),
                  patch.object(RoundedBubbleTextEdit, '_bubble_anchor_names_at', return_value=anchors),
                  patch.object(RoundedBubbleTextEdit, 'contextMenuEvent') as base_menu):
                bubbles.contextMenuEvent(event)
                base_menu.assert_called_once_with(event)
                self.assertIsNone(bubbles._message_context_menu)

    def test_refresh_only_displays_messages_for_the_authorized_conversation(self) -> None:
        """Show the clock before authentication and discard contents when the conversation changes."""
        self.assertIsNone(self.ui.refresh_conversation(None))
        self.assertFalse(self.clock.isHidden())
        self.backend.scheduled_messages_for.assert_not_called()

        self.show_schedule()
        changes = QSignalSpy(self.ui._view.bubbles.textChanged)
        self.assertIs(self.ui.refresh_conversation(None), self.ui._view)
        self.assertEqual(changes.count(), 0)

        other_uid = WindowUID.for_contact(create_contact('Bob'))
        self.backend.scheduled_window.return_value = other_uid
        self.assertIsNone(self.ui.refresh_conversation(None))
        self.assertEqual(self.ui._view.bubbles.toPlainText(), '')
        self.backend.scheduled_messages_for.assert_called_with(self.uid)

    def test_refresh_gives_embedded_workflow_priority_and_hides_an_empty_schedule(self) -> None:
        """Return the embedded workflow or transcript and clear the closed view."""
        self.show_schedule()
        workflow = QWidget(self.window)
        self.assertIs(self.ui.refresh_conversation(workflow), workflow)
        self.assertTrue(self.clock.isHidden())
        self.assertEqual(self.ui._view.bubbles.toPlainText(), '')

        self.show_schedule()
        self.backend.has_scheduled_messages.return_value = False
        self.assertIsNone(self.ui.refresh_conversation(None))
        self.assertTrue(self.clock.isHidden())
        self.assertEqual(self.ui._view.bubbles.toPlainText(), '')

    def test_view_authentication_rechecks_selection_and_back_closes_the_view(self) -> None:
        """Read scheduled content only when the authenticated request still matches the selection."""
        self.backend.settings.auth_view_scheduled_messages = True
        self.ui.refresh_conversation(None)
        self.clock.click()
        self.auth.assert_called_once_with(owner=self.window, anchor=self.clock, on_authenticated=ANY,
                                          arrow_edge='bottom', arrow_alignment='right',
                                          description='View scheduled messages.')
        self.backend.scheduled_messages_for.assert_not_called()

        self.recipient.return_value = None
        self.confirm_authentication()
        self.refresh.assert_not_called()
        self.assertIsNone(self.ui.refresh_conversation(None))
        self.backend.scheduled_messages_for.assert_not_called()

        self.recipient.return_value = self.address
        self.ui.refresh_conversation(None)
        self.clock.click()
        self.confirm_authentication()
        self.assertIs(self.ui.refresh_conversation(None), self.ui._view)
        self.backend.scheduled_messages_for.assert_called_once_with(self.uid)
        self.window.conversation_pane.header.scheduled_back_button.click()
        self.assertEqual(self.refresh.call_count, 2)
        self.assertIsNone(self.ui.refresh_conversation(None))

    def test_clock_toggles_the_view_and_ignores_an_unavailable_conversation(self) -> None:
        """Close an open schedule on a second click and report recipient lookup failures."""
        self.show_schedule()
        self.clock.click()
        self.assertIsNone(self.ui.refresh_conversation(None))
        self.assertEqual(self.ui._view.bubbles.toPlainText(), '')

        self.refresh.reset_mock()
        self.backend.scheduled_window.side_effect = ValidationError('Conversation unavailable.')
        self.clock.click()
        self.status.assert_called_once_with('Conversation unavailable.')
        self.refresh.assert_not_called()

    def test_only_ready_message_drafts_offer_scheduling(self) -> None:
        """Offer scheduling alongside Whisper only for eligible, nonblank drafts."""
        self.draft.setPlainText('  \n')
        self.assertEqual(self.send_menu_actions(), ['Whisper'])
        self.draft.setPlainText('/command')
        self.assertEqual(self.send_menu_actions(), ['Whisper'])
        self.draft.set_forwarded_text('/literal forwarded text')
        self.assertEqual(self.send_menu_actions(), ['Whisper', 'Schedule'])

        self.draft.setReadOnly(True)
        self.assertFalse(self.ui.can_schedule_draft())
        self.draft.setReadOnly(False)
        self.window.set_selected_contact_ready(False)
        self.assertFalse(self.ui.can_schedule_draft())
        self.window.set_selected_contact_ready(True)

        with patch.object(ComposerActionsMixin, 'is_editing_message', new_callable=PropertyMock, return_value=True):
            self.assertFalse(self.ui.can_schedule_draft())
        self.window._backend = None
        self.assertFalse(self.ui.can_schedule_draft())

    def test_empty_and_oversized_drafts_leave_the_picker_closed(self) -> None:
        """Reject unusable draft text and explain the length limit."""
        self.draft.setPlainText('  \n')
        self.ui.open_schedule()
        self.assertIsNone(self.ui._popover.popover)
        self.status.assert_not_called()

        self.draft.setPlainText('x' * (FieldLength.MESSAGE_MAX_LEN + 1))
        self.send_menu_actions(schedule=True)
        self.assertIsNone(self.ui._popover.popover)
        self.status.assert_called_once_with(f'Message drafts must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters.')

    def test_submitting_a_draft_schedules_it_for_the_picked_time_and_clears_input(self) -> None:
        """Save the captured draft through the calendar and clear it after backend confirmation."""
        self.draft.setPlainText(self.message.text)
        self.assertEqual(self.send_menu_actions(schedule=True), ['Whisper', 'Schedule'])
        popover = self.popover()
        self.assertTrue(popover.isVisible())
        self.assertEqual(self.draft.toPlainText(), self.message.text)
        self.backend.send_message.assert_not_called()

        self.ui.position_popover()
        self.assertGreaterEqual(popover.x(), 8)
        self.assertGreaterEqual(popover.y(), 8)
        self.assertLessEqual(popover.geometry().right(), self.window.width() - 8)

        self.click_action(popover, 'Schedule')
        expected = QDateTime(self.now.date(), QTime(12, 7), self.zone).toSecsSinceEpoch()
        self.backend.schedule_message.assert_called_once_with(self.uid, self.message.text, expected)
        self.assertEqual(self.draft.toPlainText(), '')
        self.status.assert_called_once_with('Message scheduled.')
        self.refresh.assert_called_once_with()
        self.auth.assert_not_called()

    def test_draft_authentication_preserves_new_input_and_rejects_a_stale_selection(self) -> None:
        """Bind authorization to the original conversation and leave a replacement draft intact."""
        self.backend.settings.auth_send_message = True
        self.draft.setPlainText('Captured draft')
        self.ui.open_schedule()
        self.click_action(self.popover(), 'Schedule')
        self.auth.assert_called_once_with(owner=self.window, anchor=self.window.send_button, on_authenticated=ANY,
                                          arrow_edge='bottom', arrow_alignment='right',
                                          description='Schedule this message.')
        self.backend.schedule_message.assert_not_called()

        self.recipient.return_value = None
        self.confirm_authentication()
        self.backend.schedule_message.assert_not_called()
        self.assertEqual(self.draft.toPlainText(), 'Captured draft')

        self.recipient.return_value = self.address
        self.ui.open_schedule()
        self.click_action(self.popover(), 'Schedule')
        self.draft.setPlainText('Replacement draft')
        self.confirm_authentication()
        expected = QDateTime(self.now.date(), QTime(12, 7), self.zone).toSecsSinceEpoch()
        self.backend.schedule_message.assert_called_once_with(self.uid, 'Captured draft', expected)
        self.assertEqual(self.draft.toPlainText(), 'Replacement draft')

    def test_draft_save_failure_preserves_text_and_reports_the_error(self) -> None:
        """Leave the draft and conversation intact when the backend rejects scheduling."""
        self.backend.schedule_message.side_effect = OSError('Could not save schedule.')
        self.draft.setPlainText(self.message.text)
        self.ui.open_schedule()
        self.click_action(self.popover(), 'Schedule')
        self.assertEqual(self.draft.toPlainText(), self.message.text)
        self.status.assert_called_once_with('Could not save schedule.')
        self.refresh.assert_not_called()

    def test_refresh_closes_the_picker_when_editing_or_switching_conversations(self) -> None:
        """Discard the picker when its draft context changes."""
        self.draft.setPlainText(self.message.text)
        self.ui.open_schedule()
        popover = self.popover()
        self.ui.refresh_conversation(None)
        self.assertIs(self.popover(), popover)

        with patch.object(ComposerActionsMixin, 'is_editing_message', new_callable=PropertyMock, return_value=True):
            self.ui.refresh_conversation(None)
        self.assertIsNone(self.ui._popover.popover)

        self.ui.open_schedule()
        self.popover()
        self.recipient.return_value = None
        self.ui.refresh_conversation(None)
        self.assertIsNone(self.ui._popover.popover)
        self.backend.schedule_message.assert_not_called()

    def test_send_now_appends_confirmed_history_and_reports_failures(self) -> None:
        """Append a transcript row only after the backend confirms immediate queueing."""
        self.show_schedule()
        self.refresh.reset_mock()
        bubbles = self.ui._view.bubbles
        bubbles.send_now_requested.emit(self.message.schedule_id)
        self.backend.send_scheduled_message.assert_called_once_with(self.uid, self.message.schedule_id)
        self.append.assert_called_once_with(self.uid, self.history)
        self.status.assert_called_once_with('Scheduled message queued.')
        self.refresh.assert_called_once_with()

        self.append.reset_mock()
        self.backend.send_scheduled_message.side_effect = ValidationError('Message no longer scheduled.')
        bubbles.send_now_requested.emit(self.message.schedule_id)
        self.append.assert_not_called()
        self.status.assert_called_with('Message no longer scheduled.')
        self.assertEqual(self.refresh.call_count, 2)

    def test_send_now_authentication_cannot_queue_after_the_view_closes(self) -> None:
        """Ignore actions without an open view, including a late authentication callback."""
        bubbles = self.ui._view.bubbles
        bubbles.send_now_requested.emit(self.message.schedule_id)
        self.backend.send_scheduled_message.assert_not_called()

        self.show_schedule()
        self.backend.settings.auth_send_message = True
        bubbles.send_now_requested.emit(self.message.schedule_id)
        back_button = self.window.conversation_pane.header.scheduled_back_button
        self.auth.assert_called_once_with(owner=self.window, anchor=back_button, on_authenticated=ANY,
                                          arrow_edge='top', arrow_alignment='right',
                                          description='Send this scheduled message now.')
        self.ui.close()
        self.confirm_authentication()
        self.backend.send_scheduled_message.assert_not_called()
        self.append.assert_not_called()

    def test_send_now_ignores_a_request_after_the_backend_is_detached(self) -> None:
        """Skip authorization and sending when a stale action arrives during logout."""
        self.show_schedule()
        self.window._backend = None
        self.ui._view.bubbles.send_now_requested.emit(self.message.schedule_id)
        self.auth.assert_not_called()
        self.backend.send_scheduled_message.assert_not_called()
        self.append.assert_not_called()

    def test_reschedule_picks_a_new_time_and_handles_backend_errors(self) -> None:
        """Find the saved message by ID and show the outcome of saving its new send time."""
        bubbles     = self.ui._view.bubbles
        schedule_id = self.message.schedule_id

        bubbles.reschedule_requested.emit(schedule_id)
        self.assertIsNone(self.ui._popover.popover)

        self.show_schedule()
        bubbles.reschedule_requested.emit(UUID(int=2))
        self.assertIsNone(self.ui._popover.popover)

        for error, status in ((None, 'Message rescheduled.'),
                              (ValidationError('Message no longer scheduled.'), 'Message no longer scheduled.')):
            with self.subTest(error=error):
                self.backend.reschedule_message.side_effect = error
                self.backend.reschedule_message.reset_mock()
                bubbles.reschedule_requested.emit(schedule_id)
                popover = self.popover()
                self.assertEqual(popover.ARROW_EDGE, 'top')
                self.assertEqual(popover._time_edit.time(), QTime(13, 2))

                popover._time_edit.setTime(QTime(14, 30))
                self.click_action(popover, 'Reschedule')
                expected = QDateTime(self.now.date(), QTime(14, 30), self.zone).toSecsSinceEpoch()
                self.backend.reschedule_message.assert_called_once_with(self.uid, schedule_id, expected)
                self.status.assert_called_with(status)

    def test_reschedule_authentication_cannot_save_for_a_different_conversation(self) -> None:
        """Recheck the current conversation after the reschedule password prompt."""
        self.show_schedule()
        self.backend.settings.auth_send_message = True
        self.ui._view.bubbles.reschedule_requested.emit(self.message.schedule_id)
        self.click_action(self.popover(), 'Reschedule')
        back_button = self.window.conversation_pane.header.scheduled_back_button
        self.auth.assert_called_once_with(owner=self.window, anchor=back_button, on_authenticated=ANY,
                                          arrow_edge='top', arrow_alignment='right',
                                          description='Reschedule this message.')
        self.backend.scheduled_window.return_value = WindowUID.for_contact(create_contact('Bob'))
        self.confirm_authentication()
        self.backend.reschedule_message.assert_not_called()

    def test_delete_requires_the_open_view_and_shows_the_backend_outcome(self) -> None:
        """Delete by schedule ID in the authorized conversation and report a rejected deletion."""
        bubbles     = self.ui._view.bubbles
        schedule_id = self.message.schedule_id

        bubbles.remove_requested.emit(schedule_id)
        self.backend.delete_scheduled_message.assert_not_called()
        self.show_schedule()
        self.refresh.reset_mock()

        bubbles.remove_requested.emit(schedule_id)
        self.backend.delete_scheduled_message.assert_called_once_with(self.uid, schedule_id)
        self.status.assert_called_once_with('Scheduled message deleted.')
        self.refresh.assert_called_once_with()

        self.backend.delete_scheduled_message.side_effect = OSError('Could not delete message.')
        bubbles.remove_requested.emit(schedule_id)
        self.status.assert_called_with('Could not delete message.')
        self.assertEqual(self.refresh.call_count, 2)

    def test_due_messages_refresh_only_when_polling_confirms_queueing(self) -> None:
        """Ignore idle or logged-out polling and report a backend failure without appending history."""
        self.ui.queue_due_messages()
        self.append.assert_not_called()
        self.refresh.assert_not_called()

        self.backend.poll_scheduled_messages.return_value = [(self.uid, self.history)]
        self.ui.queue_due_messages()
        self.append.assert_called_once_with(self.uid, self.history)
        self.refresh.assert_called_once_with()

        self.append.reset_mock()
        self.refresh.reset_mock()
        self.backend.poll_scheduled_messages.side_effect = OSError('Could not read scheduled messages.')
        self.ui.queue_due_messages()
        self.status.assert_called_once_with('Could not read scheduled messages.')
        self.append.assert_not_called()
        self.refresh.assert_not_called()

        self.backend.poll_scheduled_messages.reset_mock()
        self.window._backend = None
        self.ui.queue_due_messages()
        self.backend.poll_scheduled_messages.assert_not_called()
