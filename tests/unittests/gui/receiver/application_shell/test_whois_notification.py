"""Test Receiver whois overlays, countdown state, lock gating, and identity replacement.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPointF, Qt
from PySide6.QtGui import QEnterEvent, QMouseEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.database.db_settings import Settings
from src.gui.common.theme.colors import BG_2_RAISED, contrast_color
from src.gui.receiver.application_shell.whois_notification import WhoisNotification, WhoisNotificationController
from src.gui.receiver.backend_and_state.event_models import ReceiverWhoisGroupMemberEvent
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import (
    DEFAULT_MESSAGE_TEXT_CONTRAST,
    MESSAGE_PREVIEW_WIDTH,
    WHOIS_NOTIFICATION_DURATION_MS,
    WHOIS_NOTIFICATION_MARGIN,
    WHOIS_NOTIFICATION_TICK_MS,
)


class NotificationWindow(WhoisNotificationController, QWidget):
    """Provide the same QWidget, backend, and lock-state contract as the Receiver shell."""

    def __init__(self) -> None:
        """Start without backend, lock screen, or notification."""
        super().__init__()
        self._backend = None
        self._locked_widget = None
        self._whois_notification = None


class TestWhoisNotification(unittest.TestCase):
    """Use real overlays and deliver Qt events without waiting through a full countdown."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt while notices are parented, shown, and deleted."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own a shell-like window and all its child notices."""
        self.window = NotificationWindow()
        self.window.resize(600, 300)
        self.window.move(200, 200)
        self.window.show()
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Delete the owner and flush pending delete-on-close notices."""
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    @staticmethod
    def event(address: str, nick: str) -> ReceiverWhoisGroupMemberEvent:
        """Keep account and nickname deliberately distinct in each lookup event."""
        return ReceiverWhoisGroupMemberEvent(datetime(2026, 7, 16, 12), address, nick)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_notice_displays_exact_message_and_does_not_intercept_label_clicks(self) -> None:
        """Both labels pass mouse events to the clickable parent overlay."""
        notice = WhoisNotification('Addr: alice\nNick: Alice', self.window)
        self.assertEqual(notice._message.text(), 'Addr: alice\nNick: Alice')
        self.assertEqual(notice._countdown.text(), f'{WHOIS_NOTIFICATION_DURATION_MS / 1000:.1f} s')
        self.assertTrue(notice._message.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
        self.assertTrue(notice._countdown.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
        self.assertTrue(notice.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose))
        self.assertEqual(notice._timer.interval(), WHOIS_NOTIFICATION_TICK_MS)
        self.assertTrue(notice._timer.isActive())

    def test_resolved_nickname_is_literal_text_even_when_it_contains_markup(self) -> None:
        """A nickname cannot use HTML to disguise its displayed identity."""
        event = self.event('a' * 56, '<b>Bob & Charlie</b>')
        self.window._show_whois_notification(event)
        notice = self.window._whois_notification
        assert notice is not None
        notice._message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        notice._message.setSelection(0, len(event.message))
        self.assertEqual(notice._message.text(), event.message)
        # Qt returns paragraph separators for selected line breaks.
        self.assertEqual(notice._message.selectedText(), event.message.replace('\n', '\u2029'))

    def test_positioning_tracks_owner_width_and_clamps_narrow_windows(self) -> None:
        """The top-right anchor is recalculated without moving a notice to another owner."""
        self.window._position_whois_notification()
        self.window._show_whois_notification(self.event('b' * 56, 'Bob'))
        notice = self.window._whois_notification
        assert notice is not None
        self.assertIs(notice.parentWidget(), self.window)
        self.assertEqual(notice.x(), max(0, self.window.width() - notice.width() - WHOIS_NOTIFICATION_MARGIN))
        self.assertEqual(notice.y(), WHOIS_NOTIFICATION_MARGIN)
        self.window.resize(100, 300)
        self.window._position_whois_notification()
        self.assertEqual(notice.x(), 0)
        self.window.resize(900, 300)
        self.window._position_whois_notification()
        self.assertEqual(notice.x(), 900 - notice.width() - WHOIS_NOTIFICATION_MARGIN)

    def test_message_preview_has_fixed_width_bold_plain_author_and_configured_contrast(self) -> None:
        """Render literal identities and preview text using the same selected contrast."""
        author = '<Friends>/<b>Alice & Bob</b>'
        for contrast in (None, 0, 65, 100):
            for content in ('Short', '<b>Private & literal</b> ' * 8):
                with self.subTest(contrast=contrast, content=content):
                    backend = Mock(spec=ReceiverBackend)
                    backend.settings = cast(Settings, cast(object, SimpleNamespace(message_text_contrast=contrast,
                                                                                   new_message_notify_duration=1.0)))
                    self.window._backend = None if contrast is None else backend
                    self.window.show_message_preview(f'{author}\n{content}')
                    notice = self.window._whois_notification
                    assert notice is not None

                    author_label = notice.findChildren(QLabel)[0]
                    selected     = DEFAULT_MESSAGE_TEXT_CONTRAST if contrast is None else contrast
                    color        = contrast_color(selected, BG_2_RAISED)

                    self.assertEqual(notice.width(), MESSAGE_PREVIEW_WIDTH)
                    self.assertEqual(notice.minimumWidth(), MESSAGE_PREVIEW_WIDTH)
                    self.assertEqual(notice.maximumWidth(), MESSAGE_PREVIEW_WIDTH)
                    self.assertEqual(author_label.text(), author)
                    self.assertEqual(notice._message.text(), content)
                    for label in (author_label, notice._message):
                        self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
                        self.assertTrue(label.wordWrap())
                        self.assertTrue(label.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
                        self.assertEqual(label.styleSheet(), f'color: {color};')
                    self.assertTrue(author_label.font().bold())
                    self.assertFalse(notice._message.font().bold())
                    self.assertIs(notice.parentWidget(), self.window)
                    self.assertEqual(notice.pos().x(), self.window.width() - MESSAGE_PREVIEW_WIDTH - WHOIS_NOTIFICATION_MARGIN)
                    self.assertEqual(notice.pos().y(), WHOIS_NOTIFICATION_MARGIN)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_hover_pauses_and_leaving_resumes_countdown_until_one_dismissal(self) -> None:
        """Pointer hover cannot consume lifetime; resumed ticks count down exactly to zero."""
        notice = WhoisNotification('Alice', self.window)
        notice.show()
        notice._timer.stop()
        dismissed = QSignalSpy(notice.dismissed)
        QApplication.sendEvent(notice, QEnterEvent(QPointF(1, 1), QPointF(1, 1), QPointF(1, 1)))
        notice._tick()
        self.assertEqual(notice._countdown.text(), '2.5 s')
        QApplication.sendEvent(notice, QEvent(QEvent.Type.Leave))
        notice._tick()
        self.assertEqual(notice._countdown.text(), '2.4 s')
        for _ in range(WHOIS_NOTIFICATION_DURATION_MS // WHOIS_NOTIFICATION_TICK_MS - 1):
            notice._tick()
        self.assertEqual(notice._countdown.text(), '0.0 s')
        self.assertEqual(dismissed.count(), 1)
        self.assertFalse(notice.isVisible())
        self.assertFalse(notice._timer.isActive())

    def test_countdown_shortens_the_last_tick_for_a_fractional_duration(self) -> None:
        """Dismiss the notice after its remaining fraction of a tick."""
        final_tick_ms = WHOIS_NOTIFICATION_TICK_MS // 2
        notice        = WhoisNotification('Alice', self.window, duration_ms=WHOIS_NOTIFICATION_TICK_MS + final_tick_ms)
        notice.show()
        dismissed = QSignalSpy(notice.dismissed)

        notice._timer.timeout.emit()
        self.assertEqual(notice._timer.interval(), final_tick_ms)
        self.assertEqual(notice._countdown.text(), '0.05 s')
        self.assertTrue(notice.isVisible())
        self.assertEqual(dismissed.count(), 0)

        notice._timer.timeout.emit()
        self.assertEqual(notice._countdown.text(), '0.0 s')
        self.assertFalse(notice.isVisible())
        self.assertEqual(dismissed.count(), 1)

    def test_system_alert_preserves_color_and_is_discarded_while_locked(self) -> None:
        """Show literal system alerts only while the session is unlocked."""
        self.window._locked_widget = QWidget(self.window)
        self.window.show_system_alert('Warning: private alert', '#123456')
        self.assertIsNone(self.window._whois_notification)

        self.window._locked_widget = None
        self.window.show_system_alert('Warning: private alert', '#123456')
        notice = self.window._whois_notification
        assert notice is not None

        self.assertEqual(notice._message.text(), 'Warning: private alert')
        self.assertEqual(notice.findChildren(QLabel)[0].text(), 'System')
        self.assertEqual(notice._message.styleSheet(), 'color: #123456;')

    def test_mouse_release_closes_notice_accepts_event_and_clears_owner_reference(self) -> None:
        """Click dismissal stops the timer and releases only that owner's current overlay."""
        self.window._show_whois_notification(self.event('b' * 56, 'Bob'))
        notice = self.window._whois_notification
        assert notice is not None
        dismissed = QSignalSpy(notice.dismissed)
        event = QMouseEvent(QEvent.Type.MouseButtonRelease, QPointF(1, 1), QPointF(1, 1),
                            Qt.MouseButton.LeftButton, Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier)
        event.ignore()
        QApplication.sendEvent(notice, event)
        self.assertTrue(event.isAccepted())
        self.assertEqual(dismissed.count(), 1)
        self.assertIsNone(self.window._whois_notification)
        self.assertFalse(notice._timer.isActive())

    def test_timer_connection_advances_countdown(self) -> None:
        """The real timeout connection drives the displayed lifetime."""
        notice = WhoisNotification('Charlie', self.window)
        notice.show()
        QApplication.sendEvent(notice, QEvent(QEvent.Type.Leave))
        notice._timer.stop()
        notice._timer.setInterval(1)
        tick = QSignalSpy(notice._timer.timeout)
        notice._timer.start()
        self.assertTrue(tick.wait(1000))
        notice._timer.stop()
        self.assertLess(notice._remaining_ms, WHOIS_NOTIFICATION_DURATION_MS)
        self.assertNotEqual(notice._countdown.text(), '2.5 s')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_locked_events_are_consumed_without_display_or_database_reload(self) -> None:
        """Whois results received while locked cannot reappear after unlocking."""
        self.window._poll_whois_events()
        backend = Mock(spec=ReceiverBackend)
        backend.drain_whois_group_member_events.side_effect = [[self.event('a' * 56, 'Alice')], []]
        backend.drain_whois_group_id_events.return_value = []
        self.window._backend = backend
        self.window._locked_widget = QWidget(self.window)
        self.window._poll_whois_events()
        self.assertIsNone(self.window._whois_notification)
        self.window._locked_widget = None
        self.window._poll_whois_events()
        self.assertIsNone(self.window._whois_notification)
        self.assertEqual(backend.drain_whois_group_member_events.call_count, 2)
        backend.reload_database_state.assert_not_called()

    def test_locked_preview_is_discarded_and_unlock_allows_lookup_replacement(self) -> None:
        """Keep the existing notice while locked and replace it only for a new unlocked preview."""
        self.window._show_whois_notification(self.event('a' * 56, 'Alice'))
        previous = self.window._whois_notification
        assert previous is not None
        self.window._locked_widget = QWidget(self.window)
        self.window.show_message_preview('Bob\nLocked private message')
        self.assertIs(self.window._whois_notification, previous)
        self.assertEqual(len(self.window.findChildren(WhoisNotification)), 1)

        self.window._locked_widget = None
        self.assertIs(self.window._whois_notification, previous)
        self.window.show_message_preview('Bob\nNew unlocked message')
        current = self.window._whois_notification
        assert current is not None
        self.assertIsNot(current, previous)
        self.assertFalse(previous.isVisible())
        self.assertEqual(current._message.text(), 'New unlocked message')
        self.window._clear_whois_notification(previous)
        self.assertIs(self.window._whois_notification, current)
        current.close()
        self.assertIsNone(self.window._whois_notification)

    def test_latest_lookup_replaces_previous_identity_and_stale_dismissal_cannot_clear_it(self) -> None:
        """Alice, Bob, and Charlie remain associated with their own account throughout replacement."""
        backend = Mock(spec=ReceiverBackend)
        backend.settings.new_message_notify_duration = 1.0
        events = [self.event('a' * 56, 'Alice'), self.event('b' * 56, 'Bob'), self.event('c' * 56, 'Charlie')]
        backend.drain_whois_group_member_events.return_value = events
        backend.drain_whois_group_id_events.return_value = []
        self.window._backend = backend
        with patch('src.gui.receiver.application_shell.whois_notification.WhoisNotification',
                   wraps=WhoisNotification) as create:
            self.window._poll_whois_events()
        self.assertEqual([invocation.args[0] for invocation in create.call_args_list], [event.message for event in events])
        notices = self.window.findChildren(WhoisNotification)
        self.assertEqual(len(notices), 3)
        current = self.window._whois_notification
        assert current is not None
        self.assertEqual(current._message.text(), events[2].message)
        self.assertFalse(notices[0].isVisible())
        self.assertFalse(notices[1].isVisible())
        self.assertTrue(current.isVisible())
        self.window._clear_whois_notification(notices[0])
        self.assertIs(self.window._whois_notification, current)
        current.close()
        self.assertIsNone(self.window._whois_notification)
        backend.reload_database_state.assert_not_called()


if __name__ == '__main__':
    unittest.main()
