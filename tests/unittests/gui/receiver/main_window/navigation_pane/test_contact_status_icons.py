"""Test profile-bound contact presence and rejection of stale Relay observations.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from datetime import datetime, timedelta
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtWidgets import QApplication, QListWidgetItem

from src.common.entities.window_uid import WindowUID
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay
from src.gui.receiver.backend_and_state.event_models import ReceiverContactStatusEvent
from src.gui.receiver.main_window.navigation_pane.contact_status_icons import ContactStatusMixin
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from tests.factories import create_contact


class TestContactStatusIcons(unittest.TestCase):
    """Exercise the real owning page, its shared state, and actual conversation rows."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for Receiver widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Give Alice two profile-specific identities and keep Bob and a group distinct."""
        self.page = ReceiverMainWindow()
        self.state = self.page._conversation_state
        self.alice_work = str(WindowUID.for_contact(create_contact()))
        self.alice_family = str(WindowUID.for_contact(create_contact(profile_name='Family')))
        self.bob = str(WindowUID.for_contact(create_contact('Bob')))
        self.timestamp = datetime(2026, 1, 2, 12)
        for uid, name, kind in ((self.alice_work, 'Alice', 'contact'),
                                (self.alice_family, 'Alice', 'contact'),
                                (self.bob, 'Bob', 'contact'), ('group', 'Friends', 'group')):
            conversation = ConversationDisplay(uid, name, kind, '', True)
            self.state.conversations_by_uid[uid] = conversation
            item = QListWidgetItem(name)
            item.setData(Qt.ItemDataRole.UserRole, uid)
            self.page._conversations.addItem(item)
        self.page._conversations.setCurrentRow(2)

    def tearDown(self) -> None:
        """Release the owning page and all of its controls."""
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_missing_presence_defaults_to_offline_without_changing_group_or_unmapped_rows(self) -> None:
        """Only known contact rows receive presence icons; selection is independent of presence."""
        group = self.page._conversations.item(3)
        group.setIcon(self.page._online_icon)
        unknown = QListWidgetItem('Removed contact', self.page._conversations)
        unknown.setData(Qt.ItemDataRole.UserRole, 'removed')
        unknown.setIcon(self.page._online_icon)
        self.page._refresh_contact_status_icons()
        self.assertFalse(self.page._offline_icon.isNull())
        self.assertNotEqual(self.page._online_icon.cacheKey(), self.page._offline_icon.cacheKey())
        for row in range(3):
            self.assertEqual(self.page._conversations.item(row).icon().cacheKey(), self.page._offline_icon.cacheKey())
        self.assertEqual(group.icon().cacheKey(), self.page._online_icon.cacheKey())
        self.assertEqual(unknown.icon().cacheKey(), self.page._online_icon.cacheKey())
        self.assertEqual(self.page._conversations.currentRow(), 2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_batch_updates_exact_profile_contact_once_without_changing_other_identities_or_selection(self) -> None:
        """Family Alice going online cannot change Work Alice or Bob's offline status."""
        events = [ReceiverContactStatusEvent(self.timestamp, self.alice_family, True),
                  ReceiverContactStatusEvent(self.timestamp, self.bob, False)]
        with patch.object(ContactStatusMixin, '_refresh_contact_status_icons', wraps=self.page._refresh_contact_status_icons) as refresh:
            self.page.add_contact_status_events(events)
            refresh.assert_called_once_with()
        self.assertEqual(self.state.contact_online_by_uid, {self.alice_family: True, self.bob: False})
        self.assertEqual(self.state.contact_status_ts_by_uid, {self.alice_family: self.timestamp, self.bob: self.timestamp})
        for row, icon in enumerate((self.page._offline_icon, self.page._online_icon, self.page._offline_icon)):
            self.assertEqual(self.page._conversations.item(row).icon().cacheKey(), icon.cacheKey())
        self.assertEqual(self.page._conversations.currentRow(), 2)

    def test_equal_and_older_observations_cannot_replace_newer_status_in_an_out_of_order_batch(self) -> None:
        """Ordering is maintained per composite UID, including conflicting equal-timestamp replays."""
        newer = self.timestamp + timedelta(seconds=1)
        self.page.add_contact_status_events([
            ReceiverContactStatusEvent(newer, self.alice_work, True),
            ReceiverContactStatusEvent(self.timestamp, self.alice_work, False),
            ReceiverContactStatusEvent(newer, self.alice_work, False),
            ReceiverContactStatusEvent(self.timestamp, self.alice_family, False)])
        self.assertEqual(self.state.contact_online_by_uid, {self.alice_work: True, self.alice_family: False})
        self.assertEqual(self.state.contact_status_ts_by_uid, {self.alice_work: newer, self.alice_family: self.timestamp})
        self.page.add_contact_status_events([ReceiverContactStatusEvent(newer + timedelta(seconds=1), self.alice_work, False)])
        self.assertFalse(self.state.contact_online_by_uid[self.alice_work])
        self.assertEqual(self.page._conversations.item(0).icon().cacheKey(), self.page._offline_icon.cacheKey())

    def test_presence_received_before_contact_snapshot_is_retained_for_later_row_refresh(self) -> None:
        """An absent row does not discard its contact's observation or apply it to another visible contact."""
        self.page._conversations.takeItem(1)
        del self.state.conversations_by_uid[self.alice_family]
        self.page.add_contact_status_events([ReceiverContactStatusEvent(self.timestamp, self.alice_family, True)])
        self.assertEqual(self.page._conversations.item(0).icon().cacheKey(), self.page._offline_icon.cacheKey())
        self.state.conversations_by_uid[self.alice_family] = ConversationDisplay(self.alice_family, 'Alice', 'contact', '', True)
        item = QListWidgetItem('Alice', self.page._conversations)
        item.setData(Qt.ItemDataRole.UserRole, self.alice_family)
        self.page._refresh_contact_status_icons()
        self.assertEqual(item.icon().cacheKey(), self.page._online_icon.cacheKey())
        self.assertEqual(self.state.contact_status_ts_by_uid[self.alice_family], self.timestamp)

    def test_empty_batch_leaves_state_and_icons_untouched(self) -> None:
        """An idle drain does not repaint rows or invent contact state."""
        with patch.object(ContactStatusMixin, '_refresh_contact_status_icons', wraps=self.page._refresh_contact_status_icons) as refresh:
            self.page.add_contact_status_events([])
            refresh.assert_not_called()
        self.assertEqual(self.state.contact_online_by_uid, {})
        self.assertEqual(self.state.contact_status_ts_by_uid, {})


if __name__ == '__main__':
    unittest.main()
