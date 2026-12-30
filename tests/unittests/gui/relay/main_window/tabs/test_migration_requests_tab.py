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
from typing import cast, ClassVar, Optional as O

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton
from shiboken6 import isValid

from src.backend.relay.entities import RelayMigrationRequest, RelayPartialTFCAddress
from src.common.entities.confirm_code import ConfirmationCode
from src.gui.common.theme.colors import STATUS_ONLINE
from src.gui.common.widgets.confirmation import ConfirmationCodeLabel
from src.gui.relay.main_window.tabs.contact_requests_tab import ContactRequestDeletePopover, ContactRequestListArea
from src.gui.relay.main_window.tabs.migration_requests_tab import MigrationRequestsPage
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestMigrationRequestsPage(unittest.TestCase):
    """Protect profile attribution, live feedback and backend-confirmed request dismissal."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native card, scrolling and confirmation interactions."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a page with distinct profile and contact addresses."""
        self.page = MigrationRequestsPage(show_copy_button=True)
        self.page.resize(1000, 700)
        self.page.show()

        self.profile = nick_to_profile_pub_key('Work').onion_address
        self.other   = nick_to_profile_pub_key('Other profile').onion_address
        self.old     = nick_to_contact_pub_key('Alice').onion_address
        self.new     = nick_to_contact_pub_key('Alice migrated').onion_address
        self.second  = nick_to_contact_pub_key('Bob').onion_address
        self.target  = nick_to_contact_pub_key('Bob migrated').onion_address

        self.timestamp = datetime(2026, 1, 2, 3, 4, 5)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Close confirmations and retire all owned cards, popovers and deferred deletions."""
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def notice(self,
               *,
               profile : O[str]              = None,
               old     : O[str]              = None,
               new     : O[str]              = None,
               code    : O[ConfirmationCode] = None,
               ) -> RelayMigrationRequest:
        """Build a backend notice with optional overrides for the identities."""
        return RelayMigrationRequest(self.timestamp,
                                     self.old if old is None else old,
                                     self.new if new is None else new,
                                     self.profile if profile is None else profile,
                                     code)

    def test_empty_state_and_requests_remain_scoped_to_the_selected_profile(self) -> None:
        """Keep equal sender accounts separate and hide notices until their profile is selected."""
        available = QSignalSpy(self.page.requests_available)
        self.assertEqual(self.page._placeholder.text(), 'Migration requests will appear here.')
        self.assertFalse(self.page._placeholder.isHidden())
        self.assertEqual(self.page._cards, {})

        self.page.apply_requests([self.notice(), self.notice(profile=self.other, new=self.target)])
        work_card  = self.page._cards[(self.profile, self.old)]
        other_card = self.page._cards[(self.other, self.old)]
        self.assertIsNot(work_card, other_card)
        self.assertTrue(work_card.isHidden())
        self.assertTrue(other_card.isHidden())
        self.assertEqual(available.at(0), [False])

        for profile, work_visible, other_visible in ((self.profile, True, False),
                                                     (self.other, False, True),
                                                     (self.target, False, False),
                                                     ('', False, False)):
            with self.subTest(profile=profile):
                self.page.set_profile(profile)
                self.assertEqual(not work_card.isHidden(), work_visible)
                self.assertEqual(not other_card.isHidden(), other_visible)
                has_requests = work_visible or other_visible
                self.assertEqual(self.page._placeholder.isHidden(), has_requests)
                self.assertEqual(available.at(available.count() - 1), [has_requests])
                self.assertEqual(self.page._card_layout.stretch(0), 0 if has_requests else 1)
                self.assertEqual(self.page._card_layout.stretch(self.page._card_layout.count() - 1),
                                 1 if has_requests else 0)

    def test_cards_show_received_time_sender_destination_and_configured_copy_control(self) -> None:
        """Present backend identities and initial delivery codes without losing full addresses."""
        code = ConfirmationCode(b'\xab')
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice(code=code)])
        card = self.page._cards[(self.profile, self.old)]

        self.assertEqual(card.address, self.new)
        self.assertEqual(card.profile_address, self.profile)
        self.assertEqual(''.join(label.text() for label in card._chunk_labels), self.new)
        title = next(label for label in card.findChildren(QLabel) if 'is migrating' in label.text())
        self.assertEqual(title.text(), f'Received 2026-01-02 03:04:05\n'
                                      f'Contact {self.old[:5]} is migrating their TFC address. New address is:')
        self.assertEqual(title.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(card.delete_button.toolTip(), 'Close migration request')
        self.assertEqual([label.text() for label in card.findChildren(ConfirmationCodeLabel)], ['ab'])
        copy_button = card.findChild(QPushButton, 'contactRequestCopyButton')
        self.assertIsNotNone(copy_button)

        default_page = MigrationRequestsPage()
        default_page.setParent(self.page)
        default_page.apply_requests([self.notice()])
        default_card = default_page._cards[(self.profile, self.old)]
        self.assertIsNone(default_card.findChild(QPushButton, 'contactRequestCopyButton'))

    def test_repeated_notice_updates_code_in_place_and_keeps_selection_and_feedback(self) -> None:
        """Refresh a delivery code without replacing the card or erasing it on a code-free repeat."""
        identity = (self.profile, self.old)
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice()])
        card = self.page._cards[identity]
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, self.new[:7], self.profile)])
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        feedback       = card._chunk_labels[0].text()
        selected_style = card.styleSheet()

        for code in (ConfirmationCode(b'\x00'), None, ConfirmationCode(b'\xff')):
            with self.subTest(code=code):
                self.page.apply_requests([self.notice(code=code)])
                self.assertIs(self.page._cards[identity], card)
                self.assertEqual(self.page._selected_request, identity)
                self.assertEqual(card.styleSheet(), selected_style)
                self.assertEqual(card._chunk_labels[0].text(), feedback)
                expected = '00' if code is None else code.hr_code
                self.assertEqual([label.text() for label in card.findChildren(ConfirmationCodeLabel)], [expected])

    def test_changed_destination_replaces_the_card_and_closes_its_selection_and_popover(self) -> None:
        """Replace stale destination text rather than retaining an earlier migration's UI state."""
        identity = (self.profile, self.old)
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice()])
        old_card = self.page._cards[identity]
        QTest.mouseClick(old_card, Qt.MouseButton.LeftButton)
        QTest.mouseClick(old_card.delete_button, Qt.MouseButton.LeftButton)
        self.assertTrue(self.page._delete_handle.is_open_for(old_card.delete_button))

        self.page.apply_requests([self.notice(new=self.target)])
        replacement = self.page._cards[identity]
        self.assertIsNot(replacement, old_card)
        self.assertEqual(replacement.address, self.target)
        self.assertEqual(self.page._card_layout.indexOf(old_card), -1)
        self.assertIsNone(self.page._selected_request)
        self.assertFalse(self.page._delete_handle.is_open())
        self.assertEqual(replacement.styleSheet(), '')
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(isValid(old_card))

    def test_typing_feedback_is_cached_by_profile_and_only_rendered_on_the_selected_card(self) -> None:
        """Preserve each profile's input without coloring unselected or foreign-profile cards."""
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice(), self.notice(old=self.second, new=self.target),
                                  self.notice(profile=self.other, new=self.target)])
        first  = self.page._cards[(self.profile, self.old)]
        second = self.page._cards[(self.profile, self.second)]
        other  = self.page._cards[(self.other, self.old)]
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, self.new[:7], self.profile),
                                       RelayPartialTFCAddress(self.timestamp, self.target[:7], self.other)])
        self.assertEqual(''.join(label.text() for label in first._chunk_labels), self.new)

        self.page.select_request((self.profile, self.old))
        self.assertIn(STATUS_ONLINE, first._chunk_labels[0].text())
        self.assertEqual(''.join(label.text() for label in second._chunk_labels), self.target)
        self.assertEqual(''.join(label.text() for label in other._chunk_labels), self.target)
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, self.new[:14], self.profile)])
        self.assertIn(STATUS_ONLINE, first._chunk_labels[1].text())
        selected_feedback = first._chunk_labels[0].text()
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, self.target[:14], self.other)])
        self.assertEqual(first._chunk_labels[0].text(), selected_feedback)

        self.page.set_profile(self.other)
        self.assertEqual(''.join(label.text() for label in first._chunk_labels), self.new)
        self.page.select_request((self.other, self.old))
        self.assertIn(STATUS_ONLINE, other._chunk_labels[1].text())
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, '', self.other)])
        self.assertEqual(''.join(label.text() for label in other._chunk_labels), self.target)

    def test_selection_switches_cards_and_background_click_clears_feedback(self) -> None:
        """Move the outline to the clicked card and restore neutral text on background clicks."""
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice(), self.notice(old=self.second, new=self.target)])
        first  = self.page._cards[(self.profile, self.old)]
        second = self.page._cards[(self.profile, self.second)]
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, self.new[:7], self.profile)])
        QTest.mouseClick(first, Qt.MouseButton.LeftButton)
        QTest.mouseClick(second, Qt.MouseButton.LeftButton)
        self.assertEqual(self.page._selected_request, (self.profile, self.second))
        self.assertEqual(first.styleSheet(), '')
        self.assertEqual(''.join(label.text() for label in first._chunk_labels), self.new)
        self.assertNotEqual(second.styleSheet(), '')

        container = self.page._scroll.widget()
        if not isinstance(container, ContactRequestListArea):
            self.fail('Expected a contact request list area')
        QTest.mouseClick(container, Qt.MouseButton.LeftButton, pos=QPoint(2, 2))
        self.assertIsNone(self.page._selected_request)
        self.assertEqual(second.styleSheet(), '')
        self.assertEqual(''.join(label.text() for label in second._chunk_labels), self.target)
        self.page.clear_selection()
        self.assertIsNone(self.page._selected_request)

    def test_missing_and_foreign_profile_selection_leave_the_current_card_selected(self) -> None:
        """Ignore stale click identities and cards owned by another profile."""
        identity = (self.profile, self.old)
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice(), self.notice(profile=self.other)])
        self.page.select_request(identity)
        for invalid in ((self.profile, self.second), (self.other, self.old)):
            with self.subTest(identity=invalid):
                self.page.select_request(invalid)
                self.assertEqual(self.page._selected_request, identity)
                self.assertNotEqual(self.page._cards[identity].styleSheet(), '')
                self.assertEqual(self.page._cards[(self.other, self.old)].styleSheet(), '')

    def test_reselecting_current_profile_preserves_selection_but_changing_profile_clears_it(self) -> None:
        """Close confirmations on every profile selection while retaining same-profile feedback."""
        identity = (self.profile, self.old)
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice()])
        card = self.page._cards[identity]
        self.page.select_request(identity)
        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
        self.page.set_profile(self.profile)
        self.assertFalse(self.page._delete_handle.is_open())
        self.assertEqual(self.page._selected_request, identity)
        self.assertNotEqual(card.styleSheet(), '')

        self.page.set_profile(self.other)
        self.assertIsNone(self.page._selected_request)
        self.assertEqual(card.styleSheet(), '')
        self.assertTrue(card.isHidden())

    def test_confirm_close_emits_full_identity_and_keeps_card_until_backend_removal(self) -> None:
        """Toggle and cancel silently; confirmed closing emits one profile/sender pair."""
        identity = (self.profile, self.old)
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice()])
        card   = self.page._cards[identity]
        closed = QSignalSpy(self.page.close_requested)

        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
        popover = self.page._delete_handle.popover
        assert isinstance(popover, ContactRequestDeletePopover)
        self.assertTrue(any(label.text() == 'Close Migration Request' for label in popover.findChildren(QLabel)))
        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
        self.assertFalse(self.page._delete_handle.is_open())
        self.assertEqual(closed.count(), 0)

        for action, expected_count in (('Cancel', 0), ('Delete', 1)):
            with self.subTest(action=action):
                QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
                popover = self.page._delete_handle.popover
                assert popover is not None
                button = next(button for button in popover.findChildren(QPushButton) if button.text() == action)
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertEqual(closed.count(), expected_count)
                self.assertFalse(self.page._delete_handle.is_open())
                self.assertIs(self.page._cards[identity], card)
        self.assertEqual(closed.at(0), [self.profile, self.old])
        self.page.remove_request(identity)
        self.assertNotIn(identity, self.page._cards)

    def test_removal_clears_selection_and_repeated_removal_emits_no_signal(self) -> None:
        """Retire a selected card without touching another request or emitting a close intent."""
        identity = (self.profile, self.old)
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice(), self.notice(old=self.second, new=self.target)])
        card   = self.page._cards[identity]
        closed = QSignalSpy(self.page.close_requested)
        self.page.select_request(identity)
        self.page.remove_request(identity)
        self.assertIsNone(self.page._selected_request)
        self.assertEqual(self.page._card_layout.indexOf(card), -1)
        self.assertIn((self.profile, self.second), self.page._cards)
        self.assertTrue(self.page._placeholder.isHidden())
        available = QSignalSpy(self.page.requests_available)
        self.page.remove_request(identity)
        self.assertEqual(available.count(), 0)
        self.assertEqual(closed.count(), 0)

    def test_pruning_profiles_removes_their_cards_feedback_and_open_confirmation(self) -> None:
        """Discard deleted-profile notices and typing caches while retaining surviving profiles."""
        self.page.apply_requests([self.notice(), self.notice(profile=self.other, new=self.target)])
        self.page.apply_address_input([RelayPartialTFCAddress(self.timestamp, self.new[:7], self.profile),
                                       RelayPartialTFCAddress(self.timestamp, self.target[:7], self.other)])
        self.page.set_profile(self.other)
        self.page.select_request((self.other, self.old))
        removed = self.page._cards[(self.other, self.old)]
        QTest.mouseClick(removed.delete_button, Qt.MouseButton.LeftButton)
        self.page.prune_profiles({self.profile})

        self.assertEqual(set(self.page._cards), {(self.profile, self.old)})
        self.assertEqual(self.page._partial_address_by_profile, {self.profile: self.new[:7]})
        self.assertIsNone(self.page._selected_request)
        self.assertFalse(self.page._delete_handle.is_open())
        self.assertFalse(self.page._placeholder.isHidden())
        self.page.set_profile(self.profile)
        self.page.select_request((self.profile, self.old))
        self.assertIn(STATUS_ONLINE, self.page._cards[(self.profile, self.old)]._chunk_labels[0].text())
        self.page.prune_profiles(set())
        self.assertEqual(self.page._cards, {})
        self.assertEqual(self.page._partial_address_by_profile, {})
        self.assertFalse(self.page._placeholder.isHidden())

    def test_accent_updates_existing_hidden_and_future_cards(self) -> None:
        """Use the latest Relay accent for selected cards across profile switches and new notices."""
        self.page.set_profile(self.profile)
        self.page.apply_requests([self.notice(), self.notice(profile=self.other)])
        self.page.select_request((self.profile, self.old))
        self.page.set_accent_color('#ff9900')
        self.assertIn('#ff9900', self.page._cards[(self.profile, self.old)].styleSheet())
        self.page.set_profile(self.other)
        self.page.select_request((self.other, self.old))
        self.assertIn('#ff9900', self.page._cards[(self.other, self.old)].styleSheet())
        self.page.apply_requests([self.notice(profile=self.other, old=self.second, new=self.target)])
        self.page.select_request((self.other, self.second))
        self.assertIn('#ff9900', self.page._cards[(self.other, self.second)].styleSheet())

    def test_scroll_and_resize_reposition_confirmation_and_hiding_closes_it(self) -> None:
        """Keep the close popover anchored during real layout events and retire it when leaving the tab."""
        self.page.set_profile(self.profile)
        notices = [self.notice(old=nick_to_contact_pub_key(f'Contact {index}').onion_address) for index in range(8)]
        self.page.apply_requests(notices)
        self.app.processEvents()
        card = self.page._cards[(self.profile, notices[0].existing_address)]
        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
        handle = self.page._delete_handle
        self.assertTrue(handle.is_open_for(card.delete_button))

        scrollbar = self.page._scroll.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 0)
        popover = handle.popover
        assert popover is not None
        before_scroll = popover.pos()
        scrollbar.setValue(10)
        self.app.processEvents()
        self.assertNotEqual(popover.pos(), before_scroll)

        before_resize = popover.pos()
        self.page.resize(900, 650)
        self.app.processEvents()
        self.assertNotEqual(popover.pos(), before_resize)
        self.assertTrue(handle.is_open_for(card.delete_button))
        self.page.hide()
        self.assertFalse(handle.is_open())


if __name__ == '__main__':
    unittest.main()
