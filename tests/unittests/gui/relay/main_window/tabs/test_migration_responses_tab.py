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

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton
from shiboken6 import isValid

from src.backend.relay.entities import RelayMigrationResponse
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.gui.relay.main_window.tabs.contact_requests_tab import ContactRequestDeletePopover
from src.gui.relay.main_window.tabs.migration_responses_tab import MigrationResponseCard, MigrationResponsesPage
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestMigrationResponsesPage(unittest.TestCase):
    """Protect profile-bound responses, session-only code hiding and confirmed dismissal."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native response-card and anchored confirmation interactions."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a page with distinct receiving profiles and contacts."""
        self.page = MigrationResponsesPage()
        self.page.resize(1000, 700)
        self.page.show()

        self.profile = nick_to_profile_pub_key('Work').onion_address
        self.other   = nick_to_profile_pub_key('Other profile').onion_address
        self.new     = nick_to_profile_pub_key('New Work').onion_address
        self.target  = nick_to_profile_pub_key('Next Work').onion_address
        self.contact = nick_to_contact_pub_key('Alice').onion_address
        self.second  = nick_to_contact_pub_key('Bob').onion_address

        self.timestamp = datetime(2026, 1, 2, 3, 4, 5)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Close confirmations and retire all owned cards and deferred deletions."""
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def notice(self,
               *,
               profile : O[str]              = None,
               contact : O[str]              = None,
               new     : O[str]              = None,
               code    : O[ConfirmationCodeMigration] = None,
               ) -> RelayMigrationResponse:
        """Build a backend response with optional overrides for the identities."""
        return RelayMigrationResponse(self.timestamp,
                                      self.contact if contact is None else contact,
                                      self.new if new is None else new,
                                      self.profile if profile is None else profile,
                                      code)

    def test_cards_render_received_time_full_backend_identity_and_optional_code(self) -> None:
        """Display public account summaries literally and show even a zero-valued code."""
        for code in (None, ConfirmationCodeMigration.from_hex('000'), ConfirmationCodeMigration.from_hex('fff')):
            with self.subTest(code=code):
                response = self.notice(code=code)
                card     = MigrationResponseCard(response)
                card.setParent(self.page)
                card.show()

                self.assertIs(card.response, response)
                labels   = card.findChildren(QLabel)
                received = next(label for label in labels if label.text().startswith('Received'))
                title    = next(label for label in labels if label.text().startswith('Contact'))
                self.assertEqual(received.text(), 'Received 2026-01-02 03:04:05')
                self.assertEqual(title.text(), f'Contact {self.contact[:5]} now uses your new profile U:{self.new[:5]}')
                self.assertEqual(received.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(title.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(card.close_button.toolTip(), 'Close migration response')
                self.assertEqual(card._code_title.text(), 'Confirmation Code')
                self.assertEqual(card._code_value.text(), '' if code is None else code.hr_code)
                self.assertEqual(card._code_title.isHidden(), code is None)
                self.assertEqual(card._code_value.isHidden(), code is None)

    def test_empty_state_and_equal_contacts_remain_isolated_by_receiving_profile(self) -> None:
        """Keep profile-owned cards separate and expose availability only for the active profile."""
        available = QSignalSpy(self.page.responses_available)
        self.assertEqual(self.page._placeholder.text(), 'Migration responses will appear here.')
        self.assertFalse(self.page._placeholder.isHidden())
        first = self.notice()
        other = self.notice(profile=self.other, new=self.target)
        self.assertEqual(self.page.apply_responses([first, other]), [first, other])

        first_card = self.page._cards[(self.profile, self.contact)]
        other_card = self.page._cards[(self.other, self.contact)]
        self.assertIsNot(first_card, other_card)
        self.assertTrue(first_card.isHidden())
        self.assertTrue(other_card.isHidden())
        self.assertEqual(available.at(0), [False])
        for profile, first_visible, other_visible in ((self.profile, True, False),
                                                      (self.other, False, True),
                                                      (self.target, False, False),
                                                      ('', False, False)):
            with self.subTest(profile=profile):
                self.page.set_profile(profile)
                self.assertEqual(not first_card.isHidden(), first_visible)
                self.assertEqual(not other_card.isHidden(), other_visible)
                has_responses = first_visible or other_visible
                self.assertEqual(self.page._placeholder.isHidden(), has_responses)
                self.assertEqual(available.at(available.count() - 1), [has_responses])
                self.assertEqual(self.page._card_layout.stretch(0), 0 if has_responses else 1)
                self.assertEqual(self.page._card_layout.stretch(self.page._card_layout.count() - 1),
                                 1 if has_responses else 0)

    def test_identical_notices_keep_cards_and_report_only_new_responses(self) -> None:
        """Ignore duplicate response values without replacing cards or changing their order."""
        first = self.notice(code=ConfirmationCodeMigration.from_hex('0ab'))
        other = self.notice(contact=self.second)
        self.page.set_profile(self.profile)
        self.assertEqual(self.page.apply_responses([first, first, other, other]), [first, other])
        first_card = self.page._cards[(self.profile, self.contact)]
        other_card = self.page._cards[(self.profile, self.second)]

        repeated = [self.notice(code=ConfirmationCodeMigration.from_hex('0ab')), self.notice(contact=self.second)]
        self.assertEqual(self.page.apply_responses(repeated), [])
        self.assertIs(self.page._cards[(self.profile, self.contact)], first_card)
        self.assertIs(self.page._cards[(self.profile, self.second)], other_card)
        self.assertLess(self.page._card_layout.indexOf(first_card), self.page._card_layout.indexOf(other_card))
        self.assertEqual(self.page.apply_responses([]), [])

    def test_code_hiding_retains_response_confirmation_and_backend_code_for_a_fresh_page(self) -> None:
        """Hide the code for this page without deleting the notice or altering the backend value."""
        identity = (self.profile, self.contact)
        original = self.notice(code=ConfirmationCodeMigration.from_hex('000'))
        self.page.set_profile(self.profile)
        self.page.apply_responses([original, self.notice(profile=self.other)])
        card   = self.page._cards[identity]
        closed = QSignalSpy(self.page.close_requested)
        QTest.mouseClick(card.close_button, Qt.MouseButton.LeftButton)
        hidden = self.notice()

        self.assertEqual(self.page.apply_responses([hidden]), [])
        self.assertIs(self.page._cards[identity], card)
        self.assertIs(card.response, hidden)
        self.assertTrue(card._code_title.isHidden())
        self.assertTrue(card._code_value.isHidden())
        self.assertEqual(card._code_value.text(), '000')
        self.assertFalse(card.isHidden())
        self.assertTrue(card.close_button.isEnabled())
        self.assertTrue(self.page._close_handle.is_open_for(card.close_button))
        self.assertEqual(closed.count(), 0)
        self.assertEqual(original.confirmation_code, ConfirmationCodeMigration.from_hex('000'))
        self.assertEqual(self.page.apply_responses([self.notice()]), [])

        self.page.set_profile(self.other)
        self.page.set_profile(self.profile)
        self.assertIs(self.page._cards[identity], card)
        self.assertTrue(card._code_value.isHidden())
        fresh_page = MigrationResponsesPage()
        fresh_page.setParent(self.page)
        fresh_page.set_profile(self.profile)
        self.assertEqual(fresh_page.apply_responses([original]), [original])
        fresh_card = fresh_page._cards[identity]
        self.assertEqual(fresh_card._code_value.text(), '000')
        self.assertFalse(fresh_card._code_title.isHidden())
        self.assertFalse(fresh_card._code_value.isHidden())

    def test_new_and_updated_codes_replace_the_card_and_report_the_new_notice(self) -> None:
        """Display later delivery codes once without keeping stale code blocks or duplicate cards."""
        identity = (self.profile, self.contact)
        self.page.set_profile(self.profile)
        self.page.apply_responses([self.notice()])
        for code in (ConfirmationCodeMigration.from_hex('000'), ConfirmationCodeMigration.from_hex('fff')):
            with self.subTest(code=code):
                old_card = self.page._cards[identity]
                updated  = self.notice(code=code)
                self.assertEqual(self.page.apply_responses([updated]), [updated])
                replacement = self.page._cards[identity]

                self.assertIsNot(replacement, old_card)
                self.assertIs(replacement.response, updated)
                self.assertEqual(replacement._code_value.text(), code.hr_code)
                self.assertFalse(replacement._code_value.isHidden())
                self.assertFalse(replacement._code_title.isHidden())
                self.assertEqual(len(self.page._cards), 1)
                self.assertEqual(self.page._card_layout.indexOf(old_card), -1)
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
                self.assertFalse(isValid(old_card))

    def test_changed_destination_replaces_card_and_closes_its_confirmation(self) -> None:
        """Retire the old destination and popover even when the new notice has no code."""
        identity = (self.profile, self.contact)
        self.page.set_profile(self.profile)
        self.page.apply_responses([self.notice(code=ConfirmationCodeMigration.from_hex('0ab'))])
        old_card = self.page._cards[identity]
        QTest.mouseClick(old_card.close_button, Qt.MouseButton.LeftButton)
        changed = self.notice(new=self.target)
        self.assertEqual(self.page.apply_responses([changed]), [changed])
        replacement = self.page._cards[identity]

        self.assertIsNot(replacement, old_card)
        self.assertIs(replacement.response, changed)
        self.assertTrue(any(f'U:{self.target[:5]}' in label.text() for label in replacement.findChildren(QLabel)))
        self.assertTrue(replacement._code_value.isHidden())
        self.assertFalse(self.page._close_handle.is_open())
        self.assertEqual(self.page._card_layout.indexOf(old_card), -1)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(isValid(old_card))

    def test_profile_selection_closes_confirmation_without_removing_responses(self) -> None:
        """Close the active popover on same-profile selection and when switching profiles."""
        identity = (self.profile, self.contact)
        self.page.set_profile(self.profile)
        self.page.apply_responses([self.notice(), self.notice(profile=self.other)])
        card = self.page._cards[identity]
        for profile in (self.profile, self.other):
            with self.subTest(profile=profile):
                QTest.mouseClick(card.close_button, Qt.MouseButton.LeftButton)
                self.assertTrue(self.page._close_handle.is_open_for(card.close_button))
                self.page.set_profile(profile)
                self.assertFalse(self.page._close_handle.is_open())
                self.assertIs(self.page._cards[identity], card)
        self.assertTrue(card.isHidden())
        self.assertFalse(self.page._cards[(self.other, self.contact)].isHidden())

    def test_close_controls_emit_captured_full_identity_and_wait_for_backend_removal(self) -> None:
        """Toggle and cancel silently, then emit the receiving profile and contact on confirmation."""
        self.page.apply_responses([self.notice(), self.notice(profile=self.other)])
        closed = QSignalSpy(self.page.close_requested)
        for index, profile in enumerate((self.profile, self.other)):
            with self.subTest(profile=profile):
                self.page.set_profile(profile)
                identity = (profile, self.contact)
                card     = self.page._cards[identity]
                QTest.mouseClick(card.close_button, Qt.MouseButton.LeftButton)
                popover = self.page._close_handle.popover
                assert isinstance(popover, ContactRequestDeletePopover)
                self.assertTrue(any(label.text() == 'Close Migration Response' for label in popover.findChildren(QLabel)))
                QTest.mouseClick(card.close_button, Qt.MouseButton.LeftButton)
                self.assertFalse(self.page._close_handle.is_open())
                self.assertEqual(closed.count(), index)

                for action, expected in (('Cancel', index), ('Delete', index + 1)):
                    QTest.mouseClick(card.close_button, Qt.MouseButton.LeftButton)
                    popover = self.page._close_handle.popover
                    assert popover is not None
                    button = next(button for button in popover.findChildren(QPushButton) if button.text() == action)
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                    self.assertEqual(closed.count(), expected)
                    self.assertFalse(self.page._close_handle.is_open())
                    self.assertIs(self.page._cards[identity], card)
                self.assertEqual(closed.at(index), [profile, self.contact])
                self.page.remove_response(identity)
                self.assertNotIn(identity, self.page._cards)

    def test_response_removal_keeps_other_popovers_and_skips_duplicate_signals(self) -> None:
        """Keep another card's confirmation open and emit no close intent during backend removal."""
        identity = (self.profile, self.contact)
        other_id = (self.profile, self.second)
        self.page.set_profile(self.profile)
        self.page.apply_responses([self.notice(), self.notice(contact=self.second)])
        removed  = self.page._cards[identity]
        retained = self.page._cards[other_id]
        closed   = QSignalSpy(self.page.close_requested)
        QTest.mouseClick(retained.close_button, Qt.MouseButton.LeftButton)
        self.page.remove_response(identity)
        self.assertTrue(self.page._close_handle.is_open_for(retained.close_button))
        self.assertEqual(self.page._card_layout.indexOf(removed), -1)
        self.assertTrue(self.page._placeholder.isHidden())
        available = QSignalSpy(self.page.responses_available)
        self.page.remove_response(identity)
        self.assertEqual(available.count(), 0)

        self.page.remove_response(other_id)
        self.assertFalse(self.page._close_handle.is_open())
        self.assertEqual(self.page._cards, {})
        self.assertFalse(self.page._placeholder.isHidden())
        self.assertEqual(available.at(0), [False])
        self.assertEqual(closed.count(), 0)

    def test_pruning_profiles_removes_only_deleted_profile_responses_and_confirmations(self) -> None:
        """Retain live-profile cards while retiring the selected deleted profile's response."""
        self.page.apply_responses([self.notice(), self.notice(profile=self.other)])
        retained = self.page._cards[(self.profile, self.contact)]
        removed  = self.page._cards[(self.other, self.contact)]
        self.page.set_profile(self.other)
        QTest.mouseClick(removed.close_button, Qt.MouseButton.LeftButton)
        self.page.prune_profiles({self.profile})

        self.assertEqual(set(self.page._cards), {(self.profile, self.contact)})
        self.assertIs(self.page._cards[(self.profile, self.contact)], retained)
        self.assertFalse(self.page._close_handle.is_open())
        self.assertFalse(self.page._placeholder.isHidden())
        self.page.set_profile(self.profile)
        self.assertFalse(retained.isHidden())
        self.page.prune_profiles(set())
        self.assertEqual(self.page._cards, {})
        self.assertFalse(self.page._placeholder.isHidden())

    def test_scroll_and_resize_move_the_confirmation_and_hiding_closes_it(self) -> None:
        """Keep the confirmation anchored during real scroll and resize events, then close on tab exit."""
        self.page.set_profile(self.profile)
        notices = [self.notice(contact=nick_to_contact_pub_key(f'Contact {index}').onion_address,
                               code=ConfirmationCodeMigration.from_hex('0ab')) for index in range(8)]
        self.page.apply_responses(notices)
        self.app.processEvents()
        card = self.page._cards[(self.profile, notices[0].contact_address)]
        QTest.mouseClick(card.close_button, Qt.MouseButton.LeftButton)
        handle = self.page._close_handle
        self.assertTrue(handle.is_open_for(card.close_button))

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
        self.assertTrue(handle.is_open_for(card.close_button))
        self.page.hide()
        self.assertFalse(handle.is_open())


if __name__ == '__main__':
    unittest.main()
