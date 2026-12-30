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
from typing import cast, Optional as O
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QWidget

from src.common.entities.confirm_code import ConfirmationCode
from src.gui.common.theme.colors import ACCENT, STATUS_ONLINE, TEXT_ERROR, TEXT_NORMAL
from src.gui.common.widgets.confirmation import ConfirmationCodeLabel
from src.gui.relay.main_window.tabs.contact_requests_tab import (
    ACCOUNT_CHUNK_COUNT,
    address_chunks,
    contact_request_key,
    ContactRequestCard,
    ContactRequestDeletePopover,
    ContactRequestListArea,
    EXISTING_CONTACT_NOTICE,
    INCORRECT_ACCOUNT_MARK,
    MANUAL_CONTACT_REQUEST_INSTRUCTIONS,
    ManualContactRequestCard,
    filter_tfc_address,
    partial_address_chunks,
    set_address_chunk_feedback,
    SHARED_CONTACT_IDENTITY_WARNING,
    shift_is_held,
)
from tests.factories import create_contact


class TestContactRequestsTab(unittest.TestCase):
    """Verify request identities, warning controls and manual-entry boundaries."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real card interactions."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Keep all test widgets and distinct account addresses under one owner."""
        self.root = QWidget()
        self.root.resize(1100, 900)
        self.root.show()
        self.alice = create_contact().onion_address
        self.bob = create_contact('Bob').onion_address
        self.local = create_contact('Local').onion_address

    def tearDown(self) -> None:
        """Retire child widgets and any posted deletion events."""
        self.root.close()
        self.root.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def card(self,
             address                 : str,
             *,
             timestamp               : O[datetime]         = None,
             show_copy_button        : bool                = False,
             title_text              : O[str]              = None,
             profile_address         : str                 = '',
             source_address          : str                 = '',
             show_identity_warning   : bool                = False,
             existing_contact_notice : bool                = False,
             confirmation_code       : O[ConfirmationCode] = None,
             ) -> ContactRequestCard:
        """Construct one real card owned by the test surface."""
        card = ContactRequestCard(address, timestamp, show_copy_button, title_text,
                                  profile_address=profile_address, source_address=source_address,
                                  show_identity_warning=show_identity_warning,
                                  existing_contact_notice=existing_contact_notice,
                                  confirmation_code=confirmation_code)
        card.setParent(self.root)
        card.resize(700, 430)
        card.show()
        return card

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_chunks_preserve_order_and_limit_partial_input(self) -> None:
        """Filter address characters and keep eight chunk positions for incomplete input."""
        self.assertEqual(filter_tfc_address(' A-B2\n!9Z '), 'ab2z')
        self.assertEqual(address_chunks('ABC'), ['abc'] + [''] * 7)
        self.assertEqual(partial_address_chunks(self.alice.upper() + 'extra'), address_chunks(self.alice))
        self.assertEqual(len(address_chunks('')), ACCOUNT_CHUNK_COUNT)
        card = self.card(self.bob, timestamp=datetime(2026, 1, 2, 3, 4, 5))
        self.assertEqual(''.join(label.text() for label in card._chunk_labels), self.bob)
        self.assertTrue(any(label.text() == 'Received 2026-01-02 03:04:05' for label in card.findChildren(QLabel)))
        self.assertFalse(card.is_existing_contact_notice)
        manual = self.card(self.alice)
        self.assertTrue(any(label.text() == 'Manual address' for label in manual.findChildren(QLabel)))

    def test_shared_warning_and_existing_notice_identify_different_addresses(self) -> None:
        """Shared sender and existing shared recipient get separate WHOIS controls and explicit warnings."""
        shared = self.card(self.alice, source_address=self.bob, show_identity_warning=True)
        warning = cast(QLabel, shared.findChild(QLabel, 'contactRequestIdentityWarning'))
        self.assertEqual(warning.text(), SHARED_CONTACT_IDENTITY_WARNING)
        self.assertIn('authenticated channel', warning.text())
        existing = self.card(self.alice, source_address=self.bob, existing_contact_notice=True,
                             timestamp=datetime(2026, 1, 2, 3, 4, 5))
        self.assertTrue(existing.is_existing_contact_notice)
        notice = cast(QWidget, existing.findChild(QWidget, 'contactRequestExistingNotice'))
        self.assertEqual(notice.accessibleName(), EXISTING_CONTACT_NOTICE.format(address=self.alice[:5]))
        self.assertEqual(cast(QLabel, existing.findChild(QLabel, 'contactRequestSourceAddress')).text(), self.bob[:5])
        self.assertEqual(cast(QLabel, existing.findChild(QLabel, 'contactRequestExistingAddress')).text(), self.alice[:5])
        self.assertIsNone(existing.findChild(QLabel, 'contactRequestIdentityWarning'))
        existing.set_accent_color('#ff9900')
        whois_button = cast(QPushButton, existing.findChild(QPushButton, 'contactRequestWhoisButton'))
        self.assertIn('#ff9900', whois_button.styleSheet())

    def test_initial_confirmation_code_and_updates_keep_card_selection_and_one_code_block(self) -> None:
        """Refresh delivery feedback without replacing the selected account card or its labels."""
        code  = ConfirmationCode.from_hex('ab')
        card  = self.card(self.alice, confirmation_code=code)
        other = self.card(self.bob, confirmation_code=code)
        label = card._confirmation_code_label
        assert label is not None
        self.assertEqual(label.text(), 'ab')
        card.set_selected(True)
        selected_style = card.styleSheet()
        for raw_code in (b'\x00', b'\xcd', b'\xff'):
            with self.subTest(raw_code=raw_code):
                replacement = ConfirmationCode(raw_code)
                card.set_confirmation_code(replacement)
                self.assertIs(card._confirmation_code_label, label)
                self.assertEqual(label.text(), replacement.hr_code)
                self.assertEqual(card.confirmation_code, replacement)
                self.assertEqual(card.styleSheet(), selected_style)
                self.assertEqual(card.findChildren(ConfirmationCodeLabel), [label])
                captions = [item for item in card.findChildren(QLabel)
                            if item.text() == 'Confirmation code (to Transmitter)']
                self.assertEqual(len(captions), 1)
                self.assertEqual(other.confirmation_code, code)

    def test_late_confirmation_code_adds_the_code_block_to_an_existing_card(self) -> None:
        """Add delivery feedback once when an existing notice first receives a code."""
        card = self.card(self.alice)
        self.assertIsNone(card._confirmation_code_label)
        self.assertIsNone(card.confirmation_code)
        code = ConfirmationCode.from_hex('ab')
        card.set_confirmation_code(code)
        self.assertEqual(card.confirmation_code, code)
        self.assertEqual([label.text() for label in card.findChildren(ConfirmationCodeLabel)], ['ab'])

    def test_confirmation_code_requires_an_existing_card_layout(self) -> None:
        """Report a missing layout without storing feedback that was never displayed."""
        card = self.card(self.alice)
        with patch.object(QWidget, 'layout', return_value=None):
            with self.assertRaisesRegex(RuntimeError, 'has no layout'):
                card.set_confirmation_code(ConfirmationCode.from_hex('ab'))
        self.assertIsNone(card.confirmation_code)
        self.assertIsNone(card._confirmation_code_label)

    def test_external_titles_and_errors_are_literal_text(self) -> None:
        """Render supplied titles, deletion details and validation errors without interpreting markup."""
        card = self.card(self.alice, title_text='<b>Alice</b>')
        title = next(label for label in card.findChildren(QLabel) if label.text() == '<b>Alice</b>')
        self.assertEqual(title.textFormat(), Qt.TextFormat.PlainText)
        popover = ContactRequestDeletePopover(self.root, '<b>Delete?</b>', '<i>Address</i>')
        labels = popover.findChildren(QLabel)
        self.assertTrue(all(label.textFormat() == Qt.TextFormat.PlainText for label in labels))
        manual = ManualContactRequestCard(self.local)
        manual.setParent(self.root)
        manual.set_status('<b>Failure</b>', error=True)
        self.assertEqual(manual._status.text(), '<b>Failure</b>')
        self.assertEqual(manual._status.textFormat(), Qt.TextFormat.PlainText)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_selection_and_background_clicks_emit_only_applicable_actions(self) -> None:
        """Left clicks select ordinary cards; existing-contact notices cannot become selected."""
        area = ContactRequestListArea(self.root)
        area.resize(700, 500)
        area.show()
        background = QSignalSpy(area.background_clicked)
        QTest.mouseClick(area, Qt.MouseButton.LeftButton)
        QTest.mouseClick(area, Qt.MouseButton.RightButton)
        self.assertEqual(background.count(), 1)
        card = self.card(self.alice)
        clicked = QSignalSpy(card.clicked)
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        QTest.mouseClick(card, Qt.MouseButton.RightButton)
        self.assertEqual(clicked.count(), 1)
        card.set_selected(True)
        self.assertIn(ACCENT, card.styleSheet())
        card.set_accent_color('#ff9900')
        self.assertIn('#ff9900', card.styleSheet())
        card.set_selected(False)
        self.assertEqual(card.styleSheet(), '')
        existing = self.card(self.bob, existing_contact_notice=True)
        existing_clicked = QSignalSpy(existing.clicked)
        existing.set_selected(True)
        QTest.mouseClick(existing, Qt.MouseButton.LeftButton)
        self.assertEqual(existing.styleSheet(), '')
        self.assertEqual(existing_clicked.count(), 0)
        with patch.object(QGuiApplication, 'keyboardModifiers', return_value=Qt.KeyboardModifier.ShiftModifier):
            self.assertTrue(shift_is_held())
        with patch.object(QGuiApplication, 'keyboardModifiers', return_value=Qt.KeyboardModifier.NoModifier):
            self.assertFalse(shift_is_held())

    def test_manual_entry_rejects_incomplete_invalid_and_local_addresses(self) -> None:
        """Only a valid nonlocal account becomes ready; validation failures stay visible for correction."""
        manual = ManualContactRequestCard(self.local, 'profile A')
        manual.setParent(self.root)
        manual.show()
        ready = QSignalSpy(manual.address_ready)
        self.assertTrue(manual.is_empty)
        self.assertEqual(manual.address, '')
        self.assertEqual(manual.profile_address, 'profile A')
        self.assertTrue(any(label.text() == MANUAL_CONTACT_REQUEST_INSTRUCTIONS for label in manual.findChildren(QLabel)))
        manual.focus_address_input()
        manual._address_input.setText('abc')
        self.assertFalse(manual.is_empty)
        self.assertEqual(manual._status.text(), '3/56')
        manual._address_input.setText('a' * 56)
        self.assertEqual(ready.count(), 0)
        self.assertTrue(manual._status.text())
        manual._address_input.setText(self.local)
        self.assertEqual(manual._status.text(), 'Can not add own TFC address.')
        self.assertEqual(ready.count(), 0)
        manual._address_input.setText(self.alice)
        self.assertEqual(ready.count(), 1)
        self.assertEqual(ready.at(0), [self.alice])
        self.assertEqual(manual.address, self.alice)
        deleted = QSignalSpy(manual.delete_requested)
        QTest.mouseClick(manual.delete_button, Qt.MouseButton.LeftButton)
        self.assertEqual(deleted.count(), 1)

    def test_delete_confirmation_closes_before_emitting_and_cancel_emits_nothing(self) -> None:
        """Confirmation emits one owner request after closing; Cancel leaves the request untouched."""
        for text, expected in (('Cancel', 0), ('Delete', 1)):
            with self.subTest(action=text):
                popover = ContactRequestDeletePopover(self.root, 'Delete request', 'Remove Alice')
                popover.show()
                requests = QSignalSpy(popover.deletion_confirmed)
                visible_on_request: list[bool] = []
                popover.deletion_confirmed.connect(lambda: visible_on_request.append(popover.isVisible()))
                button = next(button for button in popover.findChildren(QPushButton) if button.text() == text)
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertEqual(requests.count(), expected)
                self.assertFalse(popover.isVisible())
                self.assertEqual(visible_on_request, [False] if expected else [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_identity_and_whois_requests_preserve_full_captured_addresses(self) -> None:
        """Same remote account in two profiles remains distinct; sender WHOIS never uses the shared recipient."""
        self.assertNotEqual(contact_request_key(self.alice, self.local), contact_request_key(self.alice, self.bob))
        self.assertEqual(contact_request_key(' A-B2 ', self.local), (self.local, 'ab2'))
        card = self.card(self.alice, profile_address=self.local, source_address=self.bob,
                         existing_contact_notice=True, show_copy_button=True)
        whois = QSignalSpy(card.whois_requested)
        deleted = QSignalSpy(card.delete_requested)
        sender_button   = cast(QPushButton, card.findChild(QPushButton, 'contactRequestWhoisButton'))
        existing_button = cast(QPushButton, card.findChild(QPushButton, 'contactRequestExistingWhoisButton'))
        QTest.mouseClick(sender_button, Qt.MouseButton.LeftButton)
        QTest.mouseClick(existing_button, Qt.MouseButton.LeftButton)
        self.assertEqual([whois.at(index) for index in range(whois.count())], [[self.bob], [self.alice]])
        self.assertEqual((card.address, card.profile_address, card.source_address), (self.alice, self.local, self.bob))
        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
        self.assertEqual(deleted.count(), 1)
        clipboard = QApplication.clipboard()
        previous = clipboard.text()
        try:
            copy = next(button for button in card.findChildren(QPushButton) if button.text() == 'Copy')
            QTest.mouseClick(copy, Qt.MouseButton.LeftButton)
            self.assertEqual(clipboard.text(), self.alice)
        finally:
            clipboard.setText(previous)

    def test_partial_feedback_marks_mismatch_and_keeps_unentered_characters_neutral(self) -> None:
        """Feedback compares against this card's account and escapes rich-text characters."""
        label = QLabel(self.root)
        set_address_chunk_feedback(label, '<a&', '', False)
        self.assertEqual(label.text(), '&lt;a&amp;')
        set_address_chunk_feedback(label, 'abc', 'az', True)
        self.assertIn(STATUS_ONLINE, label.text())
        self.assertIn(TEXT_ERROR, label.text())
        self.assertIn(TEXT_NORMAL, label.text())
        self.assertIn(INCORRECT_ACCOUNT_MARK + 'b', label.text())
        card = self.card(self.alice)
        card.render_feedback(self.bob)
        self.assertIn(TEXT_ERROR, ''.join(label.text() for label in card._chunk_labels))
        card.render_feedback(self.alice)
        self.assertNotIn(TEXT_ERROR, ''.join(label.text() for label in card._chunk_labels))
