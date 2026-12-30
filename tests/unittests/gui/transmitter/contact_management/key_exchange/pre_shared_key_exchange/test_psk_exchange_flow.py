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

from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QDialog, QTextBrowser, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_exchange_flow import PSKExchangeFlow
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_TITLE
from tests.factories import create_contact


class TestPSKExchangeFlow(unittest.TestCase):
    """Bind real setup views to separate flow identities and retain only accepted selections."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for PSK warning/setup widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare distinct account owners and backend boundaries for two flows."""
        self.owner = QWidget()
        self.other_owner = QWidget()
        self.backend = Mock(spec=TransmitterBackend)
        self.other_backend = Mock(spec=TransmitterBackend)
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.flow = PSKExchangeFlow(self.alice.address, self.alice.nick, 'entered Alice name')
        self.other_flow = PSKExchangeFlow(self.bob.address, self.bob.nick, 'entered Bob name')

    def tearDown(self) -> None:
        """Destroy both complete widget graphs without invoking user cancellation."""
        self.owner.deleteLater()
        self.other_owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_placeholder_uses_bound_nickname_or_explicit_unnamed_default(self) -> None:
        """Use saved nicknames for temporary rows and keep the entered nickname in the draft."""
        self.assertEqual(self.flow.placeholder_title, self.alice.nick)
        self.assertEqual(self.other_flow.placeholder_title, self.bob.nick)
        self.assertEqual(self.flow.entered_nick, 'entered Alice name')
        unnamed = PSKExchangeFlow(self.alice.address, '')
        self.assertEqual(unnamed.placeholder_title, ADD_CONTACT_PLACEHOLDER_TITLE)
        self.assertEqual(unnamed.entered_nick, '')
        self.assertEqual(self.flow.address, self.alice.address)

    def test_disclaimer_factory_preserves_owner_and_requested_accent(self) -> None:
        """Separate flows create independent real warning views with the supplied owner and appearance."""
        first = self.flow.create_disclaimer(self.owner, '#123456')
        second = self.other_flow.create_disclaimer(self.other_owner, '#abcdef')
        self.assertIsInstance(first, PSKDisclaimerDialog)
        self.assertIsInstance(second, PSKDisclaimerDialog)
        self.assertIs(first.parentWidget(), self.owner)
        self.assertIs(second.parentWidget(), self.other_owner)
        self.assertIsNot(first, second)
        first_warning = first.findChild(QTextBrowser, 'pskDisclaimerText')
        second_warning = second.findChild(QTextBrowser, 'pskDisclaimerText')
        self.assertIsInstance(first_warning, QTextBrowser)
        self.assertIsInstance(second_warning, QTextBrowser)
        self.assertIn('#123456', first_warning.styleSheet())
        self.assertIn('#abcdef', second_warning.styleSheet())
        self.assertEqual(self.backend.mock_calls, [])
        self.assertEqual(self.other_backend.mock_calls, [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_setup_factory_binds_address_name_owner_and_backend_without_starting_export(self) -> None:
        """Creating Alice's and Bob's forms cannot swap contact identities or invoke another backend on cancellation."""
        first = self.flow.create_setup(self.owner, self.backend)
        second = self.other_flow.create_setup(self.other_owner, self.other_backend)
        self.assertIsInstance(first, PSKKeyExchangeDialog)
        self.assertIsInstance(second, PSKKeyExchangeDialog)
        self.assertIs(first.parentWidget(), self.owner)
        self.assertIs(second.parentWidget(), self.other_owner)
        self.assertEqual(first.windowTitle(), f'PSK - {self.alice.nick}')
        self.assertEqual(second.windowTitle(), f'PSK - {self.bob.nick}')
        self.assertEqual(first.contact_address, self.alice.address)
        self.assertEqual(second.contact_address, self.bob.address)
        self.backend.begin_psk_contact_add.assert_not_called()
        self.other_backend.begin_psk_contact_add.assert_not_called()
        first.reject()
        self.backend.cancel_pending_psk_contact_add.assert_called_once_with(self.alice.address)
        self.other_backend.cancel_pending_psk_contact_add.assert_not_called()
        second.reject()
        self.other_backend.cancel_pending_psk_contact_add.assert_called_once_with(self.bob.address)

    def test_finished_selection_follows_only_the_supplied_accepted_dialog(self) -> None:
        """A canceled result cannot select a contact; an accepted result reads its own dialog rather than a retained flow draft."""
        dialog = self.other_flow.create_setup(self.other_owner, self.other_backend)
        self.assertEqual(self.flow.selected_address_after_finish(dialog), '')
        dialog.setResult(QDialog.DialogCode.Accepted)
        self.assertEqual(self.flow.selected_address_after_finish(dialog), self.bob.address)
        self.assertNotEqual(self.flow.selected_address_after_finish(dialog), self.alice.address)
        dialog.setResult(QDialog.DialogCode.Rejected)
        self.assertEqual(self.flow.selected_address_after_finish(dialog), '')
        self.backend.begin_psk_contact_add.assert_not_called()
        self.other_backend.begin_psk_contact_add.assert_not_called()
