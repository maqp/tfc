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

from dataclasses import FrozenInstanceError

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.key_exchanges.fingerprint_display import format_fingerprint
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.statics import KexStatus
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.common.utils.encoding import b10encode
from tests.factories import create_contact


class TestContactDisplay(unittest.TestCase):
    """Test immutable presentation snapshots derived from stored contacts."""

    def test_authenticated_contact_exposes_fingerprints_identity_and_settings(self) -> None:
        """Project every visible field for a public-key contact with established trust."""
        contact = create_contact(kex_status    = KexStatus.PUB_KEY_UNVERIFIED_TOFU,
                                 log_messages  = BoolLogMessages(False),
                                 notifications = BoolShowNotifications(False))

        display = contact_display_from_contact(contact)

        self.assertEqual(display.nick, 'Alice')
        self.assertEqual(display.address, contact.onion_address)
        self.assertEqual(display.kex_status, KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        self.assertEqual(display.trust_level, TrustLevel.TOFU)
        self.assertEqual(display.trust_label, 'TOFU')
        self.assertEqual(display.user_fingerprint, format_fingerprint(contact.tx_fingerprint))
        self.assertEqual(display.contact_fingerprint, format_fingerprint(contact.rx_fingerprint))
        self.assertEqual(display.user_fingerprint_value, int(b10encode(contact.tx_fingerprint)))
        self.assertEqual(display.contact_fingerprint_value, int(b10encode(contact.rx_fingerprint)))
        self.assertTrue(display.fingerprints_visible)
        self.assertFalse(display.log_messages)
        self.assertTrue(display.file_reception)
        self.assertFalse(display.notifications)
        self.assertFalse(display.uses_psk)
        self.assertFalse(display.psk_available)
        self.assertTrue(display.can_be_group_member)

    def test_psk_snapshots_hide_fingerprints_and_report_key_availability(self) -> None:
        """Distinguish an incomplete Receiver PSK from a completed PSK exchange."""
        cases = ((KexStatus.PSK_NO_RX_PSK,                    False, False, TrustLevel.COMPROMISED, 'No Receiver PSK'),
                 (KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP, True,  True,  TrustLevel.LEVEL_3,     'Dead drop'))

        for status, available, eligible, trust_level, trust_label in cases:
            with self.subTest(status=status):
                display = contact_display_from_contact(create_contact('Bob', kex_status=status))
                self.assertTrue(display.uses_psk)
                self.assertEqual(display.psk_available, available)
                self.assertEqual(display.can_be_group_member, eligible)
                self.assertEqual(display.trust_level, trust_level)
                self.assertEqual(display.trust_label, trust_label)
                self.assertFalse(display.fingerprints_visible)
                self.assertEqual(display.user_fingerprint, '')
                self.assertEqual(display.contact_fingerprint, '')
                self.assertEqual(display.user_fingerprint_value, 0)
                self.assertEqual(display.contact_fingerprint_value, 0)

    def test_unstarted_exchange_uses_compromised_fallback_without_psk_state(self) -> None:
        """Represent a status outside the trust mapping without exposing fingerprints."""
        display = contact_display_from_contact(create_contact('Charlie'))

        self.assertEqual(display.trust_level, TrustLevel.COMPROMISED)
        self.assertEqual(display.trust_label, 'None')
        self.assertFalse(display.fingerprints_visible)
        self.assertFalse(display.uses_psk)
        self.assertFalse(display.psk_available)
        self.assertFalse(display.can_be_group_member)

    def test_display_is_frozen_value_data(self) -> None:
        """Prevent a contact snapshot from being mutated after publication."""
        display = contact_display_from_contact(create_contact())

        with self.assertRaises(FrozenInstanceError):
            setattr(display, 'nick', 'Changed')
        self.assertIsInstance(display, ContactDisplay)


if __name__ == '__main__':
    unittest.main()
