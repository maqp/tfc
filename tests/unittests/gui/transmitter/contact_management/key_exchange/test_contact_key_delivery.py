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
from unittest.mock import Mock, patch

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.contact_key_delivery import ContactKeyDelivery


class TestContactKeyDelivery(unittest.TestCase):
    """Keep exchange types and backend-confirmed trust/confirmation results distinct."""

    def setUp(self) -> None:
        """Isolate process queues and key persistence at the backend API."""
        self.backend = Mock(spec=TransmitterBackend)
        self.delivery = ContactKeyDelivery(self.backend)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_queue_retains_exact_trust_level_and_backend_status(self) -> None:
        """Delivery cannot silently substitute a different verification level or manufacture its status."""
        level = TrustLevel(3)
        self.backend.queue_mlkem1024x448_contact_data.return_value = 'fixture delivery status'
        self.assertEqual(self.delivery.queue_mlkem1024x448_contact_data(level), 'fixture delivery status')
        self.backend.queue_mlkem1024x448_contact_data.assert_called_once_with(level)
        self.assertIs(self.backend.queue_mlkem1024x448_contact_data.call_args.args[0], level)

    def test_resends_call_only_the_matching_exchange_operation_once(self) -> None:
        """PSK and public-key resends must not invoke each other's backend method."""
        self.delivery.resend_psk_contact_data()
        self.backend.resend_psk_contact_data.assert_called_once_with()
        self.backend.resend_mlkem1024x448_contact_data.assert_not_called()
        self.delivery.resend_mlkem1024x448_contact_data()
        self.backend.resend_mlkem1024x448_contact_data.assert_called_once_with()
        self.assertEqual(self.backend.resend_psk_contact_data.call_count, 1)

    def test_confirmation_retains_code_and_backend_verdict_and_rejects_validation_errors(self) -> None:
        """Each exchange passes exact confirmation text and cannot turn a backend rejection into success."""
        for complete, backend_complete, other in (
                (self.delivery.complete_psk_contact_add, self.backend.complete_psk_contact_add,
                 self.backend.complete_mlkem1024x448_contact_add),
                (self.delivery.complete_mlkem1024x448_contact_add, self.backend.complete_mlkem1024x448_contact_add,
                 self.backend.complete_psk_contact_add)):
            for verdict in (True, False, ValueError('fixture invalid code')):
                with self.subTest(operation=backend_complete, verdict=verdict):
                    self.backend.reset_mock(side_effect=True)
                    if isinstance(verdict, ValueError):
                        backend_complete.side_effect = verdict
                    else:
                        backend_complete.return_value = verdict
                    self.assertIs(complete('  fixture code  '), verdict if isinstance(verdict, bool) else False)
                    backend_complete.assert_called_once_with('  fixture code  ')
                    other.assert_not_called()

    def test_transport_errors_are_raised_and_adapters_keep_their_own_backends(self) -> None:
        """Only invalid-code ValueError is translated; transport failure cannot masquerade as a Receiver verdict."""
        other_backend = Mock(spec=TransmitterBackend)
        other = ContactKeyDelivery(other_backend)
        other.resend_psk_contact_data()
        other_backend.resend_psk_contact_data.assert_called_once_with()
        self.backend.resend_psk_contact_data.assert_not_called()
        for complete, backend_complete in ((self.delivery.complete_psk_contact_add, self.backend.complete_psk_contact_add),
                                            (self.delivery.complete_mlkem1024x448_contact_add, self.backend.complete_mlkem1024x448_contact_add)):
            backend_complete.side_effect = OSError('fixture transport failed')
            with self.assertRaisesRegex(OSError, 'fixture transport failed'):
                complete('fixture code')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Delivery feedback                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_delivery_feedback_uses_current_time_and_receiver_destination(self) -> None:
        """The shared feedback reports its actual destination without borrowing an exchange identity."""
        with patch('src.gui.transmitter.contact_management.key_exchange.contact_key_delivery.datetime') as clock:
            clock.now.return_value = datetime(2026, 1, 2, 3, 4, 5)
            self.assertEqual(self.delivery.contact_data_sent_status(), '03:04:05 - Contact data sent to Receiver')
