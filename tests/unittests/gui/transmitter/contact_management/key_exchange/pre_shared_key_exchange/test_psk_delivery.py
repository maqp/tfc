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

from unittest.mock import Mock

from src.backend.transmitter.key_exchanges.pre_shared_key import PSKContactAddDisplay, PSKExportDirectoryStatus
from src.common.crypto.password import Password
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_delivery import PSKContactKeyDelivery


class TestPSKContactKeyDelivery(unittest.TestCase):
    """Preserve exact identity, password, destination and backend-confirmed export results."""

    def setUp(self) -> None:
        """Isolate cryptography, files and process queues at the real backend API."""
        self.backend = Mock(spec=TransmitterBackend)
        self.delivery = PSKContactKeyDelivery(self.backend)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_begin_export_passes_exact_contact_password_destination_and_returns_backend_display(self) -> None:
        """File and printed exports keep the bound account rather than using another flow or trimming secret text."""
        for address, nick, directory in (('alice full address', 'Alice', '/fixture/export'),
                                         ('bob full address', 'Bób', None)):
            with self.subTest(address=address, directory=directory):
                display = PSKContactAddDisplay(nick, 'local full address', address, '/fixture/exported.psk', 'PRINTED FIXTURE')
                self.backend.begin_psk_contact_add.return_value = display
                self.backend.begin_psk_contact_add.reset_mock()
                result = self.delivery.begin_contact_add(address, nick, '  fixture password  ', directory)
                self.backend.begin_psk_contact_add.assert_called_once_with(address, nick, '  fixture password  ', directory)
                self.assertIs(result, display)
        self.backend.activate_pending_psk_contact_add.assert_not_called()

    def test_password_and_directory_checks_preserve_exact_backend_results(self) -> None:
        """Password strength and both directory verdicts come from the backend without inference or coercion."""
        password = Password('fixture generated password', 128)
        self.backend.generate_psk_password.return_value = password
        self.assertIs(self.delivery.generate_password(), password)
        self.backend.generate_psk_password.assert_called_once_with()
        for status in (PSKExportDirectoryStatus(True), PSKExportDirectoryStatus(False, 'Fixture write failure')):
            with self.subTest(writable=status.writable):
                self.backend.check_psk_export_directory.return_value = status
                self.backend.check_psk_export_directory.reset_mock()
                self.assertIs(self.delivery.check_export_directory('/fixture/destination'), status)
                self.backend.check_psk_export_directory.assert_called_once_with('/fixture/destination')

    def test_activation_and_cancellation_are_distinct_explicit_backend_operations(self) -> None:
        """Exporting does not implicitly deliver; activation is explicit and cancellation carries its bound account."""
        self.delivery.activate_contact_add()
        self.backend.activate_pending_psk_contact_add.assert_called_once_with()
        self.backend.cancel_pending_psk_contact_add.assert_not_called()
        self.delivery.cancel_contact_add('bob full address')
        self.backend.cancel_pending_psk_contact_add.assert_called_once_with('bob full address')
        self.assertEqual(self.backend.activate_pending_psk_contact_add.call_count, 1)

    def test_backend_error_aborts_workflow_before_activation(self) -> None:
        """The adapter cannot replace a failed export or inaccessible destination with fake success."""
        export_error = OSError('fixture export failed')
        self.backend.begin_psk_contact_add.side_effect = export_error
        with self.assertRaises(OSError) as raised:
            self.delivery.begin_contact_add('alice full address', 'Alice', 'fixture password', '/fixture/export')
        self.assertIs(raised.exception, export_error)
        self.backend.activate_pending_psk_contact_add.assert_not_called()
        check_error = OSError('fixture directory unavailable')
        self.backend.check_psk_export_directory.side_effect = check_error
        with self.assertRaises(OSError) as raised:
            self.delivery.check_export_directory('/fixture/export')
        self.assertIs(raised.exception, check_error)

    def test_separate_delivery_instances_use_only_their_own_backend(self) -> None:
        """A different profile's delivery adapter must not cancel the first backend's pending contact."""
        other_backend = Mock(spec=TransmitterBackend)
        other = PSKContactKeyDelivery(other_backend)
        other.cancel_contact_add('other profile full address')
        other_backend.cancel_pending_psk_contact_add.assert_called_once_with('other profile full address')
        self.backend.cancel_pending_psk_contact_add.assert_not_called()
