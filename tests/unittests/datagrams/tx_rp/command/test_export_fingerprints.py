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

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, RelayCommand
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from tests.unittests.datagrams.helpers import TIMESTAMP, unchecked


USER_FINGERPRINT    = b'u' * CryptoVarLength.FINGERPRINT
CONTACT_FINGERPRINT = b'c' * CryptoVarLength.FINGERPRINT


class TestDatagramRelayExportFingerprints(unittest.TestCase):
    """Test fingerprint field order, accepted wrappers, and exact validation."""

    def test_raw_fingerprints_have_exact_address_free_wire_format(self) -> None:
        """Keep distinct user and contact fingerprints in their specified order."""
        payload  = USER_FINGERPRINT + CONTACT_FINGERPRINT
        datagram = DatagramRelayExportFingerprints(USER_FINGERPRINT, CONTACT_FINGERPRINT)
        restored = DatagramRelayExportFingerprints.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.EXPORT_FINGERPRINTS + payload)
        self.assertEqual(datagram.user_fingerprint, USER_FINGERPRINT)
        self.assertEqual(datagram.contact_fingerprint, CONTACT_FINGERPRINT)
        self.assertEqual(restored.user_fingerprint, USER_FINGERPRINT)
        self.assertEqual(restored.contact_fingerprint, CONTACT_FINGERPRINT)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_typed_and_zero_fingerprints_are_accepted(self) -> None:
        """Serialize role-specific wrappers and zero fingerprints."""
        typed = DatagramRelayExportFingerprints(FingerprintUser(USER_FINGERPRINT),
                                                FingerprintContact(CONTACT_FINGERPRINT))
        zero  = DatagramRelayExportFingerprints(bytes(CryptoVarLength.FINGERPRINT),
                                                bytes(CryptoVarLength.FINGERPRINT))

        self.assertEqual(typed.user_fingerprint, USER_FINGERPRINT)
        self.assertEqual(typed.contact_fingerprint, CONTACT_FINGERPRINT)
        self.assertEqual(zero.user_fingerprint, bytes(CryptoVarLength.FINGERPRINT))
        self.assertEqual(zero.contact_fingerprint, bytes(CryptoVarLength.FINGERPRINT))

    def test_constructor_rejects_bad_fingerprints_and_timestamp(self) -> None:
        """Delegate raw fingerprint validation and enforce datetime metadata."""
        cases = (
            (unchecked(b''), CONTACT_FINGERPRINT, None, 'fingerprint'),
            (USER_FINGERPRINT, unchecked(b'x' * (CryptoVarLength.FINGERPRINT - 1)), None, 'fingerprint'),
            (unchecked(object()), CONTACT_FINGERPRINT, None, 'fingerprint'),
            (USER_FINGERPRINT, CONTACT_FINGERPRINT, unchecked(0), 'invalid timestamp'),
        )

        for user_fingerprint, contact_fingerprint, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayExportFingerprints(user_fingerprint, contact_fingerprint, timestamp)

    def test_parser_rejects_every_nonexact_payload_length(self) -> None:
        """Require exactly two fixed-length fingerprints without account fields."""
        payload = USER_FINGERPRINT + CONTACT_FINGERPRINT

        for malformed in (b'', payload[:-1], payload + b'x'):
            with self.subTest(length=len(malformed)):
                with self.assertRaisesRegex(ValidationError, 'fingerprint_export'):
                    DatagramRelayExportFingerprints.from_txp_rep_bytes(TIMESTAMP, malformed)
