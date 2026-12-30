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

import hashlib

from datetime import timedelta

from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.exceptions import ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DatagramHeader, DatagramTypeHR
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from tests.unittests.datagrams.helpers import TIMESTAMP, unchecked
from tests.utils import TFCTestCase


LOCAL_KEY_BYTES = b'k' * CompoundFieldLength.LOCAL_KEY_CT


class TestDatagramReceiverLocalKey(TFCTestCase):
    """Test local-key framing, duplicate detection, and exact validation."""

    def test_properties_hash_and_exact_transport_formats(self) -> None:
        """Preserve ciphertext and hash only the encrypted local-key payload."""
        ciphertext = LocalKeySetCT(LOCAL_KEY_BYTES)
        datagram   = DatagramReceiverLocalKey(ciphertext, TIMESTAMP)
        expected_hash = hashlib.blake2b(LOCAL_KEY_BYTES, digest_size=CryptoVarLength.BLAKE2_DIGEST).digest()

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.LOCAL_KEY)
        self.assertIs(datagram.local_key_ct,      ciphertext)
        self.assertIs(datagram.ts,                TIMESTAMP)
        self.assertEqual(datagram.datagram_hash, expected_hash)
        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.LOCAL_KEY + LOCAL_KEY_BYTES)
        self.assertEqual(datagram.to_rep_rxp_bytes(), DatagramHeader.LOCAL_KEY + LOCAL_KEY_BYTES)

    def test_hash_ignores_timestamp_and_changes_with_ciphertext(self) -> None:
        """Identify duplicate key datagrams independently of their receive time."""
        same_payload = DatagramReceiverLocalKey(LocalKeySetCT(LOCAL_KEY_BYTES), TIMESTAMP + timedelta(seconds=1))
        other_payload = DatagramReceiverLocalKey(LocalKeySetCT(b'x' + LOCAL_KEY_BYTES[1:]), TIMESTAMP)
        original = DatagramReceiverLocalKey(LocalKeySetCT(LOCAL_KEY_BYTES), TIMESTAMP)

        self.assertEqual(same_payload.datagram_hash, original.datagram_hash)
        self.assertNotEqual(other_payload.datagram_hash, original.datagram_hash)

    def test_relay_preserves_transmitter_datagram_bytes(self) -> None:
        """Forward the exact Local Key datagram that can also bypass Relay."""
        source_datagram = DatagramReceiverLocalKey(LocalKeySetCT(LOCAL_KEY_BYTES))
        source_bytes    = source_datagram.to_txp_rep_bytes()

        relayed_datagram = DatagramReceiverLocalKey.from_txp_rep_bytes(
            TIMESTAMP, source_bytes[len(DatagramHeader.LOCAL_KEY):])

        self.assertEqual(relayed_datagram.to_rep_rxp_bytes(), source_bytes)

    def test_each_parser_reconstructs_the_typed_ciphertext(self) -> None:
        """Parse the exact stripped local-key payload in both local directions."""
        restored_cases = (
            ('transmitter-to-relay',
             DatagramReceiverLocalKey.from_txp_rep_bytes(TIMESTAMP, LOCAL_KEY_BYTES)),
            ('relay-to-receiver',
             DatagramReceiverLocalKey.from_rep_rxp_bytes(TIMESTAMP, LOCAL_KEY_BYTES)),
        )

        for direction, restored in restored_cases:
            with self.subTest(direction=direction):
                self.assertIs(type(restored.local_key_ct), LocalKeySetCT)
                self.assertEqual(restored.local_key_ct.ct_bytes, LOCAL_KEY_BYTES)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_invalid_ciphertext_contents(self) -> None:
        """Validate the bytes exposed by the typed ciphertext wrapper."""
        invalid_values = (b'', LOCAL_KEY_BYTES[:-1], LOCAL_KEY_BYTES + b'x', unchecked('not bytes'))

        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValidationError):
                    DatagramReceiverLocalKey(LocalKeySetCT(invalid_value))

    def test_parsers_reject_every_nonexact_payload_length(self) -> None:
        """Reject empty, truncated, and extended local-key ciphertexts."""
        for payload in (b'', LOCAL_KEY_BYTES[:-1], LOCAL_KEY_BYTES + b'x'):
            with self.subTest(direction='transmitter-to-relay', length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramReceiverLocalKey.from_txp_rep_bytes(TIMESTAMP, payload)
            with self.subTest(direction='relay-to-receiver', length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramReceiverLocalKey.from_rep_rxp_bytes(TIMESTAMP, payload)

    def test_receiver_serialization_omits_the_receive_timestamp(self) -> None:
        """Keep local receipt metadata out of hardware-bypass-compatible key bytes."""
        datagram = DatagramReceiverLocalKey(LocalKeySetCT(LOCAL_KEY_BYTES))

        self.assertEqual(datagram.to_rep_rxp_bytes(), DatagramHeader.LOCAL_KEY + LOCAL_KEY_BYTES)
        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         DatagramReceiverLocalKey(LocalKeySetCT(LOCAL_KEY_BYTES), TIMESTAMP).to_rep_rxp_bytes())
