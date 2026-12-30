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

import base64
import unittest

from unittest.mock import patch

from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import DatagramHeader
from src.datagrams.tx_rp.contact_card import CONTACT_CARD_SERVER_B85_LENGTH, DatagramRelayContactCard, MAX_CONTACT_CARD_RECIPIENTS
from tests.unittests.datagrams.helpers import ALICE, BOB, contact, TIMESTAMP, unchecked, WORK


class TestDatagramRelayContactCard(unittest.TestCase):
    """Test scoped multicast cards, recipient fan-out, and server representation."""

    def test_profiled_multicast_has_exact_format_and_recipient_specific_results(self) -> None:
        """Retain all recipients while selecting each delivery target in order."""
        charlie    = contact('Charlie')
        recipients = (BOB, charlie)
        payload = (WORK.public_bytes_raw
                   + ALICE.serialize() + BOB.serialize() + charlie.serialize())
        datagram = DatagramRelayContactCard(ALICE, recipients, profile_pub_key=WORK)

        restored = DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.CONTACT_CARD) + payload)
        self.assertIs(datagram.shared_pub_key, ALICE)
        self.assertEqual(datagram.recipient_pub_keys, recipients)
        self.assertEqual([item.pub_key_contact                    for item in restored], [BOB, charlie])
        self.assertTrue(all(item.shared_pub_key == ALICE          for item in restored))
        self.assertTrue(all(item.recipient_pub_keys == recipients for item in restored))
        self.assertTrue(all(item.profile_pub_key == WORK          for item in restored))
        self.assertTrue(all(item.ts is TIMESTAMP                  for item in restored))

    def test_list_input_is_snapshotted(self) -> None:
        """Copy the caller's recipient list into the profile-owned datagram."""
        recipients = [BOB]
        datagram   = DatagramRelayContactCard(ALICE, recipients, profile_pub_key=WORK)
        payload    = WORK.public_bytes_raw + ALICE.serialize() + BOB.serialize()

        recipients.append(contact('Charlie'))
        restored = DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.recipient_pub_keys, (BOB,))
        self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.CONTACT_CARD) + payload)
        self.assertEqual(len(restored), 1)
        self.assertEqual(restored[0].profile_pub_key, WORK)

    def test_constructor_rejects_invalid_multicast_state(self) -> None:
        """Validate shared contact, recipient collection, uniqueness, selection, and metadata."""
        charlie = contact('Charlie')
        cases = (
            (unchecked(WORK), (),                          None,            None,         None,             'invalid shared contact'),
            (ALICE,            unchecked(b'not sequence'), None,            None,         None,             'must be a sequence'),
            (ALICE,            unchecked((WORK,)),         None,            None,         None,             'invalid recipient'),
            (ALICE,            (BOB, BOB),                 None,            None,         None,             'duplicate recipients'),
            (ALICE,            (ALICE,),                   None,            None,         None,             'shared contact as a recipient'),
            (ALICE,            (BOB,),                     unchecked(WORK), None,         None,             'invalid selected recipient'),
            (ALICE,            (BOB,),                     charlie,         None,         None,             'absent from the recipient list'),
            (ALICE,            (BOB,),                     None,            unchecked(0), None,             'invalid timestamp'),
            (ALICE,            (BOB,),                     None,            None,         unchecked(ALICE), 'invalid OnionPublicKeyProfile'),
            (ALICE,            (BOB,),                     None,            None,         None,             'requires profile ownership'),
        )

        for shared, recipients, selected, timestamp, profile, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayContactCard(shared, recipients, selected, timestamp, profile)

    def test_constructor_rejects_excessive_recipient_count(self) -> None:
        """Apply the multicast bound before duplicate validation."""
        with self.assertRaisesRegex(ValidationError, 'recipient count exceeded'):
            DatagramRelayContactCard(ALICE, (BOB,) * (MAX_CONTACT_CARD_RECIPIENTS + 1))

    def test_empty_card_requires_recipients_and_selected_recipient_for_output(self) -> None:
        """Allow construction without recipients while rejecting both outbound forms."""
        datagram = DatagramRelayContactCard(ALICE)

        self.assertEqual(datagram.recipient_pub_keys, ())
        with self.assertRaisesRegex(ValidationError, 'had no recipients'):
            datagram.to_txp_rep_bytes()
        with self.assertRaisesRegex(ValidationError, 'no selected recipient'):
            datagram.to_server_b85()
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'recipient is missing'):
                _ = datagram.pub_key_contact

    def test_transmitter_output_rejects_missing_profile_after_construction(self) -> None:
        """Keep the serializer guard if a previously valid card loses its profile."""
        datagram = DatagramRelayContactCard(ALICE, (BOB,), profile_pub_key=WORK)

        with patch.dict(vars(datagram), {'_DatagramRelayContactCard__profile_id': None}):
            with self.assertRaisesRegex(ValidationError, 'requires profile ownership'):
                datagram.to_txp_rep_bytes()

    def test_server_form_omits_recipients_and_profile_scope(self) -> None:
        """Carry only the shared account after the server header."""
        datagram = DatagramRelayContactCard(ALICE, (BOB,), BOB, TIMESTAMP, WORK)
        encoded  = base64.b85encode(ALICE.serialize())
        restored = DatagramRelayContactCard.from_server_b85(TIMESTAMP, encoded)

        self.assertEqual(datagram.to_server_b85(), bytes(DatagramHeader.CONTACT_CARD) + encoded)
        self.assertEqual(restored.shared_pub_key, ALICE)
        self.assertEqual(restored.recipient_pub_keys, ())
        self.assertIsNone(restored.profile_pub_key)
        self.assertIs(restored.ts, TIMESTAMP)
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'recipient is missing'):
                _ = restored.pub_key_contact

    def test_local_parser_rejects_framing_profile_and_addresses(self) -> None:
        """Validate profile framing and translate malformed Onion Addresses."""
        profiled = (WORK.public_bytes_raw + ALICE.serialize() + BOB.serialize())

        for payload in (b'', ALICE.serialize(), ALICE.serialize() + BOB.serialize() + b'x'):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'invalid framing'):
                    DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, payload)
        with self.assertRaisesRegex(ValidationError, 'invalid framing'):
            DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, b'\x01' + profiled)
        with self.assertRaises(ValidationError):
            DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, bytes(32) + profiled[32:])
        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, profiled[:32] + b'a' * 56 + BOB.serialize())

    def test_local_parser_rejects_recipient_count_above_bound(self) -> None:
        """Reject an otherwise aligned payload with too many delivery recipients."""
        payload = (WORK.public_bytes_raw
                   + ALICE.serialize() + BOB.serialize() * (MAX_CONTACT_CARD_RECIPIENTS + 1))

        with self.assertRaisesRegex(ValidationError, 'recipient count was invalid'):
            DatagramRelayContactCard.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_server_parser_rejects_bad_length_encoding_and_address(self) -> None:
        """Reject incorrect Base85 framing and invalid decoded addresses."""
        for payload in (b'', b'x' * (CONTACT_CARD_SERVER_B85_LENGTH - 1),
                        b'x' * (CONTACT_CARD_SERVER_B85_LENGTH + 1)):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'contact_card_server_payload'):
                    DatagramRelayContactCard.from_server_b85(TIMESTAMP, payload)
        with self.assertRaisesRegex(ValidationError, 'not valid Base85'):
            DatagramRelayContactCard.from_server_b85(TIMESTAMP, b'~' * CONTACT_CARD_SERVER_B85_LENGTH)
        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramRelayContactCard.from_server_b85(TIMESTAMP, base64.b85encode(b'a' * 56))
