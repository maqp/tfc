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
import hashlib
import unittest

from unittest.mock import patch

from src.common.crypto.pt_ct import MulticastFileCT
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import DatagramHeader, RelayLimits
from src.common.utils.encoding import int_to_bytes
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.tx_rp.file_multicast import (
    DatagramFileMulticast,
    FILE_MAX_FRAGMENT_COUNT,
    FILE_MIN_CIPHERTEXT_LENGTH,
    MAX_FILE_RECIPIENTS,
)
from tests.unittests.datagrams.helpers import ALICE, BOB, CYPHERPUNKS, TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


class SmallRelayLimits:
    """Provide concrete scaled file bounds for resource-limit tests."""

    MAX_FILE_SIZE      = 50
    FILE_FRAGMENT_SIZE = 16


def ciphertext(size: int = FILE_MIN_CIPHERTEXT_LENGTH) -> bytes:
    """Return deterministic ciphertext bytes at a requested legal test size."""
    return bytes((index % 251) + 1 for index in range(size))


def checksum(sender_bytes: bytes, file_bytes: bytes) -> bytes:
    """Compute the independently expected BLAKE2b file-fragment checksum."""
    return hashlib.blake2b(sender_bytes + file_bytes, digest_size=32).digest()


class TestDatagramFileMulticastConstruction(unittest.TestCase):
    """Test ciphertext, recipient, identity, and metadata construction boundaries."""

    def test_minimum_and_scaled_maximum_ciphertexts_are_accepted(self) -> None:
        """Accept the protocol minimum and a resource-scaled upper file bound."""
        minimum = DatagramFileMulticast(MulticastFileCT(ciphertext()))
        with patch('src.datagrams.tx_rp.file_multicast.RelayLimits', SmallRelayLimits):
            maximum = DatagramFileMulticast(MulticastFileCT(ciphertext(SmallRelayLimits.MAX_FILE_SIZE)))

        self.assertEqual(len(minimum.file_ct.ct_bytes), FILE_MIN_CIPHERTEXT_LENGTH)
        self.assertEqual(len(maximum.file_ct.ct_bytes), SmallRelayLimits.MAX_FILE_SIZE)

    def test_constructor_rejects_ciphertext_outside_scaled_bounds(self) -> None:
        """Reject wrong wrappers and payloads below or above the active limits."""
        with self.assertRaisesRegex(ValidationError, 'invalid ciphertext type'):
            DatagramFileMulticast(unchecked(ciphertext()))
        with self.assertRaisesRegex(ValidationError, 'file_ciphertext'):
            DatagramFileMulticast(MulticastFileCT(ciphertext(FILE_MIN_CIPHERTEXT_LENGTH - 1)))
        with patch('src.datagrams.tx_rp.file_multicast.RelayLimits', SmallRelayLimits):
            with self.assertRaisesRegex(ValidationError, 'file_ciphertext'):
                DatagramFileMulticast(MulticastFileCT(ciphertext(SmallRelayLimits.MAX_FILE_SIZE + 1)))

    def test_recipient_list_is_snapshotted_and_absence_differs_from_empty(self) -> None:
        """Copy supplied recipients, allow an absent list, and reject an explicit empty list."""
        recipients = [ALICE]
        datagram   = DatagramFileMulticast(MulticastFileCT(ciphertext()), recipients)
        no_list    = DatagramFileMulticast(MulticastFileCT(ciphertext()))

        recipients.append(BOB)

        self.assertEqual(datagram.recipient_pub_keys, (ALICE,))
        self.assertEqual(no_list.recipient_pub_keys, ())
        with self.assertRaisesRegex(ValidationError, 'Recipient list was empty'):
            DatagramFileMulticast(MulticastFileCT(ciphertext()), [])

    def test_constructor_rejects_invalid_recipient_and_metadata_fields(self) -> None:
        """Validate sequence shape, contact roles, uniqueness, timestamp, and profile role."""
        cases = (
            (unchecked(7),      None,            None,         None,             'not a sequence'),
            (unchecked([WORK]), None,            None,         None,             'only contain'),
            ([ALICE, ALICE],    None,            None,         None,             'duplicate recipients'),
            (None,              unchecked(WORK), None,         None,             'invalid contact public key'),
            (None,              None,            unchecked(0), None,             'invalid timestamp'),
            (None,              None,            None,         unchecked(ALICE), 'invalid OnionPublicKeyProfile'),
        )

        for recipients, selected, timestamp, profile, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramFileMulticast(MulticastFileCT(ciphertext()),
                                          recipients, selected, timestamp, profile)

    def test_constructor_rejects_recipient_count_above_bound(self) -> None:
        """Apply the recipient bound before checking repeated identities."""
        with self.assertRaisesRegex(ValidationError, 'recipient count exceeded'):
            DatagramFileMulticast(
                MulticastFileCT(ciphertext()), [ALICE] * (MAX_FILE_RECIPIENTS + 1))

    def test_missing_selected_contact_property_raises_critical_error(self) -> None:
        """Fail closed when transport code requests an unset selected contact."""
        datagram = DatagramFileMulticast(MulticastFileCT(ciphertext()))

        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'contact public key is not set'):
                _ = datagram.pub_key_contact


class TestDatagramFileMulticastWireFormats(unittest.TestCase):
    """Test transmitter, server, and receiver representations and parsers."""

    def test_profiled_transmitter_format_preserves_ordered_recipients(self) -> None:
        """Encode scope, count, recipient accounts, and variable ciphertext in order."""
        file_bytes = ciphertext(48)
        cases = ([ALICE], [ALICE, BOB])
        scope = WORK.public_bytes_raw

        for recipients in cases:
            with self.subTest(recipients=len(recipients)):
                recipient_bytes = b''.join(recipient.serialize() for recipient in recipients)

                payload  = scope + int_to_bytes(len(recipients)) + recipient_bytes + file_bytes
                datagram = DatagramFileMulticast(
                    MulticastFileCT(file_bytes), recipients, timestamp=TIMESTAMP, profile_pub_key=WORK)

                restored = DatagramFileMulticast.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.FILE) + payload)
                self.assertEqual(restored.recipient_pub_keys, tuple(recipients))
                self.assertEqual(restored.file_ct.ct_bytes, file_bytes)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_transmitter_parser_treats_remaining_bytes_as_ciphertext(self) -> None:
        """Preserve a variable ciphertext suffix rather than interpreting trailing bytes as garbage."""
        file_bytes = ciphertext() + b'trailing ciphertext bytes'
        payload    = (WORK.public_bytes_raw
                      + int_to_bytes(1) + ALICE.serialize() + file_bytes)
        restored   = DatagramFileMulticast.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(restored.file_ct.ct_bytes, file_bytes)

    def test_transmitter_output_requires_recipients(self) -> None:
        """Reject a transport-neutral file before multicast recipients are assigned."""
        datagram = DatagramFileMulticast(MulticastFileCT(ciphertext()))

        with self.assertRaisesRegex(ValidationError, 'missing recipients'):
            datagram.to_txp_rep_bytes()

    def test_transmitter_output_requires_profile(self) -> None:
        """Reject multicast serialization without the sending profile."""
        datagram = DatagramFileMulticast(MulticastFileCT(ciphertext()), [ALICE])

        with self.assertRaisesRegex(ValidationError, 'requires profile ownership'):
            datagram.to_txp_rep_bytes()

    def test_transmitter_parser_rejects_counts_framing_addresses_and_profile(self) -> None:
        """Validate recipient count, advertised account data, addresses, and profile scope."""
        file_bytes = ciphertext()
        scope = WORK.public_bytes_raw
        cases = (
            (scope                           + int_to_bytes(0)                       + ALICE.serialize() + file_bytes,      'invalid recipient count'),
            (scope                           + int_to_bytes(MAX_FILE_RECIPIENTS + 1) + ALICE.serialize() + file_bytes,      'invalid recipient count'),
            (scope                           + int_to_bytes(2)                       + ALICE.serialize() + file_bytes,      'invalid framing'),
            (scope                           + int_to_bytes(1)                       + b'a' * 56         + file_bytes,      'invalid Onion Address'),
            (b'\x01' + WORK.public_bytes_raw + int_to_bytes(1)                       + ALICE.serialize() + file_bytes,      'invalid recipient count'),
            (bytes(32)                        + int_to_bytes(1)                       + ALICE.serialize() + file_bytes,      'public key'),
            (WORK.public_bytes_raw            + int_to_bytes(1)                       + ALICE.serialize() + file_bytes[:-1], 'outgoing_file'),
        )

        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramFileMulticast.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_server_format_contains_selected_address_and_ciphertext_only(self) -> None:
        """Omit local profile and multicast recipients from contact-server storage."""
        file_bytes = ciphertext(44)
        payload    = ALICE.serialize() + file_bytes
        encoded    = base64.b85encode(payload)
        datagram   = DatagramFileMulticast(MulticastFileCT(file_bytes), [BOB], ALICE, TIMESTAMP, WORK)
        restored   = DatagramFileMulticast.from_server_b85(TIMESTAMP, encoded)

        self.assertEqual(datagram.to_server_b85(), bytes(DatagramHeader.FILE) + encoded)
        self.assertEqual(restored.pub_key_contact, ALICE)
        self.assertEqual(restored.file_ct.ct_bytes, file_bytes)
        self.assertEqual(restored.recipient_pub_keys, ())
        self.assertIsNone(restored.profile_pub_key)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_server_output_requires_selected_contact(self) -> None:
        """Reject server serialization before one recipient is selected."""
        with self.assertRaisesRegex(ValidationError, 'no selected contact'):
            DatagramFileMulticast(MulticastFileCT(ciphertext())).to_server_b85()

    def test_server_parser_rejects_bad_encoding_sizes_address_and_alternate_base85(self) -> None:
        """Check Base85 decoding, size bounds, address validation, and rejection of alternate encodings."""
        with self.assertRaisesRegex(ValidationError, 'not valid Base85'):
            DatagramFileMulticast.from_server_b85(TIMESTAMP, b'~')
        with self.assertRaisesRegex(ValidationError, 'decoded_file_server_payload'):
            DatagramFileMulticast.from_server_b85(
                TIMESTAMP, base64.b85encode(ALICE.serialize() + ciphertext(FILE_MIN_CIPHERTEXT_LENGTH - 1)))
        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramFileMulticast.from_server_b85(
                TIMESTAMP, base64.b85encode(b'a' * 56 + ciphertext()))

        with patch('src.datagrams.tx_rp.file_multicast.RelayLimits', SmallRelayLimits):
            oversized_encoding = b'0' * (5 * ((56 + SmallRelayLimits.MAX_FILE_SIZE + 3) // 4) + 1)
            with self.assertRaisesRegex(ValidationError, 'file_server_payload'):
                DatagramFileMulticast.from_server_b85(TIMESTAMP, oversized_encoding)
            with self.assertRaisesRegex(ValidationError, 'decoded_file_server_payload'):
                DatagramFileMulticast.from_server_b85(
                    TIMESTAMP, base64.b85encode(ALICE.serialize() + ciphertext(51)))

        # The two-character final group lets decoding succeed so the parser checks the exact encoding.
        payload         = ALICE.serialize() + ciphertext(44) + b'\x00'
        encoded_payload = base64.b85encode(payload)
        alternate_bytes = encoded_payload[:-2] + b'01'
        self.assertEqual(base64.b85decode(alternate_bytes), payload)
        self.assertNotEqual(alternate_bytes, encoded_payload)
        with self.assertRaisesRegex(ValidationError, 'did not match the expected Base85 encoding'):
            DatagramFileMulticast.from_server_b85(TIMESTAMP, alternate_bytes)

    def test_profiled_receiver_format_preserves_sender(self) -> None:
        """Encode timestamp, profile scope, selected contact, and ciphertext in order."""
        file_bytes = ciphertext(45)
        payload    = WORK.public_bytes_raw + ALICE.serialize() + file_bytes
        datagram   = DatagramFileMulticast(
            MulticastFileCT(file_bytes), pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK)

        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         bytes(DatagramHeader.FILE) + TIMESTAMP_BYTES + payload)

    def test_receiver_output_requires_timestamp_and_selected_contact(self) -> None:
        """Reject receiver framing until both transport context fields exist."""
        with self.assertRaisesRegex(ValidationError, 'missing timestamp'):
            DatagramFileMulticast(MulticastFileCT(ciphertext()), pub_key_contact=ALICE,
                                  profile_pub_key=WORK).to_rep_rxp_bytes()
        datagram = DatagramFileMulticast(MulticastFileCT(ciphertext()), timestamp=TIMESTAMP,
                                         profile_pub_key=WORK)
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'contact public key is not set'):
                datagram.to_rep_rxp_bytes()

    def test_receiver_output_requires_profile(self) -> None:
        """Reject receiver serialization before assigning a profile owner."""
        datagram = DatagramFileMulticast(MulticastFileCT(ciphertext()),
                                         pub_key_contact=ALICE, timestamp=TIMESTAMP)

        with self.assertRaisesRegex(ValidationError, 'requires profile ownership'):
            datagram.to_rep_rxp_bytes()


class TestDatagramFileMulticastFragments(unittest.TestCase):
    """Test fragment numbering, checksums, and validation during reassembly."""

    def test_fragmentation_slices_payload_and_places_checksum_on_final_fragment(self) -> None:
        """Create one-based fragments with shared context and a final whole-file checksum."""
        file_bytes = ciphertext(100)
        datagram   = DatagramFileMulticast(MulticastFileCT(file_bytes),
                                           pub_key_contact = ALICE,
                                           timestamp       = TIMESTAMP,
                                           profile_pub_key = WORK)
        expected_checksum = checksum(ALICE.serialize(), file_bytes)

        fragments = datagram.to_fragments(fragment_size=40)

        self.assertEqual([fragment.packet_number    for fragment in fragments], [1, 2, 3])
        self.assertEqual([fragment.packet_total     for fragment in fragments], [3, 3, 3])
        self.assertEqual([fragment.payload_fragment for fragment in fragments],
                         [file_bytes[:40], file_bytes[40:80], file_bytes[80:]])
        self.assertEqual([fragment.payload_checksum for fragment in fragments],
                         [None, None, expected_checksum])
        self.assertTrue(all(fragment.pub_key_contact == ALICE for fragment in fragments))
        self.assertTrue(all(fragment.profile_pub_key == WORK  for fragment in fragments))
        self.assertTrue(all(fragment.ts is TIMESTAMP          for fragment in fragments))

    def test_single_and_exact_multiple_fragment_counts(self) -> None:
        """Handle one packet and an exact two-packet boundary without empty fragments."""
        single = DatagramFileMulticast(MulticastFileCT(ciphertext()),  pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK)
        exact = DatagramFileMulticast(MulticastFileCT(ciphertext(80)), pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK)

        single_fragments = single.to_fragments(fragment_size=100)
        exact_fragments  = exact.to_fragments(fragment_size=40)

        self.assertEqual(len(single_fragments), 1)
        self.assertEqual(single_fragments[0].payload_fragment, ciphertext())
        self.assertIsNotNone(single_fragments[0].payload_checksum)
        self.assertEqual([fragment.payload_fragment for fragment in exact_fragments],
                         [ciphertext(80)[:40], ciphertext(80)[40:]])

    def test_fragmentation_rejects_bad_size_missing_context_and_excess_count(self) -> None:
        """Validate fragment sizing, transport context, and the global packet-count bound."""
        ready = DatagramFileMulticast(
            MulticastFileCT(ciphertext()), pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK)

        for size in (unchecked(True), unchecked('1'), 0, RelayLimits.FILE_FRAGMENT_SIZE + 1):
            with self.subTest(size=size):
                with self.assertRaises(ValidationError):
                    ready.to_fragments(fragment_size=size)
        with self.assertRaisesRegex(ValidationError, 'missing timestamp'):
            DatagramFileMulticast(
                MulticastFileCT(ciphertext()), pub_key_contact=ALICE).to_fragments(fragment_size=16)
        with self.assertRaisesRegex(ValidationError, 'contact public key is not set'):
            DatagramFileMulticast(
                MulticastFileCT(ciphertext()), timestamp=TIMESTAMP).to_fragments(fragment_size=16)
        with self.assertRaisesRegex(ValidationError, 'requires profile ownership'):
            DatagramFileMulticast(
                MulticastFileCT(ciphertext()), pub_key_contact=ALICE, timestamp=TIMESTAMP).to_fragments(fragment_size=16)
        with self.assertRaisesRegex(ValidationError, 'too many fragments'):
            DatagramFileMulticast(
                MulticastFileCT(ciphertext(FILE_MAX_FRAGMENT_COUNT + 1)),
                pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK).to_fragments(fragment_size=1)

    def test_complete_shuffled_fragments_reassemble_exact_file_and_context(self) -> None:
        """Order complete fragments by packet number before restoring the file datagram."""
        file_bytes = ciphertext(100)
        original   = DatagramFileMulticast(MulticastFileCT(file_bytes), pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK)
        fragments  = original.to_fragments(fragment_size=40)

        restored = DatagramFileMulticast.from_fragments([fragments[2], fragments[0], fragments[1]])

        self.assertEqual(restored.file_ct.ct_bytes, file_bytes)
        self.assertEqual(restored.pub_key_contact, ALICE)
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_reassembly_rejects_collection_shape_count_and_duplicate_indexes(self) -> None:
        """Require a nonempty fragment sequence with one unique item per declared index."""
        file_bytes = ciphertext(80)
        fragments  = DatagramFileMulticast(MulticastFileCT(file_bytes), pub_key_contact=ALICE, timestamp=TIMESTAMP, profile_pub_key=WORK).to_fragments(fragment_size=40)

        total_three_first = DatagramFileMulticastFragment(ALICE, 1, 3, b'a', timestamp=TIMESTAMP, profile_pub_key=WORK)
        total_three_final = DatagramFileMulticastFragment(ALICE, 3, 3, b'c', bytes(32), TIMESTAMP, WORK)

        with self.assertRaisesRegex(ValidationError, 'must be a sequence'):
            DatagramFileMulticast.from_fragments(unchecked(b'fragments'))
        with self.assertRaisesRegex(ValidationError, 'list was empty'):
            DatagramFileMulticast.from_fragments([])
        with self.assertRaisesRegex(ValidationError, 'invalid item'):
            DatagramFileMulticast.from_fragments(unchecked([object()]))
        with self.assertRaisesRegex(ValidationError, 'count exceeded'):
            DatagramFileMulticast.from_fragments([fragments[0], fragments[0], fragments[1]])
        with self.assertRaisesRegex(ValidationError, 'contained duplicates'):
            DatagramFileMulticast.from_fragments(
                [total_three_first, total_three_first, total_three_final])
        with self.assertRaisesRegex(ValidationError, 'were incomplete'):
            DatagramFileMulticast.from_fragments([fragments[0]])

    def test_reassembly_rejects_mixed_sender_total_timestamp_and_profile(self) -> None:
        """Keep every cross-fragment context field consistent."""
        payload_checksum = bytes(32)
        first = DatagramFileMulticastFragment(ALICE, 1, 2, b'a', timestamp=TIMESTAMP, profile_pub_key=WORK)
        mixed_cases = (
            (DatagramFileMulticastFragment(BOB,   2, 2, b'b', payload_checksum, TIMESTAMP, WORK),                             'mixed senders'),
            (DatagramFileMulticastFragment(ALICE, 2, 3, b'b', timestamp=TIMESTAMP, profile_pub_key=WORK),                     'mismatched packet counts'),
            (DatagramFileMulticastFragment(ALICE, 2, 2, b'b', payload_checksum, TIMESTAMP.replace(microsecond=130000), WORK), 'mismatched timestamps'),
            (DatagramFileMulticastFragment(ALICE, 2, 2, b'b', payload_checksum, TIMESTAMP, CYPHERPUNKS),                      'mixed profiles'),
        )

        for second, message in mixed_cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramFileMulticast.from_fragments([first, second])

    def test_reassembly_rejects_checksum_and_scaled_ciphertext_bounds(self) -> None:
        """Authenticate sender-bound payload bytes and enforce assembled size limits."""
        original          = ciphertext(80)
        expected_checksum = checksum(ALICE.serialize(), original)
        first             = DatagramFileMulticastFragment(ALICE, 1, 2, original[:40], timestamp=TIMESTAMP, profile_pub_key=WORK)
        modified_final    = DatagramFileMulticastFragment(ALICE, 2, 2, b'X' + original[41:], expected_checksum, TIMESTAMP, WORK)
        ciphertext_only   = hashlib.blake2b(original, digest_size=32).digest()
        wrong_scope_final = DatagramFileMulticastFragment(ALICE, 2, 2, original[40:], ciphertext_only, TIMESTAMP, WORK)

        with self.assertRaisesRegex(ValidationError, 'checksum mismatch'):
            DatagramFileMulticast.from_fragments([first, modified_final])
        with self.assertRaisesRegex(ValidationError, 'checksum mismatch'):
            DatagramFileMulticast.from_fragments([first, wrong_scope_final])

        too_short      = b'x'
        short_fragment = DatagramFileMulticastFragment(ALICE, 1, 1, too_short, checksum(ALICE.serialize(), too_short), TIMESTAMP, WORK)
        with self.assertRaisesRegex(ValidationError, 'reassembled_file_ciphertext'):
            DatagramFileMulticast.from_fragments([short_fragment])

        too_large      = ciphertext(SmallRelayLimits.MAX_FILE_SIZE + 1)
        large_fragment = DatagramFileMulticastFragment(ALICE, 1, 1, too_large, checksum(ALICE.serialize(), too_large), TIMESTAMP, WORK)
        with patch('src.datagrams.tx_rp.file_multicast.RelayLimits', SmallRelayLimits):
            with self.assertRaisesRegex(ValidationError, 'reassembled_file_ciphertext'):
                DatagramFileMulticast.from_fragments([large_fragment])
