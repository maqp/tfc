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

from collections.abc import Sequence
from datetime import datetime
from typing import Optional as O, Self, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength, RelayLimits, SettingLimitsInt
from src.common.utils.encoding import bytes_to_int, int_to_bytes, ts_to_bytes
from src.common.utils.strings import separate_header, split_byte_string
from src.common.utils.validators import validate_bytes, validate_int
from src.datagrams.datagram import DatagramUser

if TYPE_CHECKING:
    from src.common.crypto.pt_ct import MulticastFileCT
    from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment


FILE_PROFILE_ID_LENGTH      = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
FILE_PROFILE_PREFIX_LENGTH  = CompoundFieldLength.PROFILE_DATAGRAM_PREFIX
FILE_ACCOUNT_LENGTH         = FieldLength.ONION_ADDRESS
FILE_INTEGER_LENGTH         = FieldLength.ENCODED_INTEGER
FILE_CHECKSUM_LENGTH        = CryptoVarLength.BLAKE2_DIGEST
FILE_MIN_CIPHERTEXT_LENGTH  = CompoundFieldLength.ATTACHMENT_CT_MIN
FILE_FRAGMENT_FIELDS_LENGTH = CompoundFieldLength.FILE_FRAGMENT_FIELDS
FILE_FRAGMENT_MIN_LENGTH    = FILE_FRAGMENT_FIELDS_LENGTH + 1
FILE_RXP_MIN_LENGTH         = FILE_ACCOUNT_LENGTH + FILE_MIN_CIPHERTEXT_LENGTH
FILE_TXP_MIN_LENGTH         = FILE_INTEGER_LENGTH + FILE_RXP_MIN_LENGTH
FILE_MAX_FRAGMENT_COUNT     = ((RelayLimits.MAX_FILE_SIZE
                                + RelayLimits.FILE_FRAGMENT_SIZE - 1)
                               // RelayLimits.FILE_FRAGMENT_SIZE)
MAX_FILE_RECIPIENTS         = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX


def serialize_file_profile_scope(profile_pub_key: OnionPublicKeyProfile) -> bytes:
    """Serialize the required profile key shared by file formats."""
    return profile_pub_key.public_bytes_raw


def separate_file_profile_scope(datagram_bytes   : bytes,
                                payload_min_size : int,
                                label            : str,
                                ) -> tuple[OnionPublicKeyProfile, bytes]:
    """Separate the required profile prefix after checking complete framing."""
    validate_bytes(datagram_bytes, label=label, min_length=FILE_PROFILE_PREFIX_LENGTH + payload_min_size)
    profile_bytes, payload = separate_header(datagram_bytes, FILE_PROFILE_ID_LENGTH)

    return OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes)), payload


class DatagramFileMulticast(DatagramUser):
    """A multicast file at its Source, Relay, or Receiver transport stage."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.FILE

    def __init__(self,
                 file_ct         : 'MulticastFileCT',
                 recipient_list  : O[Sequence[OnionPublicKeyContact]] = None,
                 pub_key_contact : O[OnionPublicKeyContact]           = None,
                 timestamp       : O[datetime]                        = None,
                 profile_pub_key : O[OnionPublicKeyProfile]           = None,
                 ) -> None:
        """Create a validated multicast file for any supported transport stage."""
        from src.common.crypto.pt_ct import MulticastFileCT

        if not isinstance(file_ct, MulticastFileCT):
            raise ValidationError('File datagram had an invalid ciphertext type.')

        validate_bytes(file_ct.ct_bytes,
                       label      = 'file_ciphertext',
                       min_length = FILE_MIN_CIPHERTEXT_LENGTH,
                       max_length = RelayLimits.MAX_FILE_SIZE)

        if recipient_list is not None:
            if not isinstance(recipient_list, Sequence):
                raise ValidationError('Recipient list was not a sequence.')
            if not recipient_list:
                raise ValidationError('Recipient list was empty.')
            for recipient in recipient_list:
                if not isinstance(recipient, OnionPublicKeyContact):
                    raise ValidationError('Recipient list must only contain OnionPublicKeyContact objects.')

        recipients = tuple(recipient_list or ())

        if len(recipients) > MAX_FILE_RECIPIENTS:
            raise ValidationError('File datagram recipient count exceeded its bound.')
        if len(set(recipients)) != len(recipients):
            raise ValidationError('File datagram had duplicate recipients.')

        if pub_key_contact is not None and not isinstance(pub_key_contact, OnionPublicKeyContact):
            raise ValidationError('File datagram had an invalid contact public key.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('File datagram had an invalid timestamp.')
        if profile_pub_key is not None and not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('File datagram had an invalid OnionPublicKeyProfile.')

        self.__recipient_list  = recipients
        self.__file_ct         = file_ct
        self._timestamp        = timestamp
        self.__pub_key_contact = pub_key_contact
        self.__profile_id      = profile_pub_key

    @property
    def recipient_pub_keys(self) -> tuple[OnionPublicKeyContact, ...]:
        """Return the intended recipient public keys."""
        return self.__recipient_list

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Get the contact's Onion Service public key."""
        if self.__pub_key_contact is None:
            raise CriticalError('File datagram contact public key is not set.')
        return self.__pub_key_contact

    @property
    def file_ct(self) -> 'MulticastFileCT':
        """Return the encrypted multicast file payload."""
        return self.__file_ct

    @property
    def profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the profile ID."""
        return self.__profile_id

    def to_fragments(self,
                     fragment_size: int = RelayLimits.FILE_FRAGMENT_SIZE,
                     ) -> list['DatagramFileMulticastFragment']:
        """Split a Relay-to-Receiver multicast file datagram into fragments."""
        from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment

        if isinstance(fragment_size, bool):
            raise ValidationError('File fragment size must be an integer.')

        validate_int(fragment_size, label='fragment_size', min_value=1, max_value=RelayLimits.FILE_FRAGMENT_SIZE)

        if self._timestamp is None:
            raise ValidationError('File datagram was missing timestamp.')
        if self.__pub_key_contact is None:
            raise ValidationError('File datagram contact public key is not set.')
        if self.__profile_id is None:
            raise ValidationError('File datagram requires profile ownership.')

        packet_total = ((len(self.__file_ct.ct_bytes) + fragment_size - 1) // fragment_size)
        if packet_total > FILE_MAX_FRAGMENT_COUNT:
            raise ValidationError('File datagram required too many fragments.')

        fragments        = split_byte_string(self.__file_ct.ct_bytes, fragment_size)
        payload_checksum = blake2b(self.__pub_key_contact.serialize() + self.__file_ct.ct_bytes)

        return [DatagramFileMulticastFragment(self.__pub_key_contact,
                                              index,
                                              packet_total,
                                              payload_fragment,
                                              payload_checksum if index == packet_total else None,
                                              self._timestamp,
                                              self.__profile_id)
                for index, payload_fragment in enumerate(fragments, start=1)]

    @classmethod
    def from_fragments(cls, fragments: Sequence['DatagramFileMulticastFragment']) -> Self:
        """Reassemble a complete Relay-to-Receiver multicast file datagram."""
        from src.common.crypto.pt_ct import MulticastFileCT
        from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment

        if (not    isinstance(fragments, Sequence)
                or isinstance(fragments, (bytes, bytearray, memoryview, str))):
            raise ValidationError('File datagram fragments must be a sequence.')

        fragment_tuple = tuple(fragments)
        if not fragment_tuple:
            raise ValidationError('File datagram fragment list was empty.')
        if not all(isinstance(fragment, DatagramFileMulticastFragment)
                   for fragment in fragment_tuple):
            raise ValidationError('File datagram fragment list contained an invalid item.')

        first = fragment_tuple[0]
        if len(fragment_tuple) > first.packet_total:
            raise ValidationError('File datagram fragment count exceeded the declared total.')

        indexed_fragments: dict[int, DatagramFileMulticastFragment] = {}

        for fragment in fragment_tuple:
            if fragment.pub_key_contact != first.pub_key_contact:
                raise ValidationError('File datagram fragments had mixed senders.')
            if fragment.packet_total != first.packet_total:
                raise ValidationError('File datagram fragments had mismatched packet counts.')
            if fragment.ts != first.ts:
                raise ValidationError('File datagram fragments had mismatched timestamps.')
            if fragment.profile_pub_key != first.profile_pub_key:
                raise ValidationError('File datagram fragments had mixed profiles.')
            if fragment.packet_number in indexed_fragments:
                raise ValidationError('File datagram fragments contained duplicates.')
            indexed_fragments[fragment.packet_number] = fragment

        if len(indexed_fragments) != first.packet_total:
            raise ValidationError('File datagram fragments were incomplete.')

        ordered_fragments = [indexed_fragments[index] for index in range(1, first.packet_total + 1)]

        final_fragment = ordered_fragments[-1]
        file_ct = b''.join(fragment.payload_fragment for fragment in ordered_fragments)

        validate_bytes(file_ct,
                       label      = 'reassembled_file_ciphertext',
                       min_length = FILE_MIN_CIPHERTEXT_LENGTH,
                       max_length = RelayLimits.MAX_FILE_SIZE)

        if blake2b(first.pub_key_contact.serialize() + file_ct) != final_fragment.payload_checksum:
            raise ValidationError('File datagram fragment checksum mismatch.')

        return cls(MulticastFileCT(file_ct),
                   pub_key_contact = first.pub_key_contact,
                   timestamp       = first.ts,
                   profile_pub_key = first.profile_pub_key)

    # ┌───────────────────────────────┐
    # │ Serialization/Deserialization │
    # └───────────────────────────────┘

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the multicast file from Transmitter to Relay."""
        if not self.__recipient_list:
            raise ValidationError('Outgoing file datagram was missing recipients.')
        if self.__profile_id is None:
            raise ValidationError('Outgoing file datagram requires profile ownership.')

        no_contacts  = int_to_bytes(len(self.__recipient_list))
        ser_contacts = b''.join(contact.serialize() for contact in self.__recipient_list)

        return (bytes(DatagramHeader.FILE)
                + serialize_file_profile_scope(self.__profile_id)
                + no_contacts
                + ser_contacts
                + self.__file_ct.ct_bytes)

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse a bounded Transmitter-originated multicast file datagram."""
        from src.common.crypto.pt_ct import MulticastFileCT

        profile_pub_key, datagram_bytes = separate_file_profile_scope(datagram_bytes, FILE_TXP_MIN_LENGTH, 'outgoing_file')
        no_contacts_bytes, remaining_bytes = separate_header(datagram_bytes, FILE_INTEGER_LENGTH)
        no_contacts = bytes_to_int(no_contacts_bytes)

        if not 1 <= no_contacts <= MAX_FILE_RECIPIENTS:
            raise ValidationError('Outgoing file datagram had an invalid recipient count.')

        contact_bytes_length = no_contacts * FILE_ACCOUNT_LENGTH

        if len(remaining_bytes) < contact_bytes_length + FILE_MIN_CIPHERTEXT_LENGTH:
            raise ValidationError('Outgoing file datagram had invalid framing.')

        enc_contact_addresses, file_ct = separate_header(remaining_bytes, contact_bytes_length)
        validate_bytes(file_ct,
                       label      = 'file_ciphertext',
                       min_length = FILE_MIN_CIPHERTEXT_LENGTH,
                       max_length = RelayLimits.MAX_FILE_SIZE)

        addresses = split_byte_string(enc_contact_addresses, FILE_ACCOUNT_LENGTH)

        try:
            recipient_pub_keys = tuple(OnionPublicKeyContact.from_onion_address_bytes(address)
                                       for address in addresses)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Outgoing file datagram contained an invalid Onion Address.') from exc

        return cls(MulticastFileCT(file_ct), recipient_pub_keys, timestamp=timestamp, profile_pub_key=profile_pub_key)

    def to_server_b85(self) -> bytes:
        """Serialize a recipient-specific file for contact-server storage."""
        if self.__pub_key_contact is None:
            raise ValidationError('File server datagram had no selected contact.')

        payload = self.__pub_key_contact.serialize() + self.__file_ct.ct_bytes
        return bytes(DatagramHeader.FILE) + base64.b85encode(payload)

    @classmethod
    def from_server_b85(cls, timestamp: datetime, b85_data: bytes) -> Self:
        """Parse a recipient-specific file payload received from a contact server."""
        from src.common.crypto.pt_ct import MulticastFileCT

        validate_bytes(b85_data,
                       label      = 'file_server_payload',
                       max_length = 5 * ((FILE_ACCOUNT_LENGTH + RelayLimits.MAX_FILE_SIZE + 3) // 4))
        try:
            datagram_bytes = base64.b85decode(b85_data)
        except ValueError as exc:
            raise ValidationError('File server payload was not valid Base85.') from exc

        validate_bytes(datagram_bytes,
                       label      = 'decoded_file_server_payload',
                       min_length = FILE_RXP_MIN_LENGTH,
                       max_length = FILE_ACCOUNT_LENGTH + RelayLimits.MAX_FILE_SIZE)

        if base64.b85encode(datagram_bytes) != b85_data:
            raise ValidationError('File server payload did not match the expected Base85 encoding.')

        enc_contact_address, file_ct = separate_header(datagram_bytes, FILE_ACCOUNT_LENGTH)
        try:
            pub_key_contact = OnionPublicKeyContact.from_onion_address_bytes(enc_contact_address)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('File server payload contained an invalid Onion Address.') from exc

        return cls(MulticastFileCT(file_ct), pub_key_contact=pub_key_contact, timestamp=timestamp)

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize a fetched contact file for Relay-to-Receiver delivery."""
        if self._timestamp is None:
            raise ValidationError('File datagram was missing timestamp.')
        if self.__profile_id is None:
            raise ValidationError('File datagram requires profile ownership.')

        return (bytes(DatagramHeader.FILE)
                + ts_to_bytes(self._timestamp)
                + serialize_file_profile_scope(self.__profile_id)
                + self.pub_key_contact.serialize()
                + self.__file_ct.ct_bytes)
