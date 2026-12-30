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

from datetime import datetime
from typing import Optional as O, Self

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, RelayLimits
from src.common.utils.encoding import bytes_to_int, int_to_bytes, ts_to_bytes
from src.common.utils.strings import separate_headers, separate_trailer
from src.common.utils.validators import validate_bytes, validate_int
from src.datagrams.datagram import DatagramContact
from src.datagrams.tx_rp.file_multicast import (
    FILE_ACCOUNT_LENGTH,
    FILE_CHECKSUM_LENGTH,
    FILE_FRAGMENT_MIN_LENGTH,
    FILE_INTEGER_LENGTH,
    FILE_MAX_FRAGMENT_COUNT,
    separate_file_profile_scope,
    serialize_file_profile_scope,
)


class DatagramFileMulticastFragment(DatagramContact):
    """One bounded Relay-created fragment delivered to Receiver."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.FILE

    def __init__(self,
                 pub_key_contact  : OnionPublicKeyContact,
                 packet_number    : int,
                 packet_total     : int,
                 payload_fragment : bytes,
                 payload_checksum : O[bytes]                 = None,
                 timestamp        : O[datetime]              = None,
                 profile_pub_key  : O[OnionPublicKeyProfile] = None,
                 ) -> None:
        """Create a validated Relay-to-Receiver file fragment datagram."""
        if not isinstance(pub_key_contact, OnionPublicKeyContact):
            raise ValidationError('File fragment had an invalid contact public key.')
        if not isinstance(timestamp, datetime):
            raise ValidationError('File fragment had an invalid timestamp.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('File fragment had an invalid OnionPublicKeyProfile.')
        if isinstance(packet_number, bool) or isinstance(packet_total, bool):
            raise ValidationError('File fragment packet numbers must be integers.')

        validate_int(packet_number,      label='packet_number',    min_value=1, max_value=FILE_MAX_FRAGMENT_COUNT)
        validate_int(packet_total,       label='packet_total',     min_value=1, max_value=FILE_MAX_FRAGMENT_COUNT)
        validate_bytes(payload_fragment, label='payload_fragment', max_length=RelayLimits.FILE_FRAGMENT_SIZE)

        if packet_number > packet_total:
            raise ValidationError('Packet number exceeded packet count.')

        if packet_number == packet_total:
            if payload_checksum is None:
                raise ValidationError('Final file fragment was missing payload checksum.')
            validate_bytes(payload_checksum, label='payload_checksum', is_length=FILE_CHECKSUM_LENGTH)
        elif payload_checksum is not None:
            raise ValidationError('Only the final file fragment may contain payload checksum.')

        self.__pub_key_contact  = pub_key_contact
        self.__packet_number    = packet_number
        self.__packet_total     = packet_total
        self.__payload_fragment = payload_fragment
        self.__payload_checksum = payload_checksum
        self._timestamp         = timestamp
        self.__profile_id       = profile_pub_key

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the sender's public key."""
        return self.__pub_key_contact

    @property
    def packet_number(self) -> int:
        """Return the 1-based fragment number."""
        return self.__packet_number

    @property
    def packet_total(self) -> int:
        """Return the total number of fragments in the file datagram."""
        return self.__packet_total

    @property
    def payload_fragment(self) -> bytes:
        """Return this fragment's ciphertext slice."""
        return self.__payload_fragment

    @property
    def payload_checksum(self) -> O[bytes]:
        """Return the reassembly checksum carried by the final fragment."""
        return self.__payload_checksum

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the profile ID."""
        return self.__profile_id

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the fragment for Relay-to-Receiver delivery."""
        packet = (bytes(DatagramHeader.FILE)
                  + ts_to_bytes(self.ts)
                  + serialize_file_profile_scope(self.__profile_id)
                  + self.__pub_key_contact.serialize()
                  + int_to_bytes(self.__packet_number)
                  + int_to_bytes(self.__packet_total)
                  + self.__payload_fragment)

        if self.__payload_checksum is not None:
            packet += self.__payload_checksum

        return packet

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse a bounded Relay-to-Receiver multicast file fragment."""
        profile_pub_key, datagram_bytes = separate_file_profile_scope(datagram_bytes,
                                                                 FILE_FRAGMENT_MIN_LENGTH,
                                                                 'file_fragment')

        enc_contact_address, packet_number_bytes, packet_total_bytes, payload \
            = separate_headers(datagram_bytes, header_length_list = [FILE_ACCOUNT_LENGTH,
                                                                     FILE_INTEGER_LENGTH,
                                                                     FILE_INTEGER_LENGTH])

        packet_number = bytes_to_int(packet_number_bytes)
        packet_total  = bytes_to_int(packet_total_bytes)

        payload_checksum = None
        if packet_number == packet_total:
            if len(payload) <= FILE_CHECKSUM_LENGTH:
                raise ValidationError('Final file fragment payload was too short.')
            payload, payload_checksum = separate_trailer(payload, FILE_CHECKSUM_LENGTH)

        if len(payload) > RelayLimits.FILE_FRAGMENT_SIZE:
            raise ValidationError('File fragment payload exceeded its size bound.')

        try:
            pub_key_contact = OnionPublicKeyContact.from_onion_address_bytes(enc_contact_address)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('File fragment contained an invalid Onion Address.') from exc

        return cls(pub_key_contact,
                   packet_number,
                   packet_total,
                   payload,
                   payload_checksum,
                   timestamp,
                   profile_pub_key)
