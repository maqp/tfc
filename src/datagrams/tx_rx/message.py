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

from datetime import datetime
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.pt_ct import (
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketUserCT,
    MessageHeaderContactCT,
    MessageHeaderUserCT,
)
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength, Origin
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramContact, DatagramUser


class DatagramOutgoingMessage(DatagramUser):
    """Carry an outgoing encrypted message for a profile-owned contact."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.MESSAGE

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 pub_key         : OnionPublicKeyContact,
                 ct_header       : MessageHeaderUserCT,
                 ct_packet       : MessageAssemblyPacketUserCT,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Create new DatagramOutgoingMessage object.

        The constructor validation is done only on outbound datagrams as we
        want to guard Transmitter Program's output as much as possible.
        """
        if not isinstance(pub_key, OnionPublicKeyContact):
            raise CriticalError('Received public key was not OnionPublicKeyContact')
        if not isinstance(ct_header, MessageHeaderUserCT):
            raise CriticalError('Received header CT was not MessageHeaderUserCT')
        if not isinstance(ct_packet, MessageAssemblyPacketUserCT):
            raise CriticalError('Received assembly packet CT was not MessageAssemblyPacketUserCT')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise CriticalError('Received timestamp was not datetime')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise CriticalError('Received profile ID was not OnionPublicKeyProfile')

        self.__pub_key    = pub_key
        self.__ct_header  = ct_header
        self.__ct_packet  = ct_packet
        self._timestamp   = timestamp
        self.__profile_id = profile_pub_key

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the public key"""
        return self.__pub_key

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile used to send this message."""
        return self.__profile_id

    @property
    def ct_header(self) -> MessageHeaderUserCT:
        """Return the encrypted message header."""
        return self.__ct_header

    @property
    def ct_packet(self) -> MessageAssemblyPacketUserCT:
        """Return the encrypted assembly packet."""
        return self.__ct_packet

    # ┌───────────────────────────────┐
    # │ Serialization/Deserialization │
    # └───────────────────────────────┘

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.MESSAGE
                + self.__profile_id.public_bytes_raw
                + self.__pub_key.serialize()
                + self.__ct_header.ct_bytes
                + self.__ct_packet.ct_bytes)

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramOutgoingMessage':
        """Parse datagram bytes into field values.

        Note that DatagramHeader has been stripped by
        the time data is redirected to this function.
        """
        profile_end = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        validate_bytes(datagram_bytes,
                       label     = 'datagram_bytes',
                       is_length = profile_end + CompoundFieldLength.MESSAGE_DATAGRAM_PAYLOAD)

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_end]))
        datagram_bytes  = datagram_bytes[profile_end:]

        enc_onion_address, encrypted_header, encrypted_assembly_packet \
            = separate_headers(datagram_bytes, header_length_list=[FieldLength.ONION_ADDRESS,
                                                                   CompoundFieldLength.CT_HEADER])

        validate_bytes(enc_onion_address,         label='enc_onion_address',         is_length=FieldLength.ONION_ADDRESS)
        validate_bytes(encrypted_header,          label='encrypted_header',          is_length=CompoundFieldLength.CT_HEADER)
        validate_bytes(encrypted_assembly_packet, label='encrypted_assembly_packet', is_length=CompoundFieldLength.CT_ASSEMBLY_PACKET)

        return DatagramOutgoingMessage(profile_pub_key,
                                       OnionPublicKeyContact.from_onion_address_bytes(enc_onion_address),
                                       MessageHeaderUserCT        (encrypted_header),
                                       MessageAssemblyPacketUserCT(encrypted_assembly_packet),
                                       timestamp)

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the datagram for transport from Relay Program to Receiver Program."""
        if self._timestamp is None:
            raise ValueError('Message datagram was missing timestamp.')

        return (DatagramHeader.MESSAGE
                 + ts_to_bytes(self._timestamp)
                 + self.__profile_id.public_bytes_raw
                 + self.__pub_key.serialize()
                 + self.origin_header
                 + self.__ct_header.ct_bytes
                 + self.__ct_packet.ct_bytes)

    def to_server_b85(self) -> bytes:
        """Serialize the message for contact delivery over the server buffer."""
        payload = (self.__pub_key.serialize()
                   + self.__ct_header.ct_bytes
                   + self.__ct_packet.ct_bytes)
        return DatagramHeader.MESSAGE + base64.b85encode(payload)



class DatagramIncomingMessage(DatagramContact):
    """Carry an incoming encrypted message within its local profile scope."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.MESSAGE

    def __init__(self,
                 pub_key         : OnionPublicKeyContact,
                 ct_header       : MessageHeaderContactCT,
                 ct_packet       : MessageAssemblyPacketContactCT,
                 timestamp       : O[datetime]              = None,
                 profile_pub_key : O[OnionPublicKeyProfile] = None,
                 ) -> None:
        """Create new DatagramIncomingMessage object."""
        if profile_pub_key is not None and not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Received profile ID was not OnionPublicKeyProfile')
        self.__pub_key    = pub_key
        self.__ct_header  = ct_header
        self.__ct_packet  = ct_packet
        self._timestamp   = timestamp
        self.__profile_id = profile_pub_key

    @property
    def pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the public key."""
        return self.__pub_key

    @property
    def profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the local profile whose client downloaded this message."""
        return self.__profile_id

    @property
    def ct_header(self) -> MessageHeaderContactCT:
        """Return the encrypted message header."""
        return self.__ct_header

    @property
    def ct_packet(self) -> MessageAssemblyPacketContactCT:
        """Return the encrypted assembly packet."""
        return self.__ct_packet

    # ┌───────────────────────────────┐
    # │ Serialization/Deserialization │
    # └───────────────────────────────┘

    def to_txp_rep_bytes(self) -> bytes:
        """Serializes the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.MESSAGE
                + self.__pub_key.serialize()
                + self.__ct_header.ct_bytes
                + self.__ct_packet.ct_bytes)

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Parse datagram bytes into field values.

        Note that DatagramHeader has been stripped by
        the time data is redirected to this function.
        """
        validate_bytes(datagram_bytes, label='datagram_bytes', min_length=CompoundFieldLength.MESSAGE_DATAGRAM_PAYLOAD)

        enc_onion_address, encrypted_header, encrypted_assembly_packet \
            = separate_headers(datagram_bytes, header_length_list=[FieldLength.ONION_ADDRESS,
                                                                   CompoundFieldLength.CT_HEADER])

        validate_bytes(enc_onion_address,         label='enc_onion_address',         is_length=FieldLength.ONION_ADDRESS)
        validate_bytes(encrypted_header,          label='encrypted_header',          is_length=CompoundFieldLength.CT_HEADER)
        validate_bytes(encrypted_assembly_packet, label='encrypted_assembly_packet', is_length=CompoundFieldLength.CT_ASSEMBLY_PACKET)

        return cls(OnionPublicKeyContact.from_onion_address_bytes(enc_onion_address),
                   MessageHeaderContactCT        (encrypted_header),
                   MessageAssemblyPacketContactCT(encrypted_assembly_packet),
                   timestamp)

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize the datagram for transport from Relay Program to Receiver Program."""
        if self._timestamp is None:
            raise ValueError('Message datagram was missing timestamp.')
        if self.__profile_id is None:
            raise ValidationError('Message datagram had no profile key.')

        return (DatagramHeader.MESSAGE
                 + ts_to_bytes(self._timestamp)
                 + self.__profile_id.public_bytes_raw
                 + self.__pub_key.serialize()
                 + self.origin_header
                 + self.__ct_header.ct_bytes
                 + self.__ct_packet.ct_bytes)

    @classmethod
    def from_rep_rxp_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramIncomingMessage|DatagramOutgoingMessage':
        """Deserialize the datagram from `Relay Program to Receiver Program` bytes."""
        profile_end = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        validate_bytes(datagram_bytes,
                       label     = 'datagram_bytes',
                       is_length = profile_end + CompoundFieldLength.MESSAGE_RECEIVER_PAYLOAD)

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_end]))
        datagram_bytes  = datagram_bytes[profile_end:]

        enc_onion_address, origin_bytes, encrypted_header, encrypted_assembly_packet \
            = separate_headers(datagram_bytes, header_length_list=[FieldLength.ONION_ADDRESS,
                                                                   FieldLength.ORIGIN_HEADER,
                                                                   CompoundFieldLength.CT_HEADER])

        validate_bytes(enc_onion_address,         label='enc_onion_address',         is_length=FieldLength.ONION_ADDRESS)
        validate_bytes(origin_bytes,              label='origin_bytes',              is_length=FieldLength.ORIGIN_HEADER)
        validate_bytes(encrypted_header,          label='encrypted_header',          is_length=CompoundFieldLength.CT_HEADER)
        validate_bytes(encrypted_assembly_packet, label='encrypted_assembly_packet', is_length=CompoundFieldLength.CT_ASSEMBLY_PACKET)

        if not origin_bytes in Origin:
            origin_display = origin_bytes.decode('ascii', errors='backslashreplace')
            raise ValidationError(f'Received message had invalid origin header {origin_display}.')

        origin = Origin(origin_bytes)

        if origin == Origin.USER:  # Not ideal place for this but it works.
            return DatagramOutgoingMessage(profile_pub_key,
                                           OnionPublicKeyContact.from_onion_address_bytes(enc_onion_address),
                                           MessageHeaderUserCT(encrypted_header),
                                           MessageAssemblyPacketUserCT(encrypted_assembly_packet),
                                           timestamp)
        else:
            return DatagramIncomingMessage(OnionPublicKeyContact.from_onion_address_bytes(enc_onion_address),
                                           MessageHeaderContactCT(encrypted_header),
                                           MessageAssemblyPacketContactCT(encrypted_assembly_packet),
                                           timestamp,
                                           profile_pub_key)

    @classmethod
    def from_server_b85(cls, timestamp: datetime, b85_data: bytes) -> Self:
        """Deserialize a message delivered over the server buffer."""
        encoded_length = (CompoundFieldLength.MESSAGE_DATAGRAM_PAYLOAD * 5 + 3) // 4
        validate_bytes(b85_data, label='message_server_payload', max_length=encoded_length)
        return cls.from_txp_rep_bytes(timestamp, base64.b85decode(b85_data))


class DatagramIncomingNoiseMessage(DatagramIncomingMessage):
    """Represent an incoming cover-traffic message."""
