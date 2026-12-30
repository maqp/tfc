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

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.nick import Nick
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KexType, KeyLength
from src.common.utils.validators import validate_bytes
from src.datagrams.tx_rp.migration_request import MigrationRequestRecord

PROFILE_ID_LENGTH               = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
PROFILE_CONTACT_IDENTITY_LENGTH = PROFILE_ID_LENGTH + FieldLength.ONION_ADDRESS
PROFILE_CONTACT_KEYSET_LENGTH   = 4 * KeyLength.SYMMETRIC_KEY


@dataclass(frozen=True, slots=True)
class ParsedPendingProfileContact:
    """Validated pending-contact command payload."""
    profile_pub_key : OnionPublicKeyProfile
    contact_pub_key : OnionPublicKeyContact
    nick            : Nick


@dataclass(frozen=True, slots=True)
class ParsedProfileContactKeyset:
    """Validated contact identity, directional keys, nickname, and exchange type."""
    profile_pub_key : OnionPublicKeyProfile
    contact_pub_key : OnionPublicKeyContact
    tx_header_key   : HeaderKeyUser
    tx_message_key  : MessageKeyUser
    rx_header_key   : HeaderKeyContact
    rx_message_key  : MessageKeyContact
    nick            : Nick
    kex_type        : KexType


def parse_profile_contact_identity(payload: bytes) -> tuple[OnionPublicKeyProfile, OnionPublicKeyContact]:
    """Parse the local-profile and remote-contact keys carried by a command."""
    validate_bytes(payload, is_length=PROFILE_CONTACT_IDENTITY_LENGTH)
    profile_pub_key, contact_pub_key, remainder = _parse_profile_contact_identity_prefix(payload)
    if remainder:  # pragma: no cover - the exact payload length leaves no trailing bytes
        raise ValidationError('Trailing profile contact command data.')
    return profile_pub_key, contact_pub_key


def parse_profile_contact_rename(payload: bytes) -> tuple[OnionPublicKeyProfile, OnionPublicKeyContact, Nick]:
    """Parse a profile-bound contact rename command."""
    validate_bytes(payload, min_length=PROFILE_CONTACT_IDENTITY_LENGTH + 1)
    profile_pub_key, contact_pub_key, nick_bytes = _parse_profile_contact_identity_prefix(payload)
    try:
        nick_value = nick_bytes.decode()
    except UnicodeError as exc:
        raise ValidationError('Profile contact rename had an invalid UTF-8 nickname.') from exc
    return profile_pub_key, contact_pub_key, _validated_nick(nick_value)


def parse_contact_address_change(payload: bytes,
                                 ) -> tuple[OnionPublicKeyProfile,
                                            OnionPublicKeyContact,
                                            OnionPublicKeyContact,
                                            ConfirmationCode]:
    """Validate the address replacement and its Receiver delivery code."""
    validate_bytes(payload, is_length=(PROFILE_CONTACT_IDENTITY_LENGTH
                                      + FieldLength.ONION_ADDRESS + FieldLength.CONFIRM_CODE))
    code = ConfirmationCode(payload[-FieldLength.CONFIRM_CODE:])
    profile_pub_key, old_address, new_address_bytes = _parse_profile_contact_identity_prefix(
        payload[:-FieldLength.CONFIRM_CODE])
    try:
        new_address = OnionPublicKeyContact.from_onion_address_bytes(new_address_bytes)
    except (CheckInputError, UnicodeError, ValidationError) as exc:
        raise ValidationError('Address-change command had an invalid new address.') from exc
    if new_address.onion_address == profile_pub_key.onion_address:
        raise ValidationError('Address-change command must identify a remote address.')
    return profile_pub_key, old_address, new_address, code


def parse_contact_migration(payload: bytes) -> tuple[MigrationRequestRecord, ConfirmationCodeMigration]:
    """Parse three Onion Addresses and the 12-bit Receiver confirmation code."""
    code_length = FieldLength.MIGRATION_CONFIRM_CODE
    validate_bytes(payload, is_length=3 * FieldLength.ONION_ADDRESS + code_length)
    migration = MigrationRequestRecord.deserialize(payload[:-code_length])
    code      = ConfirmationCodeMigration(payload[-code_length:])
    return migration, code


def parse_pending_profile_contact(payload: bytes) -> ParsedPendingProfileContact:
    """Parse a pending contact with a padded, fixed-width nickname."""
    expected_length = PROFILE_CONTACT_IDENTITY_LENGTH + FieldLength.PADDED_UTF32_STR
    validate_bytes(payload, is_length=expected_length)
    profile_pub_key, contact_pub_key, nick_bytes = _parse_profile_contact_identity_prefix(payload)
    return ParsedPendingProfileContact(profile_pub_key, contact_pub_key, _parse_padded_nick(nick_bytes))


def parse_profile_contact_keyset(payload                 : bytes,
                                 *,
                                 allow_zero_receive_keys : bool = False,
                                 ) -> ParsedProfileContactKeyset:
    """Parse a profile-bound keyset, allowing a pair of receive placeholders for PSK setup."""
    expected_length = (PROFILE_CONTACT_IDENTITY_LENGTH
                       + PROFILE_CONTACT_KEYSET_LENGTH
                       + FieldLength.PADDED_UTF32_STR
                       + FieldLength.ENCODED_BYTE)
    validate_bytes(payload, is_length=expected_length)
    profile_pub_key, contact_pub_key, serialized_fields = _parse_profile_contact_identity_prefix(payload)

    key_length     = KeyLength.SYMMETRIC_KEY
    tx_header_end  = key_length
    tx_message_end = tx_header_end  + key_length
    rx_header_end  = tx_message_end + key_length
    rx_message_end = rx_header_end  + key_length

    zero_receive_keys = (allow_zero_receive_keys
                         and serialized_fields[tx_message_end:rx_message_end] == bytes(2 * key_length))
    try:
        tx_header_key  = HeaderKeyUser(serialized_fields[:tx_header_end])
        tx_message_key = MessageKeyUser(serialized_fields[tx_header_end:tx_message_end])
        rx_header_key  = HeaderKeyContact( serialized_fields[tx_message_end:rx_header_end],
                                           allow_zero_key=zero_receive_keys)
        rx_message_key = MessageKeyContact(serialized_fields[rx_header_end:rx_message_end],
                                           allow_zero_key=zero_receive_keys)
    except ValidationError as exc:
        raise ValidationError('Profile contact command contained an invalid keyset.') from exc

    nick = _parse_padded_nick(serialized_fields[rx_message_end:-FieldLength.ENCODED_BYTE])
    try:
        kex_type = KexType(serialized_fields[-FieldLength.ENCODED_BYTE:])
    except ValueError as error:
        raise ValidationError('Profile contact command contained an invalid key-exchange type.') from error
    return ParsedProfileContactKeyset(profile_pub_key,
                                      contact_pub_key,
                                      tx_header_key,
                                      tx_message_key,
                                      rx_header_key,
                                      rx_message_key,
                                      nick,
                                      kex_type)


def _parse_profile_contact_identity_prefix(payload: bytes) -> tuple[OnionPublicKeyProfile, OnionPublicKeyContact, bytes]:
    """Parse the private identity prefix shared by profile/contact commands."""
    validate_bytes(payload, min_length=PROFILE_CONTACT_IDENTITY_LENGTH)
    profile_end     = PROFILE_ID_LENGTH
    contact_end     = profile_end + FieldLength.ONION_ADDRESS
    profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(payload[:profile_end]))
    try:
        contact_key = OnionPublicKeyContact.from_onion_address_bytes(payload[profile_end:contact_end])
    except (CheckInputError, UnicodeError, ValidationError) as exc:
        raise ValidationError('Profile contact command had an invalid Onion Address.') from exc
    return profile_pub_key, contact_key, payload[contact_end:]


def _parse_padded_nick(nick_bytes: bytes) -> Nick:
    """Decode a 1024-byte UTF-32 nickname and verify its padding and encoding."""
    validate_bytes(nick_bytes, is_length=FieldLength.PADDED_UTF32_STR)
    try:
        padded_nick = nick_bytes.decode('utf-32')
    except UnicodeError as exc:
        raise ValidationError('Profile contact command had invalid UTF-32 nickname data.') from exc

    if not padded_nick:
        raise ValidationError('Profile contact nickname data was empty.')
    padding_length = ord(padded_nick[-1])
    if (padding_length < 1
            or padding_length > len(padded_nick)
            or padded_nick[-padding_length:] != chr(padding_length) * padding_length):
        raise ValidationError('Profile contact nickname used invalid padding.')

    nick = _validated_nick(padded_nick[:-padding_length])
    if nick.nick_bytes != nick_bytes:
        raise ValidationError('Profile contact nickname did not match the wire UTF-32 format.')
    return nick


def _validated_nick(value: str) -> Nick:
    """Validate nickname properties that do not require Receiver database lookups."""
    if (not value
            or len(value) >= CryptoVarLength.PADDING
            or not value.isprintable()):
        raise ValidationError('Profile contact nickname was empty, too long, or non-printable.')
    return Nick(value)
