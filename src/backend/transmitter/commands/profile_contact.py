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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KexType
from src.common.utils.validators import validate_bytes
from src.datagrams.tx_rp.migration_request import MigrationRequestRecord


def serialize_profile_contact_identity(profile_pub_key : OnionPublicKeyProfile,
                                       contact_pub_key : OnionPublicKeyContact,
                                       ) -> bytes:
    """Serialize the profile and contact keys addressed by a command."""
    return _serialize_profile_contact_identity(profile_pub_key, contact_pub_key)


def serialize_profile_contact_rename(profile_pub_key : OnionPublicKeyProfile,
                                     contact_pub_key : OnionPublicKeyContact,
                                     nick            : Nick,
                                     ) -> bytes:
    """Serialize a profile-bound contact rename command."""
    nick_value = _validate_nick(nick)
    try:
        nick_bytes = nick_value.encode()
    except UnicodeError as exc:
        raise ValidationError('Contact nickname could not be encoded as UTF-8.') from exc
    return _serialize_profile_contact_identity(profile_pub_key, contact_pub_key) + nick_bytes


def serialize_contact_address_change(profile_pub_key : OnionPublicKeyProfile,
                                     old_address     : OnionPublicKeyContact,
                                     new_address     : OnionPublicKeyContact,
                                     code            : ConfirmationCode,
                                     ) -> bytes:
    """Serialize the address replacement and its Receiver delivery code."""
    _require_type(new_address, OnionPublicKeyContact, 'new_address')
    _require_type(code, ConfirmationCode, 'code')
    validate_bytes(code.raw_bytes, is_length=FieldLength.CONFIRM_CODE)
    return (_serialize_profile_contact_identity(profile_pub_key, old_address)
            + new_address.serialize() + code.raw_bytes)


def serialize_contact_migration(migration         : MigrationRequestRecord,
                                confirmation_code : ConfirmationCodeMigration,
                                ) -> bytes:
    """Serialize exactly one contact move and its private Receiver confirmation code."""
    _require_type(migration,         MigrationRequestRecord, 'migration')
    _require_type(confirmation_code, ConfirmationCodeMigration, 'confirmation_code')
    if len(migration.contacts_to_migrate) != 1:
        raise ValidationError('Contact migration command must identify exactly one contact.')
    return migration.serialize() + confirmation_code.raw_bytes


def serialize_pending_profile_contact(profile_pub_key : OnionPublicKeyProfile,
                                      contact_pub_key : OnionPublicKeyContact,
                                      nick            : Nick,
                                      ) -> bytes:
    """Serialize a pending contact and its fixed-width nickname."""
    _validate_nick(nick)
    nick_bytes = nick.nick_bytes
    if len(nick_bytes) != FieldLength.PADDED_UTF32_STR:
        raise ValidationError('Pending contact nickname had an invalid serialized length.')
    return _serialize_profile_contact_identity(profile_pub_key, contact_pub_key) + nick_bytes


def serialize_profile_contact_keyset(profile_pub_key : OnionPublicKeyProfile,
                                     contact_pub_key : OnionPublicKeyContact,
                                     tx_header_key   : HeaderKeyUser,
                                     tx_message_key  : MessageKeyUser,
                                     rx_header_key   : HeaderKeyContact,
                                     rx_message_key  : MessageKeyContact,
                                     nick            : Nick,
                                     *,
                                     kex_type        : KexType = KexType.HYBRID,
                                     ) -> bytes:
    """Serialize one complete profile-bound contact key-delivery command."""
    _require_type(tx_header_key,  HeaderKeyUser,     'tx_header_key')
    _require_type(tx_message_key, MessageKeyUser,    'tx_message_key')
    _require_type(rx_header_key,  HeaderKeyContact,  'rx_header_key')
    _require_type(rx_message_key, MessageKeyContact, 'rx_message_key')
    _require_type(kex_type, KexType, 'kex_type')
    _validate_nick(nick)

    nick_bytes = nick.nick_bytes
    if len(nick_bytes) != FieldLength.PADDED_UTF32_STR:
        raise ValidationError('Contact nickname had an invalid serialized length.')

    return (_serialize_profile_contact_identity(profile_pub_key, contact_pub_key)
            + tx_header_key.raw_bytes
            + tx_message_key.raw_bytes
            + rx_header_key.raw_bytes
            + rx_message_key.raw_bytes
            + nick_bytes
            + kex_type)


def _serialize_profile_contact_identity(profile_pub_key : OnionPublicKeyProfile,
                                        contact_pub_key : OnionPublicKeyContact,
                                        ) -> bytes:
    """Serialize the private identity prefix shared by profile/contact commands."""
    _require_type(profile_pub_key, OnionPublicKeyProfile, 'profile_pub_key')
    _require_type(contact_pub_key, OnionPublicKeyContact, 'contact_pub_key')
    return profile_pub_key.public_bytes_raw + contact_pub_key.serialize()


def _validate_nick(nick: Nick) -> str:
    """Validate nickname properties that do not depend on Receiver database state."""
    _require_type(nick, Nick, 'nick')
    value = nick.value
    if (not isinstance(value, str)
            or not value
            or len(value) >= CryptoVarLength.PADDING
            or not value.isprintable()):
        raise ValidationError('Contact nickname must be non-empty, printable, and fit its command field.')
    return value


def _require_type(value: object, expected_type: type[object], label: str) -> None:
    """Reject programmer mistakes at the Source command export boundary."""
    if not isinstance(value, expected_type):
        raise ValidationError(f'{label} must be {expected_type.__name__}, not {type(value).__name__}.')
