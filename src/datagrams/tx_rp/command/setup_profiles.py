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
from datetime import datetime
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nacl.exceptions import CryptoError

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.profile import (
    disabled_weekly_schedule,
    ProfileScheduleRow,
    SCHEDULE_ROW_LENGTH,
    validate_profile_timezone,
    WEEKDAY_COUNT,
    WEEKLY_SCHEDULE_LENGTH,
    weekly_schedule_online_at,
)
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, FieldLength, KeyLength, RelayCommand
from src.common.types_custom import BoolAllowContactRequests
from src.common.utils.encoding import bool_to_bytes, bytes_to_int, int_to_bytes, padded_bytes_to_str, str_to_padded_bytes
from src.common.utils.strings import separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


RELAY_PROFILE_SETUP_HEADER_LENGTH    = FieldLength.ENCODED_BOOLEAN + FieldLength.ENCODED_INTEGER
MAX_RELAY_SETUP_PROFILES             = 10_000
MAX_RELAY_SETUP_CONTACTS_PER_PROFILE = 10_000
RELAY_PROFILE_RECORD_FIXED_LENGTH    = (KeyLength.ONION_SERVICE_PRIVATE_KEY
                                        + FieldLength.CONFIRM_CODE
                                        + 2 * FieldLength.ENCODED_BOOLEAN
                                        + FieldLength.PADDED_UTF32_STR
                                        + WEEKLY_SCHEDULE_LENGTH
                                        + 4 * FieldLength.ENCODED_INTEGER)


@dataclass(frozen=True, slots=True, kw_only=True)
class RelayProfileSetupRecord:
    """Relay-visible setup data for one local Onion Service address."""

    onion_private_key     : OnionServicePrivateKey
    buffer_key            : BufferKey
    confirmation_code     : ConfirmationCode
    desired_online        : bool
    pending_contacts      : tuple[OnionPublicKeyContact, ...] = ()
    existing_contacts     : tuple[OnionPublicKeyContact, ...] = ()
    migration_contacts    : tuple[OnionPublicKeyContact, ...] = ()
    generation            : int = 0
    bring_online_on_login : bool = True
    timezone_name         : str = 'UTC'
    schedule              : tuple[ProfileScheduleRow, ...] = disabled_weekly_schedule()

    def __post_init__(self) -> None:
        """Validate one complete Relay profile record at construction."""
        self._validate_credentials()
        self._validate_policy()
        self._validate_contacts()

    def _validate_credentials(self) -> None:
        """Validate the key material and setup confirmation bound to the profile."""
        if not isinstance(self.onion_private_key, OnionServicePrivateKey):
            raise ValidationError('Relay profile setup had an invalid Onion Service key.')
        if not isinstance(self.buffer_key, BufferKey):
            raise ValidationError('Relay profile setup had an invalid BufferKey.')
        if not isinstance(self.confirmation_code, ConfirmationCode):
            raise ValidationError('Relay profile setup had an invalid confirmation code.')

        try:
            confirmation_bytes = self.confirmation_code.raw_bytes
        except ValueError as exc:
            raise ValidationError('Relay profile setup confirmation code was not initialized.') from exc

        validate_bytes(confirmation_bytes, label='relay_profile_confirmation_code', is_length=FieldLength.CONFIRM_CODE)

    def _validate_policy(self) -> None:
        """Validate the profile generation and Relay-owned online policy."""
        if not isinstance(self.desired_online, bool):
            raise ValidationError('Relay profile setup online state must be boolean.')
        if not isinstance(self.generation, int) or isinstance(self.generation, bool) or self.generation < 0:
            raise ValidationError('Relay profile setup generation must be a non-negative integer.')
        if self.generation.bit_length() > 8 * FieldLength.ENCODED_INTEGER:
            raise ValidationError('Relay profile setup generation exceeded its encoded integer field.')
        if not isinstance(self.bring_online_on_login, bool):
            raise ValidationError('Relay profile login-online setting must be boolean.')

        validate_profile_timezone(self.timezone_name)

        if (not isinstance(self.schedule, tuple)
                or len(self.schedule) != WEEKDAY_COUNT
                or not all(isinstance(row, ProfileScheduleRow) for row in self.schedule)):
            raise ValidationError('Relay profile schedule must contain seven weekday rows.')

    def _validate_contacts(self) -> None:
        """Validate disjoint exchange, established, and migration-confirmation routes."""
        if any(not isinstance(partition, tuple) for partition in
               (self.pending_contacts, self.existing_contacts, self.migration_contacts)):
            raise ValidationError('Relay profile setup contact collections must be tuples.')

        contacts = self.pending_contacts + self.existing_contacts + self.migration_contacts

        if len(contacts) > MAX_RELAY_SETUP_CONTACTS_PER_PROFILE:
            raise ValidationError('Relay profile setup contact count exceeds its bound.')
        if not all(isinstance(contact, OnionPublicKeyContact) for contact in contacts):
            raise ValidationError('Relay profile setup contained an invalid contact key.')
        if len(set(contacts)) != len(contacts):
            raise ValidationError('Relay profile setup contained a duplicate contact.')

    @property
    def onion_address(self) -> str:
        """Return the only Relay-visible profile discriminator."""
        return self.onion_private_key.onion_addr

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the stable profile identity derived from the Onion Service key."""
        return OnionPublicKeyProfile.from_private_key(self.onion_private_key)

    def scheduled_online_at(self, timestamp: datetime) -> bool:
        """Evaluate the Relay-owned copy of this profile's weekly policy."""
        return weekly_schedule_online_at(self.schedule, self.timezone_name, timestamp)

    def serialize(self, associated_data: bytes) -> bytes:
        """Encrypt this profile's setup without serializing its Buffer key."""
        profile_id = self.profile_pub_key.public_bytes_raw
        ciphertext = self.buffer_key.encrypt_and_sign(self._serialize_plaintext(), ad=associated_data + profile_id)
        return profile_id + int_to_bytes(len(ciphertext)) + ciphertext

    def _serialize_plaintext(self) -> bytes:
        """Serialize profile state and contacts for encryption under its Buffer key."""
        schedule_bytes         = b''.join(row.serialize()     for row     in self.schedule)
        pending_contact_bytes  = b''.join(contact.serialize() for contact in self.pending_contacts)
        existing_contact_bytes = b''.join(contact.serialize() for contact in self.existing_contacts)

        return (self.onion_private_key.raw_private_bytes
                + self.confirmation_code.raw_bytes
                + bool_to_bytes(self.desired_online)
                + int_to_bytes(self.generation)
                + bool_to_bytes(self.bring_online_on_login)
                + str_to_padded_bytes(self.timezone_name)
                + schedule_bytes
                + int_to_bytes(len(self.pending_contacts))
                + int_to_bytes(len(self.existing_contacts))
                + int_to_bytes(len(self.migration_contacts))
                + pending_contact_bytes
                + existing_contact_bytes
                + b''.join(contact.serialize() for contact in self.migration_contacts))

    @staticmethod
    def from_encrypted_bytes(buffer_key      : BufferKey,
                             profile_id      : OnionPublicKeyProfile,
                             ciphertext      : bytes,
                             associated_data : bytes,
                             ) -> 'RelayProfileSetupRecord':
        """Authenticate and decode a profile record bound to its identity."""
        try:
            plaintext = buffer_key.auth_and_decrypt(ciphertext, ad=associated_data)
        except CryptoError as error:
            raise ValidationError('Relay profile setup authentication failed.') from error

        profile, offset = _parse_relay_profile_setup_record(buffer_key=buffer_key, serialized_records=plaintext, offset=0)
        if (profile.profile_pub_key != profile_id or offset != len(plaintext)
                or profile._serialize_plaintext() != plaintext):
            raise ValidationError('Relay profile setup used an unexpected record format or mismatched identity.')
        return profile


def _decode_relay_boolean(encoded: bytes, *, label: str) -> bool:
    """Decode a Relay boolean field that uses 0x00 or 0x01."""
    if encoded == b'\x00': return False
    if encoded == b'\x01': return True
    raise ValidationError(f'Relay profile setup {label} must be a boolean byte of 0x00 or 0x01.')


def _validate_relay_profile_fields(*,
                                   onion_key_bytes       : bytes,
                                   confirmation_bytes    : bytes,
                                   desired_online_bytes  : bytes,
                                   generation_bytes      : bytes,
                                   login_online_bytes    : bytes,
                                   timezone_bytes        : bytes,
                                   schedule_bytes        : bytes,
                                   pending_count_bytes   : bytes,
                                   existing_count_bytes  : bytes,
                                   migration_count_bytes : bytes,
                                   ) -> None:
    """Validate every fixed-width field before constructing domain values."""
    validate_bytes(onion_key_bytes,       label='relay_profile_onion_private_key', is_length=KeyLength.ONION_SERVICE_PRIVATE_KEY, not_all_zeros=True)
    validate_bytes(confirmation_bytes,    label='relay_profile_confirmation_code', is_length=FieldLength.CONFIRM_CODE)
    validate_bytes(desired_online_bytes,  label='relay_profile_desired_online',    is_length=FieldLength.ENCODED_BOOLEAN)
    validate_bytes(generation_bytes,      label='relay_profile_generation',        is_length=FieldLength.ENCODED_INTEGER)
    validate_bytes(login_online_bytes,    label='relay_profile_login_online',      is_length=FieldLength.ENCODED_BOOLEAN)
    validate_bytes(timezone_bytes,        label='relay_profile_timezone',          is_length=FieldLength.PADDED_UTF32_STR)
    validate_bytes(schedule_bytes,        label='relay_profile_schedule',          is_length=WEEKLY_SCHEDULE_LENGTH)
    validate_bytes(pending_count_bytes,   label='relay_profile_pending_count',     is_length=FieldLength.ENCODED_INTEGER)
    validate_bytes(existing_count_bytes,  label='relay_profile_existing_count',    is_length=FieldLength.ENCODED_INTEGER)
    validate_bytes(migration_count_bytes, label='relay_profile_migration_count',   is_length=FieldLength.ENCODED_INTEGER)


def _decode_relay_profile_policy(*,
                                 timezone_bytes : bytes,
                                 schedule_bytes : bytes,
                                 ) -> tuple[str, tuple[ProfileScheduleRow, ...]]:
    """Decode the stored timezone name and seven-row weekly schedule."""
    try:
        timezone_name = padded_bytes_to_str(timezone_bytes)
        schedule      = tuple(ProfileScheduleRow.deserialize(row_bytes)
                              for row_bytes in split_byte_string(schedule_bytes,
                                                                 item_len=SCHEDULE_ROW_LENGTH))
    except (UnicodeError, ValueError) as exc:
        raise ValidationError('Relay profile policy was malformed.') from exc

    return timezone_name, schedule


def _decode_relay_profile_contacts(*,
                                   serialized_records  : bytes,
                                   contact_data_offset : int,
                                   pending_count       : int,
                                   existing_count      : int,
                                   migration_count     : int,
                                   ) -> tuple[tuple[OnionPublicKeyContact, ...], int]:
    """Decode the three bounded contact partitions without repairing stored identities."""
    total_count = pending_count + existing_count + migration_count
    if (pending_count > MAX_RELAY_SETUP_CONTACTS_PER_PROFILE
            or existing_count > MAX_RELAY_SETUP_CONTACTS_PER_PROFILE
            or migration_count > MAX_RELAY_SETUP_CONTACTS_PER_PROFILE
            or total_count    > MAX_RELAY_SETUP_CONTACTS_PER_PROFILE):
        raise ValidationError('Relay profile setup contact count exceeds its bound.')

    contact_bytes_length = total_count * FieldLength.ONION_ADDRESS
    next_offset          = contact_data_offset + contact_bytes_length
    if next_offset > len(serialized_records):
        raise ValidationError('Relay profile setup contact data was truncated.')

    contact_bytes = serialized_records[contact_data_offset:next_offset]
    validate_bytes(contact_bytes,
                   label         = 'relay_profile_contacts',
                   empty_allowed = True,
                   len_is_mul_of = FieldLength.ONION_ADDRESS)

    try:
        contacts = tuple(OnionPublicKeyContact.from_onion_address_bytes(address)
                         for address in split_byte_string(contact_bytes, item_len=FieldLength.ONION_ADDRESS))
    except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
        raise ValidationError('Relay profile setup contained an invalid contact address.') from exc

    return contacts, next_offset


def _parse_relay_profile_setup_record(*,
                                      buffer_key         : BufferKey,
                                      serialized_records : bytes,
                                      offset             : int,
                                      ) -> tuple[RelayProfileSetupRecord, int]:
    """Parse one variable-length profile record and return its next byte offset."""
    remaining_bytes = serialized_records[offset:]
    if len(remaining_bytes) < RELAY_PROFILE_RECORD_FIXED_LENGTH:
        raise ValidationError('Relay profile setup record was truncated.')

    fixed_record = remaining_bytes[:RELAY_PROFILE_RECORD_FIXED_LENGTH]

    (onion_key_bytes, confirmation_bytes, desired_online_bytes, generation_bytes,
     login_online_bytes, timezone_bytes, schedule_bytes,
     pending_count_bytes, existing_count_bytes, migration_count_bytes) \
        = separate_headers(fixed_record, header_length_list=[KeyLength.ONION_SERVICE_PRIVATE_KEY,
                                                             FieldLength.CONFIRM_CODE,
                                                             FieldLength.ENCODED_BOOLEAN,
                                                             FieldLength.ENCODED_INTEGER,
                                                             FieldLength.ENCODED_BOOLEAN,
                                                             FieldLength.PADDED_UTF32_STR,
                                                             WEEKLY_SCHEDULE_LENGTH,
                                                             FieldLength.ENCODED_INTEGER,
                                                             FieldLength.ENCODED_INTEGER])

    _validate_relay_profile_fields(
        onion_key_bytes       = onion_key_bytes,
        confirmation_bytes    = confirmation_bytes,
        desired_online_bytes  = desired_online_bytes,
        generation_bytes      = generation_bytes,
        login_online_bytes    = login_online_bytes,
        timezone_bytes        = timezone_bytes,
        schedule_bytes        = schedule_bytes,
        pending_count_bytes   = pending_count_bytes,
        existing_count_bytes  = existing_count_bytes,
        migration_count_bytes = migration_count_bytes)

    timezone_name, schedule = _decode_relay_profile_policy(timezone_bytes = timezone_bytes,
                                                           schedule_bytes = schedule_bytes)

    pending_count         = bytes_to_int(pending_count_bytes)
    existing_count        = bytes_to_int(existing_count_bytes)
    contacts, next_offset = _decode_relay_profile_contacts(serialized_records  = serialized_records,
                                                           contact_data_offset = offset + RELAY_PROFILE_RECORD_FIXED_LENGTH,
                                                           pending_count       = pending_count,
                                                           existing_count      = existing_count,
                                                           migration_count     = bytes_to_int(migration_count_bytes))

    record = RelayProfileSetupRecord(
        onion_private_key     = OnionServicePrivateKey(onion_key_bytes),
        buffer_key            = buffer_key,
        confirmation_code     = ConfirmationCode(confirmation_bytes),
        desired_online        = _decode_relay_boolean(desired_online_bytes, label='online state'),
        pending_contacts      = contacts[:pending_count],
        existing_contacts     = contacts[pending_count:pending_count + existing_count],
        migration_contacts    = contacts[pending_count + existing_count:],
        generation            = bytes_to_int(generation_bytes),
        bring_online_on_login = _decode_relay_boolean(login_online_bytes, label='login-online setting'),
        timezone_name         = timezone_name,
        schedule              = schedule)

    return record, next_offset


def _decode_setup_header(payload: bytes) -> tuple[BoolAllowContactRequests, int, bytes]:
    """Validate the request policy and profile count."""
    validate_bytes(payload, label='relay_profile_setup', min_length=RELAY_PROFILE_SETUP_HEADER_LENGTH)
    allow_bytes, count_bytes, records = separate_headers(
        payload, [FieldLength.ENCODED_BOOLEAN, FieldLength.ENCODED_INTEGER])

    allow_requests = BoolAllowContactRequests(_decode_relay_boolean(allow_bytes, label='contact-request setting'))
    profile_count  = bytes_to_int(count_bytes)
    if profile_count > MAX_RELAY_SETUP_PROFILES:
        raise ValidationError('Relay setup profile count exceeds its bound.')
    return allow_requests, profile_count, records


def _decode_encrypted_profiles(records: bytes, profile_count: int) -> list[tuple[OnionPublicKeyProfile, bytes]]:
    """Read bounded, distinct profile identities and their encrypted setup records."""
    envelopes : list[tuple[OnionPublicKeyProfile, bytes]] = []
    seen      : set[OnionPublicKeyProfile]                = set()

    offset        = 0
    prefix_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY + FieldLength.ENCODED_INTEGER
    aead_overhead = KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG
    min_size      = RELAY_PROFILE_RECORD_FIXED_LENGTH + aead_overhead
    max_size      = min_size + MAX_RELAY_SETUP_CONTACTS_PER_PROFILE * FieldLength.ONION_ADDRESS

    for _ in range(profile_count):
        prefix = records[offset:offset + prefix_length]
        validate_bytes(prefix, label='encrypted_profile_header', is_length=prefix_length)
        identity, size_bytes = separate_headers(prefix, [CryptoVarLength.ONION_SERVICE_PUBLIC_KEY])

        profile_id = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(identity))
        size       = bytes_to_int(size_bytes)
        offset    += prefix_length
        if profile_id in seen or not min_size <= size <= max_size or offset + size > len(records):
            raise ValidationError('Invalid encrypted Relay profile record.')
        envelopes.append((profile_id, records[offset:offset + size]))
        seen.add(profile_id)
        offset += size

    if offset != len(records):
        raise ValidationError('Relay profile setup snapshot contained trailing bytes.')
    return envelopes


class DatagramRelaySetupProfiles(DatagramRelayCommand):
    """
    Carry one atomic Relay setup snapshot for zero or more local profiles.

    Encrypt each profile record under its separately delivered Buffer key.
    Buffer keys travel only through the unlogged bootstrap datagram and are
    never serialized inside this snapshot.

    This datagram exports the Tor Onion Service's private key and
    list of Onion Service public keys of contacts, of a single TFC
    profile, to Relay Program on Networked Computer.

    The Onion Service private key is not intended to be used by the
    Transmitter Program. Because the Networked Computer we are exporting
    it to might not store data (e.g. Tails OS without persistence), we
    use the trusted Source Computer to generate the private key and
    store it safely. The private key is needed by Tor on Networked
    Computer to start the Onion Service.

    Exporting this private key does not endanger message confidentiality
    because TFC uses a separate key exchange with separate private keys
    to create the symmetric keys that protect the messages. Those secret
    keys are never exported to the Networked Computer.

    Access to this key does not give an attacker any information other
    than the v3 Onion Address. However, if they have compromised Relay
    Program to gain access to the key, they can see its public part
    anyway.

    This key is used by Tor to sign Diffie-Hellman public keys used when
    clients of contacts connect to the Onion Service. Thus, this key
    can't be used to decrypt traffic retrospectively.

    The worst possible case in the situation of Onion Service key compromise
    is, the key allows the attacker to start their own copy of the user's
    Onion Service.

    This does not allow impersonating as the user however, because the
    attacker is not in possession of keys that allow them to create
    valid ciphertexts. Even if they inject TFC public keys to conduct a
    MITM attack, that attack will be detected during the fingerprint
    comparison phase.

    In addition to the private key, the Onion Service data packet also
    transmits the list of Onion Service public keys of existing and
    pending contacts to the Relay Program. Also included is the setting
    that determines whether contact requests are allowed. Bundling
    everything in single packet minimizes the confirmation code overhead.

    Trusted profile names are never included in this Relay-visible snapshot.
    """

    def __init__(self,
                 *,
                 profiles               : tuple[RelayProfileSetupRecord, ...],
                 allow_contact_requests : BoolAllowContactRequests,
                 timestamp              : O[datetime] = None,
                 ) -> None:
        """Create one complete, bounded Relay profile snapshot."""
        self._validate_fields(profiles               = profiles,
                              allow_contact_requests = allow_contact_requests,
                              timestamp              = timestamp)

        self.__profiles               = profiles
        self.__allow_contact_requests = allow_contact_requests
        self._timestamp               = timestamp

    @staticmethod
    def _validate_fields(*,
                         profiles               : tuple[RelayProfileSetupRecord, ...],
                         allow_contact_requests : BoolAllowContactRequests,
                         timestamp              : O[datetime],
                         ) -> None:
        """Validate one complete Relay profile snapshot."""
        if not isinstance(profiles, tuple):
            raise ValidationError('Relay setup profiles must be a tuple.')
        if len(profiles) > MAX_RELAY_SETUP_PROFILES:
            raise ValidationError('Relay setup profile count exceeds its bound.')
        if not all(isinstance(profile, RelayProfileSetupRecord) for profile in profiles):
            raise ValidationError('Relay setup snapshot contained an invalid profile record.')
        if not isinstance(allow_contact_requests, bool):
            raise ValidationError('Relay setup contact-request setting must be boolean.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Relay profile setup snapshot had an invalid timestamp.')

        profile_pub_keys = tuple(profile.profile_pub_key for profile in profiles)
        if len(set(profile_pub_keys)) != len(profile_pub_keys):
            raise ValidationError('Relay setup snapshot contained a duplicate local profile.')

    @property
    def profiles(self) -> tuple[RelayProfileSetupRecord, ...]:
        """Return the complete ordered profile snapshot."""
        return self.__profiles

    @property
    def allow_contact_requests(self) -> BoolAllowContactRequests:
        """Return whether Relay may accept contact requests."""
        return self.__allow_contact_requests

    @property
    def timestamp(self) -> O[datetime]:
        """Return the receive timestamp when the snapshot came from the wire."""
        return self._timestamp

    def _to_payload_bytes(self) -> bytes:
        """Serialize the header-stripped setup snapshot payload."""
        header  = bool_to_bytes(self.__allow_contact_requests) + int_to_bytes(len(self.__profiles))
        records = []
        for index, profile in enumerate(self.__profiles):
            associated_data = DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES + header + int_to_bytes(index)
            records.append(profile.serialize(associated_data))
        return header + b''.join(records)

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the complete snapshot for the Transmitter-to-Relay boundary."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.ONION_SERVICE_SETUP_PROFILES
                + self._to_payload_bytes())

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           buffer_key     : O[BufferKey] = None,
                           ) -> Self:
        """Authenticate every profile using the key delivered by the unlogged bootstrap."""
        allow_requests, profile_count, records = _decode_setup_header(datagram_bytes)

        envelopes = _decode_encrypted_profiles(records, profile_count)
        header    = datagram_bytes[:RELAY_PROFILE_SETUP_HEADER_LENGTH]

        profiles: list[RelayProfileSetupRecord] = []
        for index, (profile_id, ciphertext) in enumerate(envelopes):
            if buffer_key is None:
                raise ValidationError('Relay Buffer key has not arrived; resend initial Relay setup.')
            associated_data = (DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES
                               + header + int_to_bytes(index) + profile_id.public_bytes_raw)
            profile = RelayProfileSetupRecord.from_encrypted_bytes(buffer_key, profile_id, ciphertext, associated_data)
            profiles.append(profile)
        return cls(profiles=tuple(profiles), allow_contact_requests=allow_requests, timestamp=timestamp)

    @staticmethod
    def validate_cached_payload(datagram_bytes: bytes) -> None:
        """Validate encrypted cache framing; Relay authenticates the opaque records."""
        _allow_requests, profile_count, records = _decode_setup_header(datagram_bytes)
        _decode_encrypted_profiles(records, profile_count)
