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

import os
import time

from typing import Iterator, Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.profile import disabled_weekly_schedule, Profile, PROFILE_RECORD_LENGTH
from src.common.exceptions import ValidationError
from src.common.statics import DBName
from src.common.types_custom import BoolReplaceDB, IntMaxNumberOfProfiles, IntOrderNo, IntOrderNoPinned, StrOnionAddressUser
from src.common.utils.strings import split_byte_string
from src.common.utils.validators import validate_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.db_buffer_key import RelayBufferKeyDB

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings


DEFAULT_MAX_PROFILES = 300


class ProfileList:
    """Manage Source-authoritative profiles and their encrypted storage.

    The database stores one fixed-length record for every configured profile
    slot. Real profiles appear first in display order and the remaining slots
    contain zero bytes. This padding hides the number of profiles. The record
    length and configured capacity fully determine the plaintext layout, so the
    database needs no metadata header.

    Active selection, Relay delivery state, and confirmation codes only describe
    the current process run and are therefore not persisted.
    """

    def __init__(self,
                 master_key : 'MasterKey',
                 settings   : 'Settings',
                 database   : O[TFCEncryptedDatabase] = None,
                 ) -> None:
        """Load the profile collection or create its initial default profile."""
        profile_database = (database if database is not None else
                            TFCEncryptedDatabase(DBName.ONION_DB, master_key, settings.program_id))

        self.__max_profiles       : IntMaxNumberOfProfiles                        = settings.max_number_of_profiles
        self.__database           : TFCEncryptedDatabase                          = profile_database
        self.__profiles           : dict[OnionPublicKeyProfile, Profile]          = {}
        self.__confirmation_codes : dict[OnionPublicKeyProfile, ConfirmationCode] = {}
        self.__delivered          : set[OnionPublicKeyProfile]                    = set()
        self.__active_profile_id  : O[OnionPublicKeyProfile]                      = None

        if os.path.isfile(self.__database.path_to_db):
            plaintext       = self.__database.load_database()
            stored_capacity = self._load_profiles(plaintext)
            if stored_capacity != self.__max_profiles:
                self.store_profiles()
        else:
            self.create_profile('Default', created_at=0)

    def __iter__(self) -> Iterator[Profile]:
        """Iterate over profiles in their stable display order."""
        yield from sorted(self.__profiles.values(), key=lambda profile: profile.order_no)

    def __len__(self) -> int:
        """Return the number of real profiles in the collection."""
        return len(self.__profiles)

    @property
    def active_profile(self) -> Profile:
        """Return the active trusted profile."""
        if self.__active_profile_id is None:
            raise ValidationError('No active profile is available.')
        return self.__profiles[self.__active_profile_id]

    @property
    def active_profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the stable identity of the active profile."""
        return self.active_profile.profile_pub_key

    def get_profile(self, profile_pub_key: OnionPublicKeyProfile) -> Profile:
        """Return one profile by stable identity."""
        return self.__profiles[profile_pub_key]

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return profile identities in their configured order."""
        return tuple(profile.profile_pub_key for profile in self)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Profile Management                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def create_profile(self,
                       name           : str,
                       *,
                       created_at     : O[int] = None,
                       desired_online : bool   = False,
                       ) -> Profile:
        """Create and persist a profile, selecting it when the list was empty."""
        if len(self) >= self.__max_profiles:
            raise ValidationError('Maximum number of profiles has been reached.')
        self._require_unique_name(name)

        profile = Profile(name                  = name,
                          onion_private_key     = OnionServicePrivateKey(),
                          desired_online        = desired_online,
                          bring_online_on_login = True,
                          timezone_name         = 'UTC',
                          schedule              = disabled_weekly_schedule(),
                          created_at            = int(time.time()) if created_at is None else created_at,
                          order_no              = IntOrderNo(len(self)),
                          generation            = 0,
                          order_no_pinned       = IntOrderNoPinned(0))
        self._insert(profile)
        if self.__active_profile_id is None:
            self.__active_profile_id = profile.profile_pub_key
        self.store_profiles()
        return profile

    def reassign_order_numbers(self,
                               profile_ids : list[OnionPublicKeyProfile],
                               *,
                               pinned      : bool = False,
                               ) -> None:
        """Validate a complete normal order or pinned subset and persist it."""
        known = set(self.profile_pub_keys())
        if len(set(profile_ids)) != len(profile_ids) or not set(profile_ids) <= known:
            raise ValidationError('Profile order contained duplicate or unknown profiles.')
        if not pinned and set(profile_ids) != known:
            raise ValidationError('Profile order must contain every profile exactly once.')

        if pinned:
            for profile in self:
                profile.order_no_pinned = IntOrderNoPinned(0)

        for index, profile_id in enumerate(profile_ids, start=1 if pinned else 0):
            profile = self.get_profile(profile_id)
            if pinned:
                profile.order_no_pinned = IntOrderNoPinned(index)
            else:
                profile.order_no = IntOrderNo(index)
        self.store_profiles()

    def rename(self, profile_pub_key: OnionPublicKeyProfile, new_name: str) -> None:
        """Rename one profile without changing its identity."""
        profile = self.get_profile(profile_pub_key)

        self._require_unique_name(new_name, exclude=profile_pub_key)
        profile.name = Profile.validate_name(new_name)
        profile.generation += 1
        self.store_profiles()

    def delete(self, profile_pub_key: OnionPublicKeyProfile) -> Profile:
        """Delete one profile while always retaining at least one identity."""
        if len(self) == 1:
            raise ValidationError('The last profile cannot be deleted.')

        deleted = self.__profiles.pop(profile_pub_key)
        self.__confirmation_codes.pop(profile_pub_key, None)
        self.__delivered.discard(profile_pub_key)

        for order, profile in enumerate(self):
            profile.order_no = IntOrderNo(order)

        pinned = sorted((profile for profile in self if profile.order_no_pinned),
                        key=lambda profile_: profile_.order_no_pinned)
        for order, profile in enumerate(pinned, start=1):
            profile.order_no_pinned = IntOrderNoPinned(order)

        if self.__active_profile_id == profile_pub_key:
            self.__active_profile_id = next(iter(self)).profile_pub_key

        self.store_profiles()
        return deleted

    def set_active(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Select an existing profile without changing cryptographic routing."""
        self.get_profile(profile_pub_key)
        self.__active_profile_id = profile_pub_key

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Relay Delivery State                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def confirmation_code(self, profile_pub_key: OnionPublicKeyProfile) -> ConfirmationCode:
        """Return the current Relay setup confirmation code for one profile."""
        self.get_profile(profile_pub_key)
        return self.__confirmation_codes[profile_pub_key]

    def is_delivered(self, profile_pub_key: OnionPublicKeyProfile) -> bool:
        """Return whether this process run confirmed Relay setup for a profile."""
        self.get_profile(profile_pub_key)
        return profile_pub_key in self.__delivered

    @property
    def has_delivered_profiles(self) -> bool:
        """Return whether this process run has confirmed its Relay setup channel."""
        return bool(self.__delivered)

    def mark_delivered(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Mark one profile delivered and rotate its setup confirmation code."""
        self.get_profile(profile_pub_key)
        self.__delivered.add(profile_pub_key)
        self.__confirmation_codes[profile_pub_key] = ConfirmationCode.generate()

    def mark_snapshot_delivered(self) -> None:
        """Mark every profile in the confirmed atomic Relay snapshot delivered."""
        for profile_pub_key in self.profile_pub_keys():
            self.mark_delivered(profile_pub_key)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile Record Validation                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _insert(self, profile: Profile) -> None:
        """Insert one validated profile without writing the database."""
        profile_pub_key = profile.profile_pub_key
        if profile_pub_key in self.__profiles:
            raise ValidationError('Duplicate OnionPublicKeyProfile in profile database.')
        if any(existing.onion_address == profile.onion_address for existing in self.__profiles.values()):
            raise ValidationError('Duplicate Onion Service key in profile database.')

        self._require_unique_name(profile.name)
        self.__profiles[profile_pub_key] = profile
        self.__confirmation_codes[profile_pub_key] = ConfirmationCode.generate()

    def _require_unique_name(self, name: str, exclude: O[OnionPublicKeyProfile] = None) -> None:
        """Reject a profile name already used by another local profile."""
        casefolded_name = Profile.validate_name(name).casefold()
        duplicate       = any(profile.profile_pub_key != exclude and profile.name.casefold() == casefolded_name
                              for profile in self.__profiles.values())
        if duplicate:
            raise ValidationError('Profile names must be unique.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Profile Database Storage                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def store_profiles(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Store the padded profile collection in the encrypted database.

        One profile record contains 2,182 bytes. For capacity `C`, the plaintext
        contains `C * 2,182` bytes. With the default capacity of 300 profiles,
        this is `300 * 2,182 = 654,600` bytes. The encrypted file adds a 24-byte
        nonce and a 16-byte authentication tag, making its default total size
        654,640 bytes.
        """
        self.__database.store_database(self.serialize(), replace)

    def serialize(self) -> bytes:
        """Serialize real profiles followed by zero-record padding."""
        if not 1 <= len(self) <= self.__max_profiles:
            raise ValidationError('Profile count exceeds the configured database capacity.')

        profile_records = b''.join(profile.serialize() for profile in self)
        padding_records = bytes((self.__max_profiles - len(self)) * PROFILE_RECORD_LENGTH)

        return profile_records + padding_records

    def _load_profiles(self, plaintext: bytes) -> int:
        """Load and validate one padded profile collection.

        The returned capacity is derived from the plaintext length. It is used
        only to resize the padding after a configured capacity change; no older
        database layout is accepted.
        """
        # Derive the stored capacity from the complete fixed-length record array.
        validate_bytes(plaintext,
                       min_length    = PROFILE_RECORD_LENGTH,
                       len_is_mul_of = PROFILE_RECORD_LENGTH)

        serialized_profiles = split_byte_string(plaintext, PROFILE_RECORD_LENGTH)
        stored_capacity     = len(serialized_profiles)
        padding_started     = False
        empty_record        = bytes(PROFILE_RECORD_LENGTH)

        # Decode real records and require every zero-padding record to trail them.
        for serialized_profile in serialized_profiles:
            if serialized_profile == empty_record:
                padding_started = True
                continue
            if padding_started:
                raise ValidationError('Profile database contained non-empty padding.')

            self._insert(Profile.deserialize(serialized_profile))

        # Check the profile count and consecutive positions before selecting the active profile.
        if not self.__profiles:
            raise ValidationError('Profile database did not contain a profile.')
        if len(self) > self.__max_profiles:
            raise ValidationError('Profile database exceeds configured capacity.')

        expected_orders = set(range(len(self)))
        stored_orders   = {profile.order_no for profile in self.__profiles.values()}
        if stored_orders != expected_orders:
            raise ValidationError('Profile database ordering metadata is invalid.')

        self.__active_profile_id = next(iter(self)).profile_pub_key
        return stored_capacity

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Profile Database Rekeying                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Write the complete profile collection under a replacement master key."""
        self.__database.rekey_to_temp_db(new_master_key, self.serialize(), migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Atomically activate a previously rekeyed profile database."""
        self.__database.migrate_to_rekeyed_db()


class OnionService:
    """Expose the active profile's Onion Service state.

    `ProfileList` owns each profile's persistent Ed25519 private key. A separate
    database holds the Relay Buffer key shared by all profiles. This facade keeps
    active-profile operations concise for call sites that need one Onion Service.

    TFC generates the private keys on the Source Computer so an amnesic Networked
    Computer does not lose the long-term Onion Service identities between
    sessions. These keys must be delivered to the Networked Computer and therefore
    do not share the stronger isolation of message and header keys that never
    leave the Source or Destination Computer.
    """

    def __init__(self, master_key: 'MasterKey', settings: 'Settings') -> None:
        """Create the profile collection exposed through this active facade."""
        self.__profiles      : ProfileList      = ProfileList(master_key, settings)
        self.__buffer_key_db : RelayBufferKeyDB = RelayBufferKeyDB(master_key)

    @property
    def profiles(self) -> ProfileList:
        """Return the Source-authoritative profile collection."""
        return self.__profiles

    @property
    def buffer_key_db(self) -> RelayBufferKeyDB:
        """Return the separately encrypted Relay key database for master rekeying."""
        return self.__buffer_key_db

    @property
    def onion_private_key(self) -> OnionServicePrivateKey:
        """Return the active profile's Onion Service private key."""
        return self.__profiles.active_profile.onion_private_key

    @property
    def buffer_key(self) -> BufferKey:
        """Return the persistent Relay storage key."""
        return self.__buffer_key_db.buffer_key

    @property
    def onion_pub_key_user(self) -> OnionPublicKeyProfile:
        """Return the active profile's Onion Service public key."""
        return self.onion_private_key.onion_pub_key

    @property
    def onion_addr_user(self) -> StrOnionAddressUser:
        """Return the active profile's full Onion Service address."""
        return StrOnionAddressUser(self.__profiles.active_profile.onion_address)

    @property
    def short_addr_user(self) -> str:
        """Return the active profile's abbreviated Onion Service address."""
        return self.onion_private_key.short_addr

    @property
    def confirmation_code(self) -> ConfirmationCode:
        """Return the active profile's Relay setup confirmation code."""
        return self.__profiles.confirmation_code(self.__profiles.active_profile_pub_key)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Delivery Status                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def is_delivered(self) -> bool:
        """Return whether Relay confirmed the active profile during this run."""
        return self.__profiles.is_delivered(self.__profiles.active_profile_pub_key)

    def mark_delivered(self) -> None:
        """Record Relay confirmation for the active profile."""
        self.__profiles.mark_delivered(self.__profiles.active_profile_pub_key)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile Database Rekeying                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Write the profile collection under a replacement master key."""
        self.__profiles.rekey_to_temp_db(new_master_key, migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Atomically activate the rekeyed profile database."""
        self.__profiles.migrate_to_rekeyed_db()
