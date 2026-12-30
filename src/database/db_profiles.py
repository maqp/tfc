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

from typing import Iterator, Optional as O, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.profile import PROFILE_REPLICA_RECORD_LENGTH, ProfileReplica
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DBName, SettingLimitsInt
from src.common.types_custom import BoolReplaceDB, IntMaxNumberOfProfiles, IntOrderNo, IntOrderNoPinned
from src.common.utils.strings import separate_header, split_byte_string
from src.common.utils.validators import validate_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.rekeying import DatabaseRekeying

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings


MIN_PROFILE_CAPACITY             = 1
MAX_PROFILE_CAPACITY             = SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX
PROFILE_REPLICA_ACTIVE_ID_LENGTH = int(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)


class ProfileDirectory:
    """\
    ProfileDirectory manages Receiver's ProfileReplica objects and stores
    them in an encrypted database.

    ProfileReplica objects contain the profile name, public identity,
    display order, and generation. They do not contain Onion Service
    private keys or BufferKeys. Before encryption, the database is padded
    with empty records up to the `max_number_of_profiles` setting. This
    prevents the encrypted database size from revealing the number of
    profiles.

    The plaintext begins with the active 32-byte OnionPublicKeyProfile followed by one
    fixed-length record for every profile slot. The record array determines
    the stored capacity, so the database needs no metadata header. Online
    statuses reported by Relay are kept in memory and are not written to
    the database.

    The ProfileDirectory object also provides methods with human-readable
    names for making queries to the database.
    """

    def __init__(self,
                 master_key : 'MasterKey',
                 settings   : 'Settings',
                 database   : O[TFCEncryptedDatabase] = None,
                 ) -> None:
        """Create a new ProfileDirectory object."""
        configured_capacity = settings.max_number_of_profiles
        if (not isinstance(configured_capacity, int)
                or isinstance(configured_capacity, bool)
                or not MIN_PROFILE_CAPACITY <= configured_capacity <= MAX_PROFILE_CAPACITY):
            raise ValidationError(
                f'Maximum profile count must be between {MIN_PROFILE_CAPACITY} and {MAX_PROFILE_CAPACITY}.')

        profile_database = (database if database is not None else
                            TFCEncryptedDatabase(DBName.ONION_DB, master_key, settings.program_id))

        self.__max_profiles      : IntMaxNumberOfProfiles                        = IntMaxNumberOfProfiles(configured_capacity)
        self.__database          : TFCEncryptedDatabase                          = profile_database
        self.__profiles          : dict[OnionPublicKeyProfile, ProfileReplica]   = {}
        self.__active_profile_id : O[OnionPublicKeyProfile]                      = None
        self.__observed_online   : dict[OnionPublicKeyProfile, tuple[bool, int]] = {}

        if os.path.isfile(self.__database.path_to_db):
            stored_capacity = self._load_profiles(self.__database.load_database())
            if stored_capacity != self.__max_profiles:
                self.store_profiles()
        else:
            self.store_profiles()

    def __iter__(self) -> Iterator[ProfileReplica]:
        """Iterate over ProfileReplica objects in their display order."""
        yield from sorted(self.__profiles.values(), key=lambda profile: profile.order_no)

    def __len__(self) -> int:
        """Return the number of ProfileReplica objects in the directory."""
        return len(self.__profiles)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Setters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_profile_update(self, migration: DatabaseRekeying) -> None:
        """Stage directory writes beside the dependent partition updates."""
        self.__database.begin_profile_update(migration)

    def end_profile_update(self) -> None:
        """Restore ordinary directory writes after the update has stopped."""
        self.__database.end_profile_update()

    def apply_snapshot(self,
                       profiles               : tuple[ProfileReplica, ...],
                       active_profile_pub_key : OnionPublicKeyProfile,
                       ) -> None:
        """Replace the directory with a profile snapshot and write it to the database."""
        replacement       = self._validated_snapshot(profiles, active_profile_pub_key)
        previous_profiles = self.__profiles
        previous_active   = self.__active_profile_id

        self.__profiles          = replacement
        self.__active_profile_id = active_profile_pub_key
        try:
            self.store_profiles()
        except Exception:
            self.__profiles          = previous_profiles
            self.__active_profile_id = previous_active
            raise

        self.__observed_online = {profile_pub_key: state for profile_pub_key, state in self.__observed_online.items()
                                  if profile_pub_key in replacement}

    def reassign_order_numbers(self,
                               profile_ids : list[OnionPublicKeyProfile],
                               *,
                               pinned      : bool = False,
                               ) -> None:
        """Validate a complete normal order or pinned subset and persist replicas."""
        known = set(self.profile_pub_keys())
        if len(set(profile_ids)) != len(profile_ids) or not set(profile_ids) <= known:
            raise ValidationError('Profile order contained duplicate or unknown profiles.')
        if not pinned and set(profile_ids) != known:
            raise ValidationError('Profile order must contain every profile exactly once.')

        positions = {profile_id: index for index, profile_id in enumerate(profile_ids, start=1 if pinned else 0)}

        replacements = []
        for profile in self:
            normal_order = profile.order_no if pinned else IntOrderNo(positions[profile.profile_pub_key])
            pinned_order = IntOrderNoPinned(positions.get(profile.profile_pub_key, 0)) if pinned else profile.order_no_pinned
            replacements.append(ProfileReplica(profile.profile_pub_key,
                                                profile.name,
                                                normal_order,
                                                profile.generation,
                                                pinned_order))
        self.apply_snapshot(tuple(replacements), self.active_profile.profile_pub_key)

    def add_profile(self, profile: ProfileReplica) -> None:
        """Add a ProfileReplica object to the directory and write changes to the database."""
        if not isinstance(profile, ProfileReplica):
            raise ValidationError('Receiver profile creation contained an invalid record.')
        if profile.profile_pub_key in self.__profiles:
            raise ValidationError('Receiver profile already exists.')

        profiles = tuple(self) + (profile,)
        active_profile_pub_key = self.__active_profile_id or profile.profile_pub_key
        self.apply_snapshot(profiles, active_profile_pub_key)

    def rename_profile(self, profile_pub_key: OnionPublicKeyProfile, name: str, generation: int) -> None:
        """Rename the specified profile and write changes to the database."""
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 0:
            raise ValidationError('Receiver profile generation must be a non-negative integer.')

        current = self.get_profile(profile_pub_key)
        if generation <= current.generation:
            raise ValidationError('Receiver profile rename generation is stale.')

        replacement = ProfileReplica(profile_pub_key = profile_pub_key,
                                     name            = name,
                                     order_no        = current.order_no,
                                     generation      = generation,
                                     order_no_pinned = current.order_no_pinned)
        profiles = tuple(replacement if profile.profile_pub_key == profile_pub_key else profile
                         for profile in self)
        self.apply_snapshot(profiles, self.active_profile.profile_pub_key)

    def select_profile(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Select the specified profile for the current Receiver process."""
        self.get_profile(profile_pub_key)
        self.__active_profile_id = profile_pub_key

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Deleters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_profile(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Remove the specified profile and write changes to the database.

        The final profile cannot be removed from the directory.
        """
        self.get_profile(profile_pub_key)
        remaining_profiles = tuple(profile for profile in self
                                   if profile.profile_pub_key != profile_pub_key)
        if not remaining_profiles:
            raise ValidationError('Receiver cannot delete its last profile.')

        active_profile_pub_key = (remaining_profiles[0].profile_pub_key
                                  if self.__active_profile_id == profile_pub_key
                                  else self.active_profile.profile_pub_key)

        pinned_profiles = sorted((profile for profile in remaining_profiles if profile.order_no_pinned),
                                 key=lambda profile: profile.order_no_pinned)
        pinned_orders = {profile.profile_pub_key: IntOrderNoPinned(order)
                         for order, profile in enumerate(pinned_profiles, start=1)}

        reordered_profiles = tuple(ProfileReplica(profile_pub_key = profile.profile_pub_key,
                                                  name            = profile.name,
                                                  order_no        = IntOrderNo(order),
                                                  generation      = profile.generation,
                                                  order_no_pinned = pinned_orders.get(profile.profile_pub_key,
                                                                                      IntOrderNoPinned(0)))
                                   for order, profile in enumerate(remaining_profiles)
        )
        self.apply_snapshot(reordered_profiles, active_profile_pub_key)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Getters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def active_profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the ID of the active profile, if the directory is not empty."""
        return self.__active_profile_id

    @property
    def active_profile(self) -> ProfileReplica:
        """Return the active ProfileReplica object."""
        if self.__active_profile_id is None:
            raise ValidationError('No active Receiver profile is available.')
        return self.__profiles[self.__active_profile_id]

    def get_profile(self, profile_pub_key: OnionPublicKeyProfile) -> ProfileReplica:
        """Return the ProfileReplica object with the specified profile ID."""
        return self.__profiles[profile_pub_key]

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return profile IDs in their display order."""
        return tuple(profile.profile_pub_key for profile in self)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Relay Observation State                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_observed_status(self,
                              profile_pub_key : OnionPublicKeyProfile,
                              online          : bool,
                              generation      : int
                              ) -> bool:
        """Store a current or newer online status reported by Relay."""
        if (     not isinstance(profile_pub_key, OnionPublicKeyProfile)
              or not isinstance(online,     bool)
              or not isinstance(generation, int)
              or     isinstance(generation, bool)
              or generation < 0):
            return False

        previous = self.__observed_online.get(profile_pub_key)
        if previous is not None and generation < previous[1]:
            return False
        if profile_pub_key not in self.__profiles:
            if len(self.__observed_online) < self.__max_profiles:
                self.__observed_online[profile_pub_key] = (online, generation)
            return False

        profile = self.get_profile(profile_pub_key)
        if generation < profile.generation:
            return False

        self.__observed_online[profile_pub_key] = (online, generation)
        return True

    def observed_status(self, profile_pub_key: OnionPublicKeyProfile) -> O[bool]:
        """Return the latest online status reported by Relay for the specified profile."""
        self.get_profile(profile_pub_key)
        state = self.__observed_online.get(profile_pub_key)
        return None if state is None else state[0]

    def observed_status_snapshot(self) -> dict[OnionPublicKeyProfile, tuple[bool, int]]:
        """Return a copy of the Relay-reported profile statuses."""
        return dict(self.__observed_online)

    def restore_observed_statuses(self, statuses: dict[OnionPublicKeyProfile, tuple[bool, int]]) -> None:
        """Restore Relay-reported statuses after the GUI reopens its databases."""
        if not isinstance(statuses, dict):
            raise ValidationError('Receiver profile observations must be a mapping.')
        if len(statuses) > self.__max_profiles:
            raise ValidationError('Receiver profile observation count exceeds capacity.')

        for profile_pub_key, state in statuses.items():
            if not isinstance(profile_pub_key, OnionPublicKeyProfile):
                raise ValidationError('Receiver profile observation had an invalid OnionPublicKeyProfile.')
            if not isinstance(state, tuple) or len(state) != 2:
                raise ValidationError('Receiver profile observation had an invalid state.')
            online, generation = state
            if (not isinstance(online, bool)
                    or not isinstance(generation, int)
                    or isinstance(generation, bool)
                    or generation < 0):
                raise ValidationError('Receiver profile observation had invalid values.')

        self.__observed_online.clear()
        for profile_pub_key, (online, generation) in statuses.items():
            self.apply_observed_status(profile_pub_key, online, generation)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Profile Snapshot Validation                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _validated_snapshot(self,
                            profiles               : tuple[ProfileReplica, ...],
                            active_profile_pub_key : OnionPublicKeyProfile,
                            ) -> dict[OnionPublicKeyProfile, ProfileReplica]:
        """Validate a profile snapshot and return its profile-ID index."""
        if not isinstance(profiles, tuple):
            raise ValidationError('Receiver profile snapshot must be a tuple.')
        if not isinstance(active_profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Receiver active profile had an invalid OnionPublicKeyProfile.')
        if not profiles or len(profiles) > self.__max_profiles:
            raise ValidationError('Receiver profile snapshot count is invalid.')
        if not all(isinstance(profile, ProfileReplica) for profile in profiles):
            raise ValidationError('Receiver profile snapshot contained an invalid record.')

        profile_pub_keys = tuple(profile.profile_pub_key for profile in profiles)
        if len(set(profile_pub_keys)) != len(profile_pub_keys):
            raise ValidationError('Receiver profile snapshot contained duplicate IDs.')
        if len({profile.name.casefold() for profile in profiles}) != len(profiles):
            raise ValidationError('Receiver profile snapshot contained duplicate names.')
        if {profile.order_no for profile in profiles} != set(range(len(profiles))):
            raise ValidationError('Receiver profile snapshot ordering is invalid.')
        if active_profile_pub_key not in profile_pub_keys:
            raise ValidationError('Receiver active profile is absent from snapshot.')

        return {profile.profile_pub_key: profile for profile in profiles}

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Storage                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def store_profiles(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Write the profile directory to an encrypted database.

        One replica record contains 1,081 bytes. For capacity `C`, the plaintext
        size is `32 + C * 1,081` bytes. With the default capacity of 300 profiles,
        this is `32 + 300 * 1,081 = 324,332` bytes. The encrypted file adds a
        24-byte nonce and a 16-byte authentication tag, making its default total
        size 324,372 bytes.
        """
        self.__database.store_database(self.serialize(), replace)

    def serialize(self) -> bytes:
        """Serialize the active profile ID, ProfileReplica objects, and zero padding."""
        if not 0 <= len(self) <= self.__max_profiles:
            raise ValidationError('Receiver profile count exceeds database capacity.')
        if not self.__profiles and self.__active_profile_id is not None:
            raise ValidationError('Empty Receiver profile directory had an active profile.')
        if self.__profiles and self.__active_profile_id not in self.__profiles:
            raise ValidationError('Receiver active profile is absent from the directory.')

        active_profile_bytes = (bytes(PROFILE_REPLICA_ACTIVE_ID_LENGTH)
                                if self.__active_profile_id is None else self.__active_profile_id.public_bytes_raw)

        profile_records = b''.join(profile.serialize() for profile in self)
        padding_records = bytes((self.__max_profiles - len(self)) * PROFILE_REPLICA_RECORD_LENGTH)

        return active_profile_bytes + profile_records + padding_records

    def _load_profiles(self, plaintext: bytes) -> int:
        """Load ProfileReplica objects from decrypted database plaintext.

        The first 32 bytes contain the active profile ID. The remaining
        plaintext contains fixed-length ProfileReplica records followed by
        empty padding records. The returned capacity is derived from the
        number of records and is used only to resize the padding when the
        configured capacity changes.
        """
        validate_bytes(plaintext, min_length = PROFILE_REPLICA_ACTIVE_ID_LENGTH
                                               + PROFILE_REPLICA_RECORD_LENGTH)

        active_bytes, serialized_records = separate_header(plaintext, PROFILE_REPLICA_ACTIVE_ID_LENGTH)

        validate_bytes(serialized_records,
                       min_length    = PROFILE_REPLICA_RECORD_LENGTH,
                       len_is_mul_of = PROFILE_REPLICA_RECORD_LENGTH)

        stored_capacity = len(serialized_records) // PROFILE_REPLICA_RECORD_LENGTH

        if not MIN_PROFILE_CAPACITY <= stored_capacity <= MAX_PROFILE_CAPACITY:
            raise ValidationError('Receiver profile database capacity is invalid.')

        profiles        : list[ProfileReplica] = []
        padding_started : bool                 = False
        empty_record    : bytes                = bytes(PROFILE_REPLICA_RECORD_LENGTH)

        for serialized_profile in split_byte_string(serialized_records, PROFILE_REPLICA_RECORD_LENGTH):
            if serialized_profile == empty_record:
                padding_started = True
                continue
            if padding_started:
                raise ValidationError('Receiver profile database contained non-empty padding.')

            profiles.append(ProfileReplica.deserialize(serialized_profile))

        if not profiles:
            if any(active_bytes):
                raise ValidationError('Empty Receiver profile database had an active profile.')
            return stored_capacity

        if len(profiles) > self.__max_profiles:
            raise ValidationError('Receiver profile database exceeds configured capacity.')
        if not any(active_bytes):
            raise ValidationError('Receiver profile database had no active profile.')

        active_profile_pub_key   = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(active_bytes))
        self.__profiles          = self._validated_snapshot(tuple(profiles), active_profile_pub_key)
        self.__active_profile_id = active_profile_pub_key

        return stored_capacity

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Database Rekeying                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Rekey the database to a temporary file."""
        self.__database.rekey_to_temp_db(new_master_key, self.serialize(), migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Activate the rekeyed database."""
        self.__database.migrate_to_rekeyed_db()
