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

from typing import cast, Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.crypto.keys.pending_key import MIN_PENDING_KEY_RECORD_LENGTH, PendingKey
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import DBName, FieldLength, ProgramID, SettingLimitsInt
from src.common.types_custom import BoolReplaceDB
from src.common.utils.encoding import bytes_to_int, int_to_bytes
from src.common.utils.strings import separate_header
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase, TFCEncryptedDatabase
from src.database.size_limits import encrypted_database_size_limit

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import ProfileList
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings


PENDING_KEY_RECORD_COUNT_LENGTH = FieldLength.ENCODED_INTEGER


class PendingKeys:
    """Store and query profile-owned pending key exchanges.

    The plaintext contains an eight-byte record count followed by serialized
    ``PendingKey`` records in insertion order. ``PendingKey`` owns the contents
    and validation of each record; this class owns database framing, profile
    scope, indexing, persistence, and queries.
    """

    def __init__(self,
                 database_key    : 'MasterKey | BufferKey',
                 program_id      : ProgramID,
                 profiles        : O['ProfileList | ProfileDirectory']            = None,
                 database        : O[TFCBufferKeyDatabase | TFCEncryptedDatabase] = None,
                 profile_pub_key : O[OnionPublicKeyProfile]                       = None,
                 *,
                 settings        : O['Settings']                                  = None,
                 ) -> None:
        """Load the pending-key database or create an empty one."""
        if profile_pub_key is not None and not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Pending-key database owner had an invalid OnionPublicKeyProfile.')
        if isinstance(database_key, BufferKey) and profile_pub_key is None:
            raise ValidationError('Relay pending-key database requires a profile owner.')
        if not isinstance(database_key, BufferKey) and profiles is None:
            raise ValidationError('Transmitter pending-key database requires a profile directory.')

        if database is not None:
            pending_key_database = database
        elif isinstance(database_key, BufferKey):
            pending_key_database = TFCBufferKeyDatabase(
                profile_buffer_database_name(DBName.PENDING_KEYS, cast(OnionPublicKeyProfile, profile_pub_key)),
                database_key,
                program_id)
        else:
            pending_key_database = TFCEncryptedDatabase(DBName.PENDING_KEYS, database_key, program_id)

        self.__database                 : TFCBufferKeyDatabase | TFCEncryptedDatabase = pending_key_database
        self.__profiles                 : O[ProfileList | ProfileDirectory]           = profiles
        self.__database_profile_pub_key : O[OnionPublicKeyProfile]                    = profile_pub_key
        self.__pending_keys             : dict[WindowUID, PendingKey]                 = {}
        self.__settings                 : O['Settings']                               = settings

        if os.path.isfile(self.__database.path_to_db):
            self.__load_keys()
        else:
            self.store_keys()

    def _available_profile_ids(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return the identities in the attached trusted profile directory."""
        if self.__profiles is None:
            return ()
        return tuple(self.__profiles.profile_pub_keys())

    def _active_profile_id(self) -> O[OnionPublicKeyProfile]:
        """Return the selected Transmitter profile, if one is available."""
        if self.__profiles is None:
            return None
        return self.__profiles.active_profile_pub_key

    def _resolve_profile_id(self, profile_pub_key: O[OnionPublicKeyProfile]) -> OnionPublicKeyProfile:
        """Resolve and validate the owner for one database operation."""
        owner = profile_pub_key
        if owner is None:
            owner = self.__database_profile_pub_key
        if owner is None:
            owner = self._active_profile_id()
        if owner is None:
            raise ValidationError('Pending-key owner is required.')
        if not isinstance(owner, OnionPublicKeyProfile):
            raise ValidationError('Pending-key owner had an invalid OnionPublicKeyProfile.')
        if self.__database_profile_pub_key is not None and owner != self.__database_profile_pub_key:
            raise ValidationError('Pending-key owner does not match the Relay database profile.')

        available = self._available_profile_ids()
        if self.__profiles is not None and owner not in available:
            raise ValidationError('Pending-key owner is not present in the profile directory.')
        return owner

    def _validate_loaded_profile_id(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Reject records outside the configured database profile scope."""
        if self.__database_profile_pub_key is not None and profile_pub_key != self.__database_profile_pub_key:
            raise ValidationError('Pending-key database referenced another Relay profile.')
        available = self._available_profile_ids()
        if self.__profiles is not None and profile_pub_key not in available:
            raise ValidationError('Pending-key database referenced an unknown profile.')

    @staticmethod
    def _key_for_pending(pending: PendingKey) -> WindowUID:
        """Return the contact conversation key for a pending exchange."""
        return pending.conversation_id

    def _put(self, pending: PendingKey) -> None:
        """Insert or replace one validated in-memory pending-key record."""
        identity = self._key_for_pending(pending)
        if identity not in self.__pending_keys and len(self.__pending_keys) >= self._record_limit():
            raise ValidationError('Pending-key database exceeds the contact capacity.')
        self.__pending_keys[identity] = pending

    def _record_limit(self) -> int:
        """Derive the pending-exchange count from contact slots and profile owners."""
        contacts = (self.__settings.max_number_of_contacts if self.__settings is not None
                    else SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX)
        profiles = len(self._available_profile_ids()) if self.__profiles is not None else 1
        return int(profiles * contacts)

    def _get(self, address: str, profile_pub_key: O[OnionPublicKeyProfile] = None) -> O[PendingKey]:
        """Return one profile-scoped pending-key record, if present."""
        owner = self._resolve_profile_id(profile_pub_key)
        PendingKey.validate_address(address)
        conversation_id = WindowUID.for_profile_contact(
            owner, OnionPublicKeyContact.from_onion_address(address))
        return self.__pending_keys.get(conversation_id)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Pending-Key Records                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def add_hybrid_public_key(self,
                              address             : str,
                              x448_public_key     : str,
                              ml_kem_key_material : bytes,
                              is_new_key_exchange : bool                     = True,
                              profile_pub_key     : O[OnionPublicKeyProfile] = None,
                              ) -> None:
        """Store a contact's pending typed MLKEM1024-X448 public key."""
        owner = self._resolve_profile_id(profile_pub_key)
        self._put(PendingKey.from_hybrid_public_key(address,
                                                    x448_public_key,
                                                    ml_kem_key_material,
                                                    owner,
                                                    is_new_key_exchange))
        self.store_keys()

    def add_partial_public_key(self,
                               address         : str,
                               public_key_text : str,
                               encoding        : bytes,
                               profile_pub_key : O[OnionPublicKeyProfile] = None,
                               *,
                               persist         : bool                     = True,
                               ) -> None:
        """Replace a manual public-key draft, optionally deferring its disk write."""
        owner   = self._resolve_profile_id(profile_pub_key)
        current = self._get(address, owner)
        if current is not None and current.is_local_hybrid_state:
            pending = current.with_partial_public_key(public_key_text, encoding)
        else:
            pending = PendingKey.from_partial_public_key(address,
                                                         public_key_text,
                                                         encoding,
                                                         owner)

        self._put(pending)
        if persist:
            self.store_keys()

    def add_local_hybrid_key_state(self,
                                   address                        : str,
                                   public_key_text                : str,
                                   encoding                       : bytes,
                                   x448_private_key               : bytes,
                                   ml_kem_private_key             : bytes,
                                   local_ml_kem_key_material      : bytes,
                                   use_user_pubkey_and_contact_ct : bool,
                                   ml_kem_shared_secret           : bytes                    = b'',
                                   is_new_key_exchange            : bool                     = True,
                                   profile_pub_key                : O[OnionPublicKeyProfile] = None,
                                   *,
                                   persist                        : bool                     = True,
                                   ) -> None:
        """Replace private exchange state, optionally deferring its disk write."""
        owner = self._resolve_profile_id(profile_pub_key)
        self._put(PendingKey.from_local_hybrid_state(
            address                        = address,
            public_key_text                = public_key_text,
            encoding                       = encoding,
            x448_private_key               = x448_private_key,
            ml_kem_private_key             = ml_kem_private_key,
            local_ml_kem_key_material      = local_ml_kem_key_material,
            use_user_pubkey_and_contact_ct = use_user_pubkey_and_contact_ct,
            profile_pub_key                = owner,
            ml_kem_shared_secret           = ml_kem_shared_secret,
            is_new_key_exchange            = is_new_key_exchange))
        if persist:
            self.store_keys()

    def remove(self, address: str, profile_pub_key: O[OnionPublicKeyProfile] = None) -> None:
        """Remove pending key material for a TFC address."""
        pending = self._get(address, profile_pub_key)
        if pending is not None:
            del self.__pending_keys[self._key_for_pending(pending)]
            self.store_keys()

    def get(self,
            address         : str,
            profile_pub_key : O[OnionPublicKeyProfile
            ] = None) -> O[PendingKey]:
        """Return pending key material for a TFC address."""
        return self._get(address, profile_pub_key)

    def get_list_of_pending_keys(self) -> list[PendingKey]:
        """Return all pending-key records in storage order."""
        return list(self.__pending_keys.values())

    @property
    def max_bytes(self) -> O[int]:
        """Return the ciphertext ceiling for pending exchanges in the owned profiles."""
        profiles = len(self._available_profile_ids()) if self.__profiles is not None else 1
        return encrypted_database_size_limit(DBName.PENDING_KEYS,
                                              self.__database.program_id,
                                              settings      = self.__settings,
                                              profile_count = profiles)

    def store_keys(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Write the current profile-owned records to encrypted storage."""
        self.__database.store_database(self.__serialize(), replace)

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Rekey the Transmitter-side pending-key database to a temporary file."""
        if isinstance(self.__database, TFCEncryptedDatabase):
            self.__database.rekey_to_temp_db(new_master_key, self.__serialize(), migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Atomically activate the temporary Transmitter database after rekeying."""
        if isinstance(self.__database, TFCEncryptedDatabase):
            self.__database.migrate_to_rekeyed_db()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Plaintext Serialization                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __serialize(self) -> bytes:
        """Serialize the record count followed by ordered pending keys."""
        records = tuple(self.__pending_keys.values())
        return int_to_bytes(len(records)) + b''.join(record.serialize() for record in records)

    def __load_keys(self) -> None:
        """Load exactly the declared number of serialized pending keys."""
        plaintext = self.__database.load_database(max_bytes=self.max_bytes)
        if len(plaintext) < PENDING_KEY_RECORD_COUNT_LENGTH:
            raise CriticalError('Invalid pending-key database length.')

        count_bytes, serialized_records = separate_header(plaintext, PENDING_KEY_RECORD_COUNT_LENGTH)
        record_count                    = bytes_to_int(count_bytes)
        if (record_count > self._record_limit()
                or record_count > len(serialized_records) // MIN_PENDING_KEY_RECORD_LENGTH):
            raise CriticalError('Invalid pending-key database record count.')

        loaded: dict[WindowUID, PendingKey] = {}
        for _ in range(record_count):
            try:
                record_length                  = PendingKey.serialized_length(serialized_records)
                serialized, serialized_records = separate_header(serialized_records, record_length)
                pending                        = PendingKey.deserialize(serialized)
            except ValidationError as exc:
                raise CriticalError('Invalid pending-key database record.') from exc

            self._validate_loaded_profile_id(pending.profile_pub_key)
            identity = self._key_for_pending(pending)
            if identity in loaded:
                raise ValidationError('Pending-key database contained a duplicate identity.')
            loaded[identity] = pending

        if serialized_records:
            raise CriticalError('Pending-key database contained trailing data.')
        self.__pending_keys = loaded
