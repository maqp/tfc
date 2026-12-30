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
import struct
import time

from collections.abc import Callable
from pathlib import Path
from typing import cast, Optional as O, Protocol, TYPE_CHECKING, TypeGuard

from src.common.crypto.keys.key_set import KeySet
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.crypto.pt_ct import MessageAssemblyPacketUserPT
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, SoftError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DataDir, DBName, DummyID, FieldLength, HashRatchet, KeyDBMgmt, KeyLength, TFCSettingKey
from src.common.types_custom import BoolReplaceDB, IntMaxNumberOfContacts, IntRatchetOffset
from src.common.utils.encoding import bytes_to_int
from src.common.utils.io import ensure_dir
from src.common.utils.strings import separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.rekeying import DatabaseRekeying
from src.database.size_limits import encrypted_database_size_limit

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import MasterKeyRekeying
    from src.common.crypto.pt_ct import (
        MessageAssemblyPacketContactCT,
        MessageAssemblyPacketContactPT,
        MessageAssemblyPacketUserCT,
        MessageHeaderContactCT,
        MessageHeaderUserCT,
    )
    from src.common.entities.assembly_packet import MessageAssemblyPacket
    from src.common.queues import TxQueue
    from src.common.types_compound import KeyDBUpdateMasterKeyTuple, KeyStoreMgmt
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings


class ProfilePublicKeySource(Protocol):
    """Source of the profile public keys used to partition the key database."""

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return the known profile IDs in stable order."""
        ...


class KeyStore:
    """\
    KeyStore object manages TFC's KeySet objects and the storage of the
    objects in an encrypted database.

    The main purpose of this object is to manage the `self.keysets`-list
    that contains TFC's keys. The database is stored on disk in
    encrypted form. Prior to encryption, the database is padded with
    dummy KeySets. Every profile has an equally sized partition, so the
    dummy records hide both the number of actual KeySets and their
    distribution across profiles from the encrypted database size.

    The KeySet database is separated from contact database as traffic
    masking needs to update keys frequently with no risk of read/write
    queue blocking that occurs. This happens e.g., when an updated nick
    of contact is being stored in the database.
    """

    def __init__(self,
                 master_key            : 'MasterKey',
                 settings              : 'Settings',
                 profiles              : ProfilePublicKeySource,
                 database              : O[TFCEncryptedDatabase] = None,
                 *,
                 recover_pending_write : bool                    = True,
                 ) -> None:
        """Open the key store, recovering interrupted writes during startup."""
        self.__master_key       = master_key
        self.__settings         = settings
        self.__profile_pub_keys = tuple(profiles.profile_pub_keys())

        self.__database = (database if database is not None else
                           TFCEncryptedDatabase(DBName.KEY_STORE, master_key, settings.program_id))
        self.__key_sets : dict[WindowUID, KeySet] = {}

        ensure_dir(DataDir.USER_DATA)
        if os.path.isfile(self.__database.path_to_db) or (self.__profile_pub_keys and not recover_pending_write):
            load_database = (self.__database.load_database if recover_pending_write
                             else self.__database.load_committed_database)
            self.__load_keys(load_database(max_bytes=self.max_bytes))
        elif self.__profile_pub_keys:
            # Receiver has no key partitions until its authenticated profile
            # snapshot arrives, so there is no plaintext database to protect yet.
            self.store_keys()

    def _available_profile_ids(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return the profile IDs represented by padded database partitions."""
        return self.__profile_pub_keys

    @staticmethod
    def _key_for_keyset(key_set: KeySet) -> WindowUID:
        """Return the contact conversation identifier used as a dictionary key."""
        return WindowUID.for_profile_contact(key_set.onion_pub_key_profile,
                                             key_set.onion_pub_key_contact)

    def _get_keyset(self,
                    contact_pub_key : OnionPublicKeyContact,
                    profile_pub_key : OnionPublicKeyProfile,
                    ) -> KeySet:
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise ValidationError('Keyset lookup requires a contact public key.')
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Keyset lookup requires a profile public key.')
        if profile_pub_key not in self._available_profile_ids():
            raise ValidationError('Keyset owner is not present in the profile directory.')
        return self.__key_sets[WindowUID.for_profile_contact(profile_pub_key, contact_pub_key)]


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Cryptographic Services                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    # ───────────────────────────── Encrypt and Sign ─────────────────────────────

    def encrypt_and_sign_message(self,
                                 assembly_packet : 'MessageAssemblyPacket',
                                 contact_pub_key : OnionPublicKeyContact,
                                 profile_pub_key : OnionPublicKeyProfile,
                                 ) -> tuple['MessageHeaderUserCT', 'MessageAssemblyPacketUserCT']:
        """Encrypt and sign message (text or file) to contact."""
        from src.common.entities.assembly_packet import MessageAssemblyPacket
        if not isinstance(assembly_packet, MessageAssemblyPacket):
            raise CriticalError('The plaintext was not MessageAssemblyPacket')
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise CriticalError('The public key was not OnionPublicKeyContact')

        key_set    = self._get_keyset(contact_pub_key, profile_pub_key)
        header_key = cast(O[HeaderKeyUser], key_set.tx_hk)

        if header_key is None:
            raise CriticalError('Missing header encryption key for outgoing packets')
        if key_set.tx_rk is None:
            raise CriticalError('Missing ratchet encryption key for outgoing packets')

        plaintext         = MessageAssemblyPacketUserPT(assembly_packet.raw_bytes)
        encrypted_message = key_set.tx_rk.encrypt_and_sign(plaintext)
        harac_in_bytes    = key_set.tx_rk.ratchet_plaintext
        key_set.tx_rk     = key_set.tx_rk.next_key()
        self.store_keys()

        encrypted_harac = header_key.encrypt_and_sign(harac_in_bytes)

        return encrypted_harac, encrypted_message


    # ───────────────────────── Authenticate and Decrypt ─────────────────────────

    # ┌────────────────┐
    # │ Header Packets │
    # └────────────────┘

    # Outgoing
    def auth_and_decrypt_sent_packet_header(self,
                                            contact_pub_key : OnionPublicKeyContact,
                                            profile_pub_key : OnionPublicKeyProfile,
                                            nonce_ct_tag    : 'MessageHeaderUserCT',
                                            ) -> IntRatchetOffset:
        """Auth and decrypt header of packet to/from contact."""
        key_set    = self._get_keyset(contact_pub_key, profile_pub_key)
        header_key = cast(O[HeaderKeyUser], key_set.tx_hk)

        if header_key is None:
            raise CriticalError('Missing header decryption key for outgoing packets')
        if key_set.tx_rk is None:
            raise CriticalError('Missing ratchet key for outgoing packets')

        message_header_pt = header_key.auth_and_decrypt(nonce_ct_tag)

        try:
            purp_ratchet_state = bytes_to_int(message_header_pt.pt_bytes)
        except (ValueError, struct.error):
            raise SoftError(f'Failed to convert hash ratchet bytes to int.')

        return IntRatchetOffset(purp_ratchet_state - key_set.tx_rk.ratchet_state.value)

    # Incoming
    def auth_and_decrypt_received_packet_header(self,
                                                contact_pub_key : OnionPublicKeyContact,
                                                profile_pub_key : OnionPublicKeyProfile,
                                                nonce_ct_tag    : 'MessageHeaderContactCT',
                                                ) -> IntRatchetOffset:
        """Auth and decrypt assembly packet received from contact."""
        key_set    = self._get_keyset(contact_pub_key, profile_pub_key)
        header_key = cast(O[HeaderKeyContact], key_set.rx_hk)

        if header_key is None:
            raise CriticalError('Missing header decryption key for incoming packets')
        if key_set.rx_rk is None:
            raise CriticalError('Missing ratchet key for incoming packets')

        message_header_pt = header_key.auth_and_decrypt(nonce_ct_tag)

        try:
            purp_ratchet_state = bytes_to_int(message_header_pt.pt_bytes)
        except (ValueError, struct.error):
            raise SoftError(f'Failed to convert hash ratchet bytes to int.')

        return IntRatchetOffset(purp_ratchet_state - key_set.rx_rk.ratchet_state.value)


    # ┌──────────────────┐
    # │ Assembly Packets │
    # └──────────────────┘

    # Outgoing
    def auth_and_decrypt_sent_assembly_packet(self,
                                              contact_pub_key : OnionPublicKeyContact,
                                              profile_pub_key : OnionPublicKeyProfile,
                                              nonce_ct_tag    : 'MessageAssemblyPacketUserCT',
                                              offset          : IntRatchetOffset         = IntRatchetOffset(0),
                                              *,
                                              max_offset      : int                      = HashRatchet.MAX_CATCHUP_OFFSET,
                                              progress        : O[Callable[[int], None]] = None,
                                              ) -> MessageAssemblyPacketUserPT:
        """Auth and decrypt assembly packet sent to contact."""
        key_set = self._get_keyset(contact_pub_key, profile_pub_key)

        if key_set.tx_rk is None:
            raise CriticalError('Missing payload decryption key for outgoing packets')

        plaintext, key_set.tx_rk = key_set.tx_rk.catch_up_and_decrypt(
            nonce_ct_tag, offset=offset, max_offset=max_offset, progress=progress)
        self.store_keys()
        return plaintext

    # Incoming
    def auth_and_decrypt_received_assembly_packet(self,
                                                  contact_pub_key : OnionPublicKeyContact,
                                                  profile_pub_key : OnionPublicKeyProfile,
                                                  nonce_ct_tag    : 'MessageAssemblyPacketContactCT',
                                                  offset          : IntRatchetOffset         = IntRatchetOffset(0),
                                                  *,
                                                  max_offset      : int                      = HashRatchet.MAX_CATCHUP_OFFSET,
                                                  progress        : O[Callable[[int], None]] = None,
                                                  ) -> 'MessageAssemblyPacketContactPT':
        """Auth and decrypt assembly packet received from contact."""
        key_set = self._get_keyset(contact_pub_key, profile_pub_key)

        if key_set.rx_rk is None:
            raise CriticalError('Missing payload decryption key for incoming packets')

        plaintext, key_set.rx_rk = key_set.rx_rk.catch_up_and_decrypt(nonce_ct_tag,
                                                                      offset     = offset,
                                                                      max_offset = max_offset,
                                                                      progress   = progress)
        self.store_keys()
        return plaintext


    # ------------------------------------------------------------------------------------------------------------------

    def manage(self, queues: 'TxQueue', queue_data: 'KeyStoreMgmt') -> None:
        """Manage KeyList based on a command.

        The command is delivered from the Transmitter backend to the
        sender process through the key-store management queue.
        """
        command, *params = queue_data

        if   command == KeyDBMgmt.INSERT_ROW:        self.add_keyset(*params)
        elif command == KeyDBMgmt.DELETE_ROW:        self.remove_keyset(*params)
        elif command == KeyDBMgmt.CONFIRM_SYNC:      queues.key_mgmt_ack.put((KeyDBMgmt.CONFIRM_SYNC,))
        elif command == KeyDBMgmt.WAIT_FOR_SYNC:     self.change_master_key(queues)
        elif command == KeyDBMgmt.UPDATE_MASTER_KEY: self.update_master_key(*params)
        elif command == KeyDBMgmt.UPDATE_ROW_COUNT:  self._update_database(*params)
        elif command == KeyDBMgmt.UPDATE_PROFILES:   self.update_profiles(*params)
        elif command == KeyDBMgmt.CHANGE_ACCOUNT:    self.change_contact_address(*params)
        elif command == KeyDBMgmt.MIGRATE_CONTACT:   self.migrate_contact(*params)
        else: raise CriticalError(f"Invalid KeyList management command '{command}'.")


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Setters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_key_exchange(self, migration: DatabaseRekeying) -> None:
        """Stage key writes under the contact database's exchange commit marker."""
        self.__database.begin_key_exchange(migration)

    def end_key_exchange(self) -> None:
        """Restore ordinary key writes after the exchange has stopped."""
        self.__database.end_key_exchange()

    def verify_rekeyed_database(self, path: Path) -> bool:
        """Authenticate a Receiver replacement with the unchanged database key."""
        # Contact/profile transactions verify several layouts through this store.
        database_name = path.name.removeprefix(f'{self.__settings.program_id}_')
        max_bytes     = encrypted_database_size_limit(database_name, self.__settings.program_id)
        return bool(self.__database.verify_file(str(path), max_bytes=max_bytes))

    def add_keyset(self,
                   onion_pub_key   : 'OnionPublicKeyContact',
                   tx_hk           : HeaderKeyUser,
                   tx_mk           : MessageKeyUser,
                   rx_hk           : HeaderKeyContact,
                   rx_mk           : MessageKeyContact,
                   profile_pub_key : OnionPublicKeyProfile,
                   ) -> None:
        """\
        Add a new KeySet to `self.keysets` list and write changes to the
        database.
        """
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Keyset owner had an invalid OnionPublicKeyProfile.')
        if profile_pub_key not in self._available_profile_ids():
            raise ValidationError('Keyset owner is not present in the profile directory.')
        if self.has_keyset(onion_pub_key, profile_pub_key):
            current = self._get_keyset(onion_pub_key, profile_pub_key)
            del self.__key_sets[self._key_for_keyset(current)]

        key_set = KeySet(onion_pub_key_profile = profile_pub_key,
                         onion_pub_key_contact = onion_pub_key,
                         tx_mk                 = tx_mk,
                         rx_mk                 = rx_mk,
                         tx_hk                 = tx_hk,
                         rx_hk                 = rx_hk,
                         tx_harac              = RatchetState(),
                         rx_harac              = RatchetState(),
                         store_keys            = self.store_keys)
        self.__key_sets[self._key_for_keyset(key_set)] = key_set
        self.store_keys()

    def add_contact_psk(self,
                        contact_pub_key : OnionPublicKeyContact,
                        profile_pub_key : OnionPublicKeyProfile,
                        rx_hk           : HeaderKeyContact,
                        rx_mk           : MessageKeyContact,
                        *,
                        store           : bool = True
                        ) -> None:
        """Add contact's receive PSK, restoring the old keys if persistence fails."""
        key_set          = self._get_keyset(contact_pub_key, profile_pub_key)
        previous_rx_keys = key_set.rx_hk, key_set.rx_mk, key_set.rx_rk

        key_set.add_contact_psk(rx_hk, rx_mk)
        if store:
            try:
                self.store_keys()
            except (OSError, ValidationError):
                key_set.rx_hk, key_set.rx_mk, key_set.rx_rk = previous_rx_keys
                raise


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Updaters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _update_database(self, max_number_of_contacts: int) -> None:
        """Apply the contact padding limit without transferring GUI session state."""
        from src.database.db_settings import Settings

        value = IntMaxNumberOfContacts(max_number_of_contacts)
        Settings.validate_int_setting_limit(TFCSettingKey.MAX_NUMBER_OF_CONTACTS, value)
        self.__settings.max_number_of_contacts = value
        self.store_keys()

    def update_profiles(self, profile_pub_keys: tuple[OnionPublicKeyProfile, ...]) -> None:
        """Replace the padded profile partitions and persist the new layout."""
        if (not isinstance(profile_pub_keys, tuple)
                or not all(isinstance(profile_pub_key, OnionPublicKeyProfile) for profile_pub_key in profile_pub_keys)
                or len(set(profile_pub_keys)) != len(profile_pub_keys)):
            raise ValidationError('KeyStore profile update contained invalid identities.')
        known_profiles = set(profile_pub_keys)
        if any(key_set.onion_pub_key_profile not in known_profiles
               for key_set in self.__key_sets.values()):
            raise ValidationError('KeyStore still contains keys for a removed profile.')

        previous_profile_pub_keys = self.__profile_pub_keys
        self.__profile_pub_keys   = profile_pub_keys
        try:
            self.store_keys()
        except Exception:
            self.__profile_pub_keys = previous_profile_pub_keys
            raise

    def change_contact_address(self,
                               profile_pub_key : OnionPublicKeyProfile,
                               old_address     : OnionPublicKeyContact,
                               new_address     : OnionPublicKeyContact,
                               ) -> None:
        """Move the existing keyset without resetting keys or either ratchet."""
        key_set = self._get_keyset(old_address, profile_pub_key)
        if old_address == new_address:
            raise ValidationError('Enter a different contact address.')
        if self.has_keyset(new_address, profile_pub_key):
            raise ValidationError('The new address already has a keyset in this profile.')

        old_uid = self._key_for_keyset(key_set)
        new_uid = WindowUID.for_profile_contact(profile_pub_key, new_address)

        del self.__key_sets[old_uid]
        key_set.onion_pub_key_contact = new_address
        self.__key_sets[new_uid]      = key_set
        self.store_keys()


    def migrate_contact(self,
                        old_profile : OnionPublicKeyProfile,
                        new_profile : OnionPublicKeyProfile,
                        contact_key : OnionPublicKeyContact,
                        ) -> None:
        """Move one live keyset to another profile without resetting either ratchet."""
        if old_profile == new_profile or new_profile not in self._available_profile_ids():
            raise ValidationError('Contact key migration requires a different known profile.')
        if self.has_keyset(contact_key, new_profile):
            raise ValidationError('The destination profile already contains this contact keyset.')
        if len(self.get_keysets_for_profile(new_profile)) >= self.__settings.max_number_of_contacts:
            raise ValidationError('The destination profile has no room for this contact keyset.')

        key_set = self._get_keyset(contact_key, old_profile)
        old_uid = self._key_for_keyset(key_set)
        new_uid = WindowUID.for_profile_contact(new_profile, contact_key)

        del self.__key_sets[old_uid]
        key_set.onion_pub_key_profile = new_profile
        self.__key_sets[new_uid]      = key_set
        try:
            self.store_keys()
        except (OSError, ValidationError):
            del self.__key_sets[new_uid]
            key_set.onion_pub_key_profile = old_profile
            self.__key_sets[old_uid]      = key_set
            raise


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Deleters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_keyset(self,
                      contact_pub_key : OnionPublicKeyContact,
                      profile_pub_key : OnionPublicKeyProfile,
                      ) -> None:
        """\
        Remove KeySet from `self.keysets` based on Onion Service public key.

        If the KeySet was found and removed, write changes to the database.
        """
        try:
            key_set = self._get_keyset(contact_pub_key, profile_pub_key)
        except KeyError:
            return
        del self.__key_sets[self._key_for_keyset(key_set)]
        self.store_keys()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Getters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def get_psk_identifier(self,
                           contact_pub_key : OnionPublicKeyContact,
                           profile_pub_key : OnionPublicKeyProfile,
                           ) -> bytes:
        """Identify the outgoing PSK root key while confirmation blocks sending."""
        return self._get_keyset(contact_pub_key, profile_pub_key).tx_mk.psk_identifier()

    def get_keysets_for_profile(self, profile_pub_key: OnionPublicKeyProfile) -> list[KeySet]:
        """Return keysets owned by exactly one local profile."""
        return [key_set for key_set in self.__key_sets.values()
                if key_set.onion_pub_key_profile == profile_pub_key]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Status                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def has_keyset(self,
                   contact_pub_key : OnionPublicKeyContact,
                   profile_pub_key : OnionPublicKeyProfile,
                   ) -> bool:
        """Return True if KeySet with matching Onion Service public key exists, else False."""
        try:
            self._get_keyset(contact_pub_key, profile_pub_key)
            return True
        except (KeyError, ValidationError):
            return False

    def has_rx_mk(self,
                  contact_pub_key : OnionPublicKeyContact,
                  profile_pub_key : OnionPublicKeyProfile,
                  ) -> bool:
        """\
        Return True if KeySet with matching Onion Service public key has
        rx-message key, else False.

        When the PSK key exchange option is selected, the KeySet for
        newly created contact on Receiver Program is a null-byte string.
        This default value indicates the PSK of contact has not yet been
        imported.
        """
        return self._get_keyset(contact_pub_key, profile_pub_key).has_contact_key()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Padding                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def __dummy_pub_key(self) -> OnionPublicKeyContact:
        """Generate dummy public key."""
        return OnionPublicKeyContact.from_onion_address(DummyID.DUMMY_CONTACT, DO_NOT_VALIDATE=True)

    @property
    def __dummy_address(self) -> bytes:
        """Generate dummy address."""
        return self.__dummy_pub_key.serialize()

    def __generate_dummy_data(self, profile_pub_key: OnionPublicKeyProfile) -> bytes:
        """Generate a dummy block of data to pad the key database.

        This code produces plaintext block that is exactly as long as normal serialized database row.
        The other vital part is the deterministic onion pub-key that can be used to recognize dummy
        data upon database loading.
        """
        key_set = KeySet(onion_pub_key_profile = profile_pub_key,
                         onion_pub_key_contact = self.__dummy_pub_key,
                         tx_mk                 = MessageKeyUser(),
                         rx_mk                 = MessageKeyContact(),
                         tx_hk                 = HeaderKeyUser(),
                         rx_hk                 = HeaderKeyContact(),
                         tx_harac              = RatchetState(),
                         rx_harac              = RatchetState(),
                         store_keys            = lambda: None)
        return key_set.serialize()

    def __pad_key_database(self,
                           profile_pub_key: OnionPublicKeyProfile,
                           key_sets       : list[KeySet],
                           ) -> bytes:
        """Pad one profile's keyset partition to its configured capacity."""
        number_of_contacts_to_store = self.__settings.max_number_of_contacts
        number_of_dummies           = number_of_contacts_to_store - len(key_sets)
        if number_of_dummies < 0:
            raise ValidationError('Profile keyset partition exceeds configured capacity.')

        plaintext = b''.join(key_set.serialize() for key_set in key_sets)
        dummy     = self.__generate_dummy_data(profile_pub_key)
        return plaintext + number_of_dummies * dummy


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Storage                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def max_bytes(self) -> O[int]:
        """Return the ciphertext ceiling for current key slots and known profiles."""
        return encrypted_database_size_limit(DBName.KEY_STORE,
                                              self.__settings.program_id,
                                              settings      = self.__settings,
                                              profile_count = len(self._available_profile_ids()))

    def serialize(self) -> bytes:
        """Serialize keysets in the current profile-scoped database format."""
        profile_pub_keys = self._available_profile_ids()
        known_profiles   = set(profile_pub_keys)
        if any(key_set.onion_pub_key_profile not in known_profiles
               for key_set in self.__key_sets.values()):
            raise ValidationError('KeyStore contains keys for an unknown profile.')

        return b''.join(
            self.__pad_key_database(profile_pub_key, self.get_keysets_for_profile(profile_pub_key))
            for profile_pub_key in profile_pub_keys)

    def store_keys(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Write the list of KeySet objects to an encrypted database.

        This function will first create a list of KeySets and dummy
        KeySets. It will then serialize every KeySet object on that list
        and join the constant length byte strings to form the plaintext
        that will be encrypted and stored in the database.

        A profile-scoped record contains:

              56 bytes local profile Onion Address
            + 200 bytes key material and ratchet state
            = 256 bytes

        With the default maximum of 300 contacts, each profile occupies
        `300 * 256 = 76,800` plaintext bytes. For `P` profiles, the
        plaintext is `P * 76,800` bytes. The encrypted file adds a
        24-byte nonce and a 16-byte authentication tag, making its total
        size `P * 76,800 + 40` bytes.
        """
        self.__database.store_database(self.serialize(), replace)

    def __load_keys(self, plaintext: bytes) -> None:
        """Load KeySets from authenticated database plaintext.

        Only the current profile-scoped record layout is accepted. Every
        known profile must have one complete, equally padded partition.
        Dummy records are discarded before real keysets are decoded.
        """
        item_length         = CompoundFieldLength.PROFILE_KEYSET
        profile_pub_keys    = self._available_profile_ids()
        records_per_profile = self.__settings.max_number_of_contacts
        expected_length     = len(profile_pub_keys) * records_per_profile * item_length

        validate_bytes(plaintext, empty_allowed=expected_length == 0, is_length=expected_length)

        blocks      = split_byte_string(plaintext, item_len=item_length)
        header_list = [FieldLength.ONION_ADDRESS,
                       KeyLength.SYMMETRIC_KEY,
                       KeyLength.SYMMETRIC_KEY,
                       KeyLength.SYMMETRIC_KEY,
                       KeyLength.SYMMETRIC_KEY,
                       CryptoVarLength.RATCHET_CTR]

        available_profiles = set(profile_pub_keys)
        partition_sizes    = dict.fromkeys(profile_pub_keys, 0)

        loaded_key_sets: dict[WindowUID, KeySet] = {}

        for serialized_block in blocks:
            validate_bytes(serialized_block, is_length=item_length)
            user_onion_bytes, block = separate_headers(
                serialized_block, [FieldLength.ONION_ADDRESS])
            try:
                profile_pub_key = OnionPublicKeyProfile.from_onion_address(user_onion_bytes.decode('ascii'))
            except (UnicodeDecodeError, ValidationError) as exc:
                raise ValidationError('KeyStore contained an invalid profile address.') from exc
            if profile_pub_key not in available_profiles:
                raise ValidationError('KeyStore referenced an unknown profile.')
            partition_sizes[profile_pub_key] += 1
            if block.startswith(self.__dummy_address):
                continue

            enc_onion_address, tx_hk, tx_mk, rx_hk, rx_mk, tx_harac_bytes, rx_harac_bytes \
                = separate_headers(block, header_list)

            onion_pub_key = OnionPublicKeyContact.from_onion_address_bytes(enc_onion_address)

            rx_hk_obj, rx_mk_obj = self.__deserialize_contact_receive_keys(rx_hk, rx_mk)

            key_set = KeySet(onion_pub_key_profile = profile_pub_key,
                             onion_pub_key_contact = onion_pub_key,
                             tx_mk                 = MessageKeyUser(tx_mk),
                             rx_mk                 = rx_mk_obj,
                             tx_hk                 = HeaderKeyUser(tx_hk),
                             rx_hk                 = rx_hk_obj,
                             tx_harac              = RatchetState.from_bytes(tx_harac_bytes),
                             rx_harac              = RatchetState.from_bytes(rx_harac_bytes),
                             store_keys            = self.store_keys)
            key = self._key_for_keyset(key_set)
            if key in loaded_key_sets:
                raise ValidationError('KeyStore contained a duplicate identity.')
            loaded_key_sets[key] = key_set

        if any(size != records_per_profile for size in partition_sizes.values()):
            raise ValidationError('KeyStore contained an incorrectly padded profile partition.')
        self.__key_sets = loaded_key_sets

    @staticmethod
    def __deserialize_contact_receive_keys(rx_hk_bytes : bytes,
                                           rx_mk_bytes : bytes
                                           ) -> tuple[HeaderKeyContact, MessageKeyContact]:
        """Deserialize contact receive keys, preserving PSK zero-key placeholders."""
        zero_key = bytes(KeyLength.SYMMETRIC_KEY)
        if rx_hk_bytes == zero_key and rx_mk_bytes == zero_key:
            return HeaderKeyContact.generate_zero_key(), MessageKeyContact.generate_zero_key()

        return HeaderKeyContact(rx_hk_bytes), MessageKeyContact(rx_mk_bytes)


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
        """Migrate to the rekeyed database."""
        self.__database.migrate_to_rekeyed_db()

    def update_master_key(self, new_master_key: 'MasterKeyRekeying') -> None:
        """Replace the active master key used by the key database."""
        self.__master_key.replace_active_key(new_master_key.raw_bytes)
        self.__database.set_database_key(self.__master_key)

    def change_master_key(self, queues: 'TxQueue') -> None:
        """Change the master key and encrypt the database with the new key."""
        key_queue = queues.key_store_mgmt
        ack_queue = queues.key_mgmt_ack

        # Halt the sender until the Transmitter backend delivers the replacement key.
        ack_queue.put((KeyDBMgmt.RELEASE_WAIT,))
        while key_queue.qsize() == 0:
            time.sleep(0.001)
        queue_data = key_queue.get()
        if not is_master_key_update(queue_data):
            raise CriticalError(f"Invalid key management command type '{type(queue_data[0]).__qualname__}'.")

        # Replace master key.
        self.update_master_key(queue_data[1])

        # Return the received key so the Transmitter backend can verify synchronization.
        ack_queue.put((KeyDBMgmt.UPDATE_MASTER_KEY, queue_data[1]))


def is_master_key_update(queue_data: 'KeyStoreMgmt') -> TypeGuard['KeyDBUpdateMasterKeyTuple']:
    """Return True when the key-store command carries a replacement master key."""
    return len(queue_data) == 2 and queue_data[0] == KeyDBMgmt.UPDATE_MASTER_KEY
