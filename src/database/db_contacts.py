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

from copy import copy
from secrets import choice
from typing import cast, Iterator, Optional as O, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.order_mgmt import ConversationOrder
from src.common.statics import (
    CompoundFieldLength,
    CryptoVarLength,
    DBName,
    DummyID,
    FieldLength,
    FileReceptionMode,
    KexStatus,
    KexType,
    ProgramID,
    SettingLimitsInt,
)
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolLogMessages,
    BoolReplaceDB,
    BoolRespectWhisperMsg,
    BoolRespectSelfDestructMsg,
    BoolRespectMsgDelReq,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntSelfDestructMsgTimer,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.common.utils.encoding import bytes_to_bool, bytes_to_int, padded_bytes_to_str
from src.common.utils.strings import separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.rekeying import DatabaseRekeying
from src.database.size_limits import encrypted_database_size_limit

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import ProfileList
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings


class ContactList:
    """\
    ContactList object manages TFC's Contact objects and the storage of
    the objects in an encrypted database.

    The main purpose of this object is to manage the `self.contacts`
    list that contains TFC's contacts. The database is stored on disk
    in encrypted form. Prior to encryption, the database is padded with
    dummy contacts. Every profile has an equally sized partition, so the
    encrypted database reveals neither the number of contacts nor which
    profile has more contacts. The number of slots in each partition can
    be changed with the `max_number_of_contacts` setting. Increasing it
    can, in theory, reveal that at least one profile exceeded the earlier
    capacity.

    The ContactList object also provides handy methods with human-
    readable names for making queries to the database.
    """

    def __init__(self,
                 master_key : 'MasterKey',
                 settings   : 'Settings',
                 profiles   : O['ProfileList | ProfileDirectory'] = None,
                 database   : O[TFCEncryptedDatabase]             = None,
                 ) -> None:
        """Create a new ContactList object."""
        self.__settings = settings
        self.__profiles = profiles

        self.__database = (database if database is not None else
                           TFCEncryptedDatabase(DBName.CONTACTS, master_key, settings.program_id))
        self.__contacts : dict[WindowUID, Contact] = {}
        self.conversation_order = ConversationOrder()

        if os.path.isfile(self.__database.path_to_db):
            self._load_contacts()
        elif self._storage_profile_ids():
            # Receiver has no contact partitions until its authenticated profile
            # snapshot arrives, so there is no plaintext database to protect yet.
            self.store_contacts()

        self.conversation_order.update_contacts(self.get_list_of_contacts())

    def _available_profile_ids(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return the profile IDs known by the attached profile directory."""
        profiles = self.__profiles
        if profiles is None:
            return ()
        return tuple(profiles.profile_pub_keys())

    def _active_profile_id(self) -> O[OnionPublicKeyProfile]:
        """Return the selected profile ID when a profile directory is attached."""
        profiles = self.__profiles
        if profiles is None:
            return None
        return profiles.active_profile_pub_key

    def _storage_profile_ids(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return profile IDs that require equally padded contact partitions."""
        if self.__profiles is not None:
            return self._available_profile_ids()

        profile_pub_keys: set[OnionPublicKeyProfile] = set()
        for contact in self:
            profile_pub_key = cast(O[OnionPublicKeyProfile], contact.profile_pub_key)
            if profile_pub_key is not None:
                profile_pub_keys.add(profile_pub_key)

        return tuple(sorted(profile_pub_keys, key=lambda key: key.public_bytes_raw))

    @staticmethod
    def _key_for_contact(contact: Contact) -> WindowUID:
        """Return the contact conversation identifier used as a dictionary key."""
        return WindowUID.for_contact(contact)

    def __iter__(self) -> Iterator[Contact]:
        """Iterate over Contact objects in `self.contacts`."""
        yield from self.__contacts.values()

    def __len__(self) -> int:
        """Return the number of contacts in `self.contacts`.

        The Contact object that represents the local key is left out of
        the calculation.
        """
        return len(self.get_list_of_contacts())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Setters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_key_exchange(self) -> DatabaseRekeying:
        """Stage contact writes until the matching key update is committed."""
        return self.__database.begin_key_exchange()

    def end_key_exchange(self) -> None:
        """Restore ordinary contact writes after the exchange has stopped."""
        self.__database.end_key_exchange()

    def add_contact(self,
                    onion_pub_key   : OnionPublicKeyContact,
                    nick            : Nick,
                    tx_fingerprint  : FingerprintUser,
                    rx_fingerprint  : FingerprintContact,
                    kex_status      : KexStatus,
                    log_messages    : BoolLogMessages,
                    file_reception  : FileReceptionMode,
                    notifications   : BoolShowNotifications,
                    profile_pub_key : O[OnionPublicKeyProfile] = None,
                    kex_type        : KexType                 = KexType.HYBRID,
                    ) -> None:
        """\
        Add a new contact to `self.contacts` list and write changes to
        the database.

        Because TFC's hardware separation prevents automated DH-ratchet,
        the only way for the users to re-negotiate new keys is to start
        a new session by re-adding the contact. If the contact is
        re-added, TFC replaces the existing Contact object in one database
        write. TFC updates the nick, kex status, and fingerprints while
        preserving the contact's logging, reception, notification, preview,
        and respect settings.
        """
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        if owner is None:
            raise ValidationError('Contact owner is required.')
        if not isinstance(owner, OnionPublicKeyProfile):
            raise ValidationError('Contact owner had an invalid OnionPublicKeyProfile.')

        available = self._available_profile_ids()

        if self.__profiles is not None and owner not in available:
            raise ValidationError('Contact owner is not present in the profile directory.')

        contact_uid     = WindowUID.for_profile_contact(owner, onion_pub_key)
        current_contact = self.__contacts.get(contact_uid)
        contact_limit   = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX
        if current_contact is None and len(self.__contacts) >= contact_limit:
            raise ValidationError(f'TFC allows up to {contact_limit} contacts across all profiles.')

        self_destruct_msg_timer = IntSelfDestructMsgTimer(0)
        is_blocked              = BoolContactIsBlocked(False)
        show_message_preview    = BoolShowMessagePreview(bool(self.__settings.new_message_notify_preview))

        respect_whisper_msg       = BoolRespectWhisperMsg(bool(self.__settings.respect_whisper_msg_by_default))
        respect_self_destruct_msg = BoolRespectSelfDestructMsg(bool(self.__settings.respect_self_destruct_msg_by_default))
        respect_msg_del_req       = BoolRespectMsgDelReq(bool(self.__settings.del_msg_on_request))

        order_no, order_no_pinned = self.conversation_order.next_order_numbers(owner)
        if current_contact is not None:
            log_messages              = current_contact.log_messages
            file_reception            = current_contact.file_reception
            notifications             = current_contact.notifications
            show_message_preview      = current_contact.show_message_preview
            respect_whisper_msg       = current_contact.respect_whisper_msg
            respect_self_destruct_msg = current_contact.respect_self_destruct_msg
            respect_msg_del_req       = current_contact.respect_msg_del_req
            is_blocked                = current_contact.is_blocked
            self_destruct_msg_timer   = current_contact.self_destruct_msg_timer
            order_no                  = current_contact.order_no
            order_no_pinned           = current_contact.order_no_pinned

        contact = Contact(onion_pub_key,
                          nick,
                          tx_fingerprint,
                          rx_fingerprint,
                          kex_status,
                          log_messages,
                          file_reception,
                          notifications,
                          owner,
                          self_destruct_msg_timer,
                          order_no,
                          order_no_pinned,
                          is_blocked,
                          show_message_preview      = show_message_preview,
                          respect_whisper_msg       = respect_whisper_msg,
                          respect_self_destruct_msg = respect_self_destruct_msg,
                          respect_msg_del_req       = respect_msg_del_req,
                          kex_type                  = kex_type)
        if current_contact is not None:
            contact.set_migration(current_contact.profile_pub_key_migration,
                                  current_contact.migration_confirmation_code,
                                  current_contact.receiver_migration_code)
        self.__contacts[contact_uid] = contact
        try:
            self.store_contacts()
        except (OSError, ValidationError, ValueError):
            if current_contact is None:
                del self.__contacts[contact_uid]
            else:
                self.__contacts[contact_uid] = current_contact
            raise

    def start_migrations(self,
                         contacts    : list[Contact],
                         new_profile : OnionPublicKeyProfile,
                         ) -> None:
        """Assign and persist Relay codes for newly pending migrations as one write."""
        started: list[Contact] = []
        try:
            for contact in contacts:
                if contact.profile_pub_key_migration is not None:
                    continue
                code = self._new_migration_code(receiver=False)
                contact.set_migration(new_profile, code)
                started.append(contact)
            if started:
                self.store_contacts()
        except (OSError, ValidationError, ValueError):
            for contact in started:
                contact.set_migration(None, None)
            raise

    def start_receiver_migration(self, contact: Contact) -> ConfirmationCodeMigration:
        """\
        Commit the move from Relay confirmation to Receiver confirmation.

        Store the new Receiver code and reserve the old Relay code in one
        write before their display or delivery changes on either program.
        A failed write leaves Relay confirmation available for another attempt.
        """
        code = contact.receiver_migration_code
        if code is not None:
            return code

        destination = contact.profile_pub_key_migration
        relay_code  = contact.migration_confirmation_code
        if destination is None or relay_code is None:
            raise ValidationError('Contact had no pending Relay migration.')

        code = self._new_migration_code(receiver=True, exclude=relay_code)
        contact.set_migration(destination, relay_code, code)
        try:
            self.store_contacts()
        except (OSError, ValidationError, ValueError):
            contact.set_migration(destination, relay_code)
            raise
        return code

    def _new_migration_code(self,
                            *,
                            receiver : bool,
                            exclude  : O[ConfirmationCodeMigration] = None,
                            ) -> ConfirmationCodeMigration:
        """Choose uniformly from the unused values in the requested stage's pool."""
        used: set[int] = set()
        for contact in self:
            code = contact.receiver_migration_code if receiver else contact.migration_confirmation_code
            if code is not None:
                used.add(int.from_bytes(code.raw_bytes))
        if exclude is not None:
            used.add(int.from_bytes(exclude.raw_bytes))

        available = [value for value in range(SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX) if value not in used]
        if not available:
            raise ValidationError('No confirmation code is available. Finish another pending migration first.')
        return ConfirmationCodeMigration(choice(available).to_bytes(FieldLength.MIGRATION_CONFIRM_CODE))


    def change_contact_address(self,
                               profile_pub_key : OnionPublicKeyProfile,
                               old_address     : OnionPublicKeyContact,
                               new_address     : OnionPublicKeyContact,
                               *,
                               retain_previous : bool = False,
                               ) -> Contact:
        """Move a contact's address index and persist its retained contact state."""
        contact = self.get_contact_by_pub_key(old_address, profile_pub_key)
        if old_address == new_address:
            raise ValidationError('Enter a different contact address.')
        if self.has_onion_pub_key(new_address, profile_pub_key):
            raise ValidationError('The new address already belongs to a contact in this profile.')

        old_uid = self._key_for_contact(contact)
        new_uid = WindowUID.for_profile_contact(profile_pub_key, new_address)

        changed_contact = copy(contact)
        changed_contact.change_address(new_address)
        if retain_previous:
            changed_contact.retain_previous_address(old_address)

        original_contacts = self.__contacts
        changed_contacts  = original_contacts.copy()
        del changed_contacts[old_uid]
        changed_contacts[new_uid] = changed_contact
        self.__contacts = changed_contacts
        try:
            self.store_contacts()
        except (OSError, ValidationError):
            self.__contacts = original_contacts
            raise

        contact.change_address(new_address)
        if retain_previous:
            contact.retain_previous_address(old_address)
        self.__contacts[new_uid] = contact
        self.conversation_order.update_contacts(self.get_list_of_contacts())
        return contact

    def confirm_contact_address_change(self,
                                       pub_key_profile : OnionPublicKeyProfile,
                                       pub_key_contact : OnionPublicKeyContact,
                                       ) -> None:
        """Persist Relay confirmation before clearing the live contact's old address."""
        contact = self.get_contact_by_pub_key(pub_key_contact, pub_key_profile)
        if contact.onion_pub_key_migration is None:
            return
        confirmed_contact = copy(contact)
        confirmed_contact.confirm_address_change()

        window_uid = self._key_for_contact(contact)
        self.__contacts[window_uid] = confirmed_contact
        try:
            self.store_contacts()
        finally:
            self.__contacts[window_uid] = contact
            self.conversation_order.update_contacts(self.get_list_of_contacts())
        contact.confirm_address_change()

    def complete_contact_migration(self,
                                   profile_pub_key : OnionPublicKeyProfile,
                                   onion_pub_key   : OnionPublicKeyContact,
                                   ) -> Contact:
        """Promote a contact's pending profile and persist its new database index."""
        contact     = self.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
        new_profile = contact.profile_pub_key_migration
        if new_profile is None:
            raise ValidationError('Contact had no pending migration.')
        if self.__profiles is not None and new_profile not in self._available_profile_ids():
            raise ValidationError('Migration destination profile no longer exists.')
        if self.has_onion_pub_key(onion_pub_key, new_profile):
            raise ValidationError('The destination profile already contains this contact.')
        if len(self.get_contacts_for_profile(new_profile)) >= self.__settings.max_number_of_contacts + 1:
            raise ValidationError('Migration destination profile has no room for this contact.')

        old_uid = self._key_for_contact(contact)
        new_uid = WindowUID.for_profile_contact(new_profile, onion_pub_key)

        # Write the promoted record before changing the live contact or its index.
        migrated_contact = copy(contact)
        migrated_contact.complete_migration()

        original_contacts = self.__contacts
        migrated_contacts = original_contacts.copy()

        del migrated_contacts[old_uid]
        migrated_contacts[new_uid] = migrated_contact
        self.__contacts = migrated_contacts

        try:
            self.store_contacts()
        finally:
            self.__contacts = original_contacts

        # Retain the original Contact object used by windows and group members.
        del self.__contacts[old_uid]
        contact.complete_migration()
        self.__contacts[new_uid] = contact
        self.conversation_order.update_contacts(self.get_list_of_contacts())
        return contact


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Deleters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_contact(self,
                       onion_pub_key   : OnionPublicKeyContact,
                       profile_pub_key : O[OnionPublicKeyProfile] = None,
                       ) -> None:
        """Remove the contact that has a matching Onion Service public key.

        If the contact was found and removed, write changes to the database.
        """
        try:
            contact = self.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
        except KeyError:
            return
        key = self._key_for_contact(contact)
        if key in self.__contacts:
            del self.__contacts[key]
            self.store_contacts()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Getters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def get_contact_by_pub_key(self,
                               public_key      : OnionPublicKeyContact,
                               profile_pub_key : O[OnionPublicKeyProfile] = None,
                               ) -> Contact:
        """Return a contact by its remote key within one local profile."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        if owner is not None:
            return self.__contacts[WindowUID.for_profile_contact(owner, public_key)]

        matches = [contact for contact in self if contact.onion_pub_key == public_key]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ValidationError('Contact lookup requires an explicit profile.')
        raise KeyError(public_key)

    def get_contact_by_window_uid(self, window_uid: WindowUID) -> Contact:
        """Return the contact with the specified profile-scoped window identity."""
        return self.__contacts[window_uid]

    def get_contacts_for_profile(self, profile_pub_key: OnionPublicKeyProfile) -> list[Contact]:
        """Return contacts owned by exactly one local profile."""
        return [contact for contact in self if contact.profile_pub_key == profile_pub_key]

    def get_contact_by_address_or_nick(self,
                                       selector        : str,
                                       profile_pub_key : O[OnionPublicKeyProfile] = None,
                                       ) -> Contact:
        """\
        Return the Contact object from `self.contacts` list that has the
        matching nick or Onion Service address.
        """
        owner   = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        matches = [contact for contact in self if self._selector_matches_contact(contact, selector)]

        if owner is not None:
            for contact in matches:
                if contact.profile_pub_key == owner:
                    return contact
        elif len(matches) == 1:
            return matches[0]
        elif len(matches) > 1:
            raise ValidationError('Contact lookup requires an explicit profile.')

        raise KeyError(selector)

    def get_nick_by_pub_key(self, public_key: OnionPublicKeyContact) -> Nick:
        """Return nick of contact that has a matching Onion Service public key."""
        return self.get_contact_by_pub_key(public_key).nick

    def get_list_of_contacts(self) -> list[Contact]:
        """Return list of Contact objects in `self.contacts` list."""
        return [c for c in self if c.onion_address]

    def get_list_of_addresses(self) -> list[str]:
        """Return list of contacts' TFC addresses."""
        return [c.onion_address for c in self]

    def get_list_of_nicks(self,
                          exclude_onion_pub_key : O[OnionPublicKeyContact] = None,
                          profile_pub_key       : O[OnionPublicKeyProfile] = None,
                          ) -> list[Nick]:
        """Return contact nicks from one profile-local selector namespace."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        return [contact.nick for contact in self
                if  (owner                 is None or contact.profile_pub_key    == owner)
                and (exclude_onion_pub_key is None or contact.onion_pub_key != exclude_onion_pub_key)]

    def get_list_of_nick_strings(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> list[str]:
        """Get list of nick strings."""
        return [nick.value for nick in self.get_list_of_nicks(profile_pub_key=profile_pub_key)]

    def get_list_of_win_uids(self) -> list[WindowUID]:
        """Return list of contacts' win UIDs."""
        return [WindowUID.for_contact(c) for c in self.get_list_of_contacts()]

    def get_list_of_group_eligible_pub_keys(self) -> list[OnionPublicKeyContact]:
        """Return public keys for contacts that are eligible to be added to groups."""
        return [c.onion_pub_key for c in self.get_list_of_contacts() if c.can_be_group_member]

    @staticmethod
    def _selector_matches_contact(contact: Contact, selector: str) -> bool:
        """Return True if selector matches the contact's address or nick."""
        return selector in [contact.onion_address, contact.nick.value]


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Status                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def has_contacts(self) -> bool:
        """Return True if ContactList has any contacts, else False."""
        return any(self.get_list_of_contacts())

    def size_of_largest_profile(self) -> int:
        """Return the largest number of contacts owned by any one profile."""
        return max([0] + [len(self.get_contacts_for_profile(profile_pub_key))
                          for profile_pub_key in self._storage_profile_ids()])

    def has_onion_pub_key(self,
                          onion_pub_key  : OnionPublicKeyContact,
                          profile_pub_key: O[OnionPublicKeyProfile] = None,
                          ) -> bool:
        """Return True if a contact with the public key exists."""
        try:
            self.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
            return True
        except (KeyError, ValidationError, ValueError):
            return False

    def has_pub_key(self,
                    public_key      : OnionPublicKeyContact,
                    profile_pub_key : O[OnionPublicKeyProfile] = None,
                    ) -> bool:
        """Return True if contact with public key exists, else False."""
        return self.has_onion_pub_key(public_key, profile_pub_key)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Padding                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def _dummy_pub_key(self) -> OnionPublicKeyContact:
        """Generate dummy keyset address public key."""
        return OnionPublicKeyContact.from_onion_address(DummyID.DUMMY_CONTACT, DO_NOT_VALIDATE=True)

    def generate_dummy_contact(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> Contact:
        """Generate a dummy block of data to pad the contact database."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        if owner is None:
            raise ValidationError('Dummy contact owner is required.')
        return Contact(onion_pub_key   = self._dummy_pub_key,
                       nick            = Nick(DummyID.DUMMY_NICK),
                       tx_fingerprint  = FingerprintUser(bytes(CryptoVarLength.FINGERPRINT)),
                       rx_fingerprint  = FingerprintContact(bytes(CryptoVarLength.FINGERPRINT)),
                       kex_status      = KexStatus.NONE,
                       log_messages    = BoolLogMessages(False),
                       file_reception  = FileReceptionMode.REJECT_AUTOMATICALLY,
                       notifications   = BoolShowNotifications(False),
                       profile_pub_key = owner)

    def __pad_contact_database(self,
                               profile_pub_key: OnionPublicKeyProfile,
                               contacts       : list[Contact],
                               ) -> bytes:
        """\
        Pad one profile's contact partition to its configured capacity.

        The number of dummy contacts and thus the amount of padding data
        depends on the number of actual contacts owned by this profile.

        The additional contact (+1) is the local contact used to
        represent the presence of the local key in Transmitter contact
        state without exposing the sender's KeyList database.
        """
        number_of_contacts_to_store = self.__settings.max_number_of_contacts + 1
        number_of_dummies           = number_of_contacts_to_store - len(contacts)
        if number_of_dummies < 0:
            raise ValidationError('Profile contact partition exceeds configured capacity.')

        plaintext = b''.join(contact.serialize_profiled() for contact in contacts)
        dummy     = self.generate_dummy_contact(profile_pub_key).serialize_profiled()

        return plaintext + number_of_dummies * dummy


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Storage                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def max_bytes(self) -> O[int]:
        """Return the ciphertext ceiling for current contact slots and known profiles."""
        profiles = len(self._storage_profile_ids()) if self.__profiles is not None else None
        return encrypted_database_size_limit(DBName.CONTACTS,
                                              self.__settings.program_id,
                                              settings      = self.__settings,
                                              profile_count = profiles)

    def serialize(self) -> bytes:
        """Serialize contacts in the current profile-scoped database format."""
        profile_pub_keys = self._storage_profile_ids()
        known_profiles   = set(profile_pub_keys)
        if any(contact.profile_pub_key not in known_profiles for contact in self):
            raise ValidationError('Contact database contains a contact for an unknown profile.')
        if self.__profiles is not None and any(contact.profile_pub_key_migration is not None
                                              and contact.profile_pub_key_migration not in known_profiles
                                              for contact in self):
            raise ValidationError('Contact migration references an unknown destination profile.')

        return b''.join(self.__pad_contact_database(profile_pub_key, self.get_contacts_for_profile(profile_pub_key))
                        for profile_pub_key in profile_pub_keys)

    def store_contacts(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Write the list of contacts to an encrypted database.

        Each profile has `max_number_of_contacts + 1` records. The extra
        record represents the local contact without exposing the sender's
        KeyList database. A profile-scoped record contains:

              56 bytes  local profile Onion Address
            + 1178 bytes contact fields
            + 32 bytes migration profile public key, or 32 zero bytes when absent
            + 4 bytes Relay and Receiver migration confirmation codes
            + 32 bytes previous contact public key, or zero bytes when absent
            = 1302 bytes

        With the default maximum of 300 contacts, each profile therefore
        occupies `(300 + 1) * 1302 = 391,902` plaintext bytes. For `P`
        profiles, the plaintext is `P * 391,902` bytes. The encrypted file
        adds a 24-byte nonce and a 16-byte authentication tag, making its
        total size `P * 391,902 + 40` bytes.
        """
        self.__database.store_database(self.serialize(), replace)
        self.conversation_order.update_contacts(self.get_list_of_contacts())

    def _load_contacts(self) -> None:
        """Load the current profile-scoped contact database format.

        Every known profile must have exactly one full partition. Discard dummy
        records before decoding real contacts.
        """
        item_length         = CompoundFieldLength.PROFILE_CONTACT
        profile_pub_keys    = self._storage_profile_ids()
        records_per_profile = self.__settings.max_number_of_contacts + 1
        expected_length     = len(profile_pub_keys) * records_per_profile * item_length

        plaintext = self.__database.load_database(max_bytes=self.max_bytes)

        if self.__profiles is None:
            validate_bytes(plaintext, empty_allowed=True, len_is_mul_of=item_length)
        else:
            validate_bytes(plaintext,
                           empty_allowed = expected_length == 0,
                           is_length     = expected_length)

        blocks        = split_byte_string(plaintext, item_len=item_length)
        dummy_address = self._dummy_pub_key.serialize()

        field_lengths = [FieldLength.ONION_ADDRESS,
                         CryptoVarLength.FINGERPRINT,
                         CryptoVarLength.FINGERPRINT,
                         FieldLength.KEX_STATUS,
                         FieldLength.ENCODED_BYTE,
                         FieldLength.ENCODED_BOOLEAN,
                         FieldLength.ENCODED_BOOLEAN,
                         FieldLength.ENCODED_BOOLEAN,
                         FieldLength.ENCODED_BOOLEAN,
                         FieldLength.ENCODED_BOOLEAN,
                         FieldLength.PADDED_UTF32_STR,
                         FieldLength.ENCODED_INTEGER,
                         FieldLength.ENCODED_INTEGER,
                         FieldLength.ENCODED_INTEGER,
                         FieldLength.ENCODED_BOOLEAN,
                         FieldLength.ENCODED_BOOLEAN]

        available_profiles = set(self._available_profile_ids())
        partition_sizes    = dict.fromkeys(profile_pub_keys, 0)

        loaded_contacts : dict[WindowUID, Contact]       = {}
        relay_codes     : set[ConfirmationCodeMigration] = set()
        receiver_codes  : set[ConfirmationCodeMigration] = set()

        for serialized_contact in blocks:
            validate_bytes(serialized_contact, is_length=item_length)
            (user_onion_bytes, serialized_contact, migration_profile_bytes,
             relay_bytes, receiver_bytes, previous_address_bytes) = separate_headers(
                serialized_contact,
                [FieldLength.ONION_ADDRESS,
                 CompoundFieldLength.CONTACT,
                 CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                 FieldLength.MIGRATION_CONFIRM_CODE,
                 FieldLength.MIGRATION_CONFIRM_CODE])
            try:
                user_onion_addr = user_onion_bytes.decode('ascii')
                profile_pub_key = OnionPublicKeyProfile.from_onion_address(user_onion_addr)
            except (UnicodeDecodeError, ValidationError) as exc:
                raise ValidationError('Contact database contained an invalid profile address.') from exc
            if self.__profiles is not None and profile_pub_key not in available_profiles:
                raise ValidationError('Contact database referenced an unknown profile.')
            partition_sizes[profile_pub_key] = partition_sizes.get(profile_pub_key, 0) + 1

            migration_profile = None
            if migration_profile_bytes != bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY):
                migration_profile = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(migration_profile_bytes))
                if self.__profiles is not None and migration_profile not in available_profiles:
                    raise ValidationError('Contact migration referenced an unknown destination profile.')

            receiver_code = self._decode_migration_code(receiver_bytes)
            relay_code    = self._decode_relay_migration_code(relay_bytes, receiver_code is not None)

            if serialized_contact.startswith(dummy_address):
                if (migration_profile is not None
                        or relay_code is not None or receiver_code is not None
                        or previous_address_bytes != bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)):
                    raise ValidationError('Dummy contact contained a pending migration.')
                continue

            (enc_onion_address, tx_fingerprint, rx_fingerprint, kex_status_byte, kex_type_byte,
             log_messages_byte, file_reception_byte, notifications_byte, blocked_byte, preview_byte, nick_bytes,
             order_bytes, pinned_order_bytes, timer_bytes, whisper_byte, self_destruct_byte, msg_del_byte) \
                = separate_headers(serialized_contact, field_lengths)

            try:
                file_reception = FileReceptionMode(file_reception_byte[0])
            except ValueError as exc:
                raise ValidationError('Contact database contained an invalid file reception mode.') from exc

            contact = Contact(onion_pub_key             = OnionPublicKeyContact.from_onion_address_bytes(enc_onion_address),
                              nick                      = Nick                      (padded_bytes_to_str(nick_bytes)),
                              tx_fingerprint            = FingerprintUser           (tx_fingerprint),
                              rx_fingerprint            = FingerprintContact        (rx_fingerprint),
                              kex_status                = KexStatus                 (kex_status_byte),
                              kex_type                  = KexType                   (kex_type_byte),
                              log_messages              = BoolLogMessages           (bytes_to_bool(log_messages_byte)),
                              file_reception            = file_reception,
                              notifications             = BoolShowNotifications     (bytes_to_bool(notifications_byte)),
                              show_message_preview      = BoolShowMessagePreview    (bytes_to_bool(preview_byte)),
                              is_blocked                = BoolContactIsBlocked      (bytes_to_bool(blocked_byte)),
                              respect_whisper_msg       = BoolRespectWhisperMsg     (bytes_to_bool(whisper_byte)),
                              respect_self_destruct_msg = BoolRespectSelfDestructMsg(bytes_to_bool(self_destruct_byte)),
                              respect_msg_del_req       = BoolRespectMsgDelReq      (bytes_to_bool(msg_del_byte)),
                              profile_pub_key           = profile_pub_key,
                              self_destruct_msg_timer   = IntSelfDestructMsgTimer   (bytes_to_int(timer_bytes)),
                              order_no                  = IntOrderNo                (bytes_to_int(order_bytes)),
                              order_no_pinned           = IntOrderNoPinned          (bytes_to_int(pinned_order_bytes)))

            contact.set_migration(migration_profile, relay_code, receiver_code)
            if self.__settings.program_id == ProgramID.TX:
                if migration_profile is not None and relay_code is None:
                    raise ValidationError('Pending Transmitter migration had no Relay confirmation code.')
                for code, used_codes in ((relay_code, relay_codes), (receiver_code, receiver_codes)):
                    if code is not None:
                        if code in used_codes:
                            raise ValidationError('Contact database reused a migration confirmation code within a stage.')
                        used_codes.add(code)
            if previous_address_bytes != bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY):
                previous_address = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(previous_address_bytes))
                if previous_address.onion_address == profile_pub_key.onion_address:
                    raise ValidationError('Previous contact address referenced its owning profile.')
                contact.retain_previous_address(previous_address)

            key = self._key_for_contact(contact)
            if key in loaded_contacts:
                raise ValidationError('Contact database contained a duplicate identity.')
            loaded_contacts[key] = contact

        if any(size != records_per_profile for size in partition_sizes.values()):
            raise ValidationError('Contact database contained an incorrectly padded profile partition.')

        self.__contacts = loaded_contacts

    @staticmethod
    def _decode_migration_code(raw: bytes) -> O[ConfirmationCodeMigration]:
        """Decode a persisted code, reserving the out-of-range marker for absence."""
        return None if raw == ConfirmationCodeMigration.ABSENT else ConfirmationCodeMigration(raw)

    @staticmethod
    def _decode_relay_migration_code(raw: bytes, receiver_pending: bool) -> O[ConfirmationCodeMigration]:
        """Require the Relay slot to be reserved exactly when both codes are present."""
        if raw == ConfirmationCodeMigration.ABSENT:
            return None
        reserved_bit = ConfirmationCodeMigration.RESERVED_BIT
        if bool(raw[0] & reserved_bit) != receiver_pending:
            raise ValidationError('Contact migration code reservation did not match its confirmation stage.')
        return ConfirmationCodeMigration(bytes((raw[0] & ~reserved_bit, raw[1])))


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Database Rekeying                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Rekey the database to temporary file."""
        self.__database.rekey_to_temp_db(new_master_key, data_to_write=self.serialize(), migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Migrate to the rekeyed database."""
        self.__database.migrate_to_rekeyed_db()
