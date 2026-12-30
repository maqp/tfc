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

import copy
import os

from typing import Iterable, Iterator, Optional as O, Sized, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import CompoundFieldLength, DatabaseLiterals, DBName, DummyID, FieldLength
from src.common.types_custom import (
    BoolLogMessages,
    BoolReplaceDB,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntMaxNumberOfGroupMembers,
    IntMaxNumberOfGroups,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.common.utils.conversion import round_up
from src.common.utils.encoding import bytes_to_bool, bytes_to_int, int_to_bytes, padded_bytes_to_str
from src.common.utils.strings import separate_header, separate_headers, split_byte_string
from src.common.utils.validators import validate_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.rekeying import DatabaseRekeying
from src.database.size_limits import encrypted_database_size_limit

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.database.db_contacts import ContactList
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import ProfileList
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings


class GroupList(Iterable[Group], Sized):
    """\
    GroupList object manages TFC's Group objects and the storage of the
    objects in an encrypted database.

    The main purpose of this object is to manage the `self.groups`-list
    that contains TFC's groups. The database is stored on disk in
    encrypted form. Prior to encryption, the database is padded with
    dummy groups. Because each group might have a different number of
    members, each group is also padded with dummy members. Every profile
    has an equally sized group partition. The dummy groups and members
    hide both the actual number of groups and their distribution across
    profiles from the size of the encrypted database.

    As long as the user sticks to default settings that limit TFC's
    group database to 300 groups and 300 members per group, the database
    will effectively hide the actual number of groups and number of
    members in them. The maximum number of groups and number of members
    per group can be changed by editing the `max_number_of_groups` and
    `max_number_of_group_members` settings respectively. Deviating from
    the default settings can, however, in theory, reveal to a physical
    attacker the user has more than 300 groups or more than 300 members
    in a group.

    The GroupList object also provides handy methods with human-readable
    names for making queries to the database.
    """

    def __init__(self,
                 master_key   : 'MasterKey',
                 settings     : 'Settings',
                 contact_list : 'ContactList',
                 profiles     : 'ProfileList | ProfileDirectory',
                 database     : O[TFCEncryptedDatabase] = None,
                 ) -> None:
        """Create a new GroupList object."""
        self.__settings     = settings
        self.__contact_list = contact_list
        self.__profiles     = profiles

        self.__database = (database if database is not None else
                           TFCEncryptedDatabase(DBName.GROUPS, master_key, settings.program_id))

        self.__groups : dict[WindowUID, Group] = {}

        if os.path.isfile(self.__database.path_to_db):
            self.__load_groups()
        else:
            self.store_groups()

        self.__contact_list.conversation_order.update_groups(self)

    def _available_profile_ids(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return the profile IDs known by the attached profile directory."""
        return tuple(self.__profiles.profile_pub_keys())

    def _active_profile_id(self) -> O[OnionPublicKeyProfile]:
        """Return the selected profile ID."""
        return self.__profiles.active_profile_pub_key

    def _storage_profile_ids(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return profile IDs that require equally padded group partitions."""
        return self._available_profile_ids()

    @staticmethod
    def _key_for_group(group: Group) -> WindowUID:
        """Return the group conversation identifier used as a dictionary key."""
        return WindowUID.for_group(group)

    def __iter__(self) -> Iterator[Group]:
        """Iterate over Group objects in `self.groups`."""
        yield from self.__groups.values()

    def __len__(self) -> int:
        """Return the number of Group objects in `self.groups`."""
        return len(self.__groups)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Setters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_profile_update(self, migration: DatabaseRekeying) -> None:
        """Stage group partitions beside the updated profile directory."""
        self.__database.begin_profile_update(migration)

    def end_profile_update(self) -> None:
        """Restore ordinary group writes after the update has stopped."""
        self.__database.end_profile_update()

    def add_group(self,
                  group_name      : GroupName,
                  group_id        : GroupID,
                  log_messages    : BoolLogMessages,
                  notifications   : BoolShowNotifications,
                  members         : list['Contact'],
                  profile_pub_key : O[OnionPublicKeyProfile] = None,
                  ) -> None:
        """Add a new group to `self.groups` and write changes to the database."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        if owner is None:
            raise ValidationError('Group owner is required.')
        if not isinstance(owner, OnionPublicKeyProfile):
            raise ValidationError('Group owner had an invalid OnionPublicKeyProfile.')

        available = self._available_profile_ids()
        if owner not in available:
            raise ValidationError('Group owner is not present in the profile directory.')
        if any(member.profile_pub_key != owner for member in members):
            raise ValidationError('Group members must belong to the selected profile.')

        order_no, order_no_pinned = self.__contact_list.conversation_order.next_order_numbers(owner)
        if self.has_group(group_name, owner):
            current = self.get_group(group_name, owner)

            order_no        = current.order_no
            order_no_pinned = current.order_no_pinned

            del self.__groups[self._key_for_group(current)]

        group = Group(group_name, group_id,
                      log_messages,
                      notifications,
                      members,
                      self.__settings,
                      self.store_groups,
                      owner,
                      order_no,
                      order_no_pinned)

        self.__groups[self._key_for_group(group)] = group
        self.store_groups()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Deleters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_group_by_id(self,
                           group_id        : GroupID,
                           profile_pub_key : O[OnionPublicKeyProfile] = None,
                           ) -> None:
        """Remove the specified group from the group list.

        If a group with the matching group ID was found and removed,
        write changes to the database.
        """
        try:
            group = self.get_group_by_id(group_id, profile_pub_key)
        except KeyError:
            return
        key = self._key_for_group(group)
        if key in self.__groups:
            del self.__groups[key]
            self.store_groups()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Getters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def get_group(self, group_name: GroupName, profile_pub_key: O[OnionPublicKeyProfile] = None) -> Group:
        """Return Group object based on its name."""
        owner   = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        matches = [group for group in self
                   if group.group_name == group_name and (owner is None or group.profile_pub_key == owner)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ValidationError('Group name lookup requires an explicit profile.')
        raise KeyError(group_name)

    def get_group_by_id(self, group_id: GroupID, profile_pub_key: O[OnionPublicKeyProfile] = None) -> Group:
        """Return Group object based on its group ID."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        if owner is not None:
            return self.__groups[WindowUID.for_profile_group(owner, group_id)]

        matches = [group for group in self if group.group_id == group_id]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ValidationError('Group ID lookup requires an explicit profile.')
        raise KeyError(group_id)

    def get_group_by_window_uid(self, window_uid: WindowUID) -> Group:
        """Return the group with the specified profile-scoped window identity."""
        return self.__groups[window_uid]

    def get_groups_for_profile(self, profile_pub_key: OnionPublicKeyProfile) -> list[Group]:
        """Return groups owned by exactly one local profile."""
        return [group for group in self if group.profile_pub_key == profile_pub_key]

    def get_list_of_group_ids(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> list[GroupID]:
        """Return group IDs from one profile-local namespace."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        return [group.group_id for group in self if owner is None or group.profile_pub_key == owner]

    def get_list_of_group_names(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> list[GroupName]:
        """Return group names from one profile-local selector namespace."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        return [group.group_name for group in self.__groups.values()
                if owner is None or group.profile_pub_key == owner]

    def get_list_of_win_uids(self) -> list[WindowUID]:
        """Return list of window UIDs."""
        return [WindowUID.for_group(group) for group in self.__groups.values()]


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Status                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def has_group(self, group_name: GroupName, profile_pub_key: O[OnionPublicKeyProfile] = None) -> bool:
        """Return True if group list has a group with the specified name, else False."""
        try:
            self.get_group(group_name, profile_pub_key)
            return True
        except (KeyError, ValidationError):
            return False

    def has_group_id(self, group_id: GroupID, profile_pub_key: O[OnionPublicKeyProfile] = None) -> bool:
        """Return True if group list has a group with the specified group ID, else False."""
        try:
            self.get_group_by_id(group_id, profile_pub_key)
            return True
        except (KeyError, ValidationError):
            return False

    def size_of_largest_group(self) -> int:
        """Return size of the group that has the most members."""
        return max([0] + [len(g) for g in self.__groups.values()])

    def size_for_profile(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> int:
        """Return the number of groups owned by one profile."""
        owner = profile_pub_key if profile_pub_key is not None else self._active_profile_id()
        if owner is None:
            raise ValidationError('Group profile is required.')
        return len(self.get_groups_for_profile(owner))

    def size_of_largest_profile(self) -> int:
        """Return the largest number of groups owned by any one profile."""
        return max([0] + [self.size_for_profile(profile_pub_key)
                          for profile_pub_key in self._storage_profile_ids()])


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Padding                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __generate_dummy_group(self, profile_pub_key: OnionPublicKeyProfile) -> Group:
        """Generate a dummy Group object.

        The dummy group simplifies the code around the constant length
        serialization when the data is stored to, or read from the
        database.
        """
        return Group(group_name      = GroupName(DummyID.DUMMY_GROUP),
                     group_id        = GroupID(bytes(FieldLength.GROUP_ID)),
                     log_messages    = BoolLogMessages       (False),
                     notifications   = BoolShowNotifications (False),
                     members         = [],
                     settings        = self.__settings,
                     store_groups    = lambda: None,
                     profile_pub_key = profile_pub_key)

    def __pad_group_database(self,
                             profile_pub_key: OnionPublicKeyProfile,
                             groups         : list[Group],
                             ) -> bytes:
        """Pad one profile's group partition to its configured capacity."""
        number_of_dummies = self.__settings.max_number_of_groups - len(groups)
        if number_of_dummies < 0:
            raise ValidationError('Profile group partition exceeds configured capacity.')

        plaintext = b''.join(group.serialize() for group in groups)
        dummy     = self.__generate_dummy_group(profile_pub_key).serialize()
        return plaintext + number_of_dummies * dummy


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Storage                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def max_bytes(self) -> O[int]:
        """Return the ciphertext ceiling across supported group padding capacities."""
        # Accept supported prior padding capacities so loading can resize them.
        return encrypted_database_size_limit(DBName.GROUPS,
                                              self.__settings.program_id,
                                              profile_count = len(self._storage_profile_ids()))

    def serialize(self) -> bytes:
        """Serialize groups in the current profile-scoped database format."""
        profile_pub_keys = self._storage_profile_ids()
        known_profiles   = set(profile_pub_keys)
        if any(group.profile_pub_key not in known_profiles for group in self):
            raise ValidationError('Group database contains a group for an unknown profile.')

        partitions = b''.join(
            self.__pad_group_database(profile_pub_key, self.get_groups_for_profile(profile_pub_key))
            for profile_pub_key in profile_pub_keys)
        return self.__generate_group_db_header() + partitions

    def store_groups(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Write the list of groups to an encrypted database.

        This function will first generate a header that stores
        information about the group database content and padding at the
        moment of calling. Next, the function will serialize every Group
        object (including dummy groups) to form the constant length
        plaintext that will be encrypted and stored in the database.

        A profile-scoped group record with the default limit of 300
        members contains:

              56 bytes  local profile Onion Address
            + 1024 bytes padded group name
            +    4 bytes group ID
            +    3 bytes group settings
            +   16 bytes normal and pinned conversation positions
            + 300 * 56 bytes member Onion Addresses
            = 17,903 bytes

        Each profile has 300 group records, so its partition occupies
        `300 * 17,903 = 5,370,900` bytes. For `P` profiles, the plaintext
        size is `32 + P * 5,370,900` bytes, including the four 8-byte
        metadata fields. The encrypted file adds a 24-byte nonce and a
        16-byte authentication tag, making its total size
        `72 + P * 5,370,900` bytes.
        """
        self.__database.store_database(self.serialize(), replace)
        self.__contact_list.conversation_order.update_groups(self)

    def new_group_id(self) -> GroupID:
        """Return a new group ID unused by the active profile."""
        group_id_bytes = os.urandom(FieldLength.GROUP_ID)
        while group_id_bytes in [group_id.raw_bytes for group_id in self.get_list_of_group_ids()]:
            group_id_bytes = os.urandom(FieldLength.GROUP_ID)
        return GroupID(group_id_bytes)

    def __load_groups(self) -> None:
        """Load the current profile-scoped group database format.

        Every known profile must have one complete, equally padded
        partition. Dummy groups are discarded before real groups are
        reconstructed.
        """
        plaintext = self.__database.load_database(max_bytes=self.max_bytes)
        validate_bytes(plaintext, min_length=FieldLength.GROUP_DB_HEADER)

        serialized_header, group_data = separate_header(plaintext, header_length=FieldLength.GROUP_DB_HEADER)
        header_fields                 = split_byte_string(serialized_header, item_len=FieldLength.ENCODED_INTEGER)

        groups_per_profile, members_per_group, groups_in_largest_profile, members_in_largest_group = map(bytes_to_int, header_fields)

        if groups_per_profile <= 0 or members_per_group <= 0:
            raise ValidationError('Group database header contained an invalid padding capacity.')
        if groups_in_largest_profile > groups_per_profile or members_in_largest_group > members_per_group:
            raise ValidationError('Group database header contained an impossible content count.')

        bytes_per_group = (FieldLength.ONION_ADDRESS
                           + CompoundFieldLength.GROUP_STATIC
                           + members_per_group * FieldLength.ONION_ADDRESS)

        profile_pub_keys    = self._storage_profile_ids()
        available_profiles  = set(profile_pub_keys)
        records_per_profile = groups_per_profile
        expected_length     = len(profile_pub_keys) * records_per_profile * bytes_per_group

        validate_bytes(group_data, empty_allowed=expected_length == 0, is_length=expected_length)

        blocks               = split_byte_string(group_data, item_len=bytes_per_group)
        dummy_address        = OnionPublicKeyContact.from_onion_address(DummyID.DUMMY_MEMBER, DO_NOT_VALIDATE=True).serialize()
        group_header_lengths = [FieldLength.PADDED_UTF32_STR,
                                FieldLength.GROUP_ID,
                                FieldLength.ENCODED_BOOLEAN,
                                FieldLength.ENCODED_BOOLEAN,
                                FieldLength.ENCODED_BOOLEAN,
                                FieldLength.ENCODED_INTEGER,
                                FieldLength.ENCODED_INTEGER]

        partition_sizes = dict.fromkeys(profile_pub_keys, 0)
        group_counts    = dict.fromkeys(profile_pub_keys, 0)

        loaded_groups: dict[WindowUID, Group] = {}
        stored_largest_group = 0
        removed_missing_members = False

        # Validate loaded groups against their stored capacity without changing live settings yet.
        load_settings = copy.copy(self.__settings)
        load_settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(members_per_group)

        for serialized_group in blocks:
            validate_bytes(serialized_group, is_length=bytes_per_group)
            owner_bytes, serialized_group = separate_header(serialized_group, FieldLength.ONION_ADDRESS)
            try:
                profile_pub_key = OnionPublicKeyProfile.from_onion_address(owner_bytes.decode('ascii'))
            except (UnicodeDecodeError, ValidationError) as exc:
                raise ValidationError('Group database contained an invalid profile address.') from exc
            if profile_pub_key not in available_profiles:
                raise ValidationError('Group database referenced an unknown profile.')
            partition_sizes[profile_pub_key] += 1

            (name_bytes, group_id_bytes, log_messages_byte, notification_byte, preview_byte,
             order_bytes, pinned_order_bytes, serialized_members) \
                = separate_headers(serialized_group, group_header_lengths)

            group_name = GroupName(padded_bytes_to_str(name_bytes))
            if group_name.value == DummyID.DUMMY_GROUP:
                continue

            member_addresses = [a for a in split_byte_string(serialized_members, item_len=FieldLength.ONION_ADDRESS) if a != dummy_address]
            try:
                stored_member_keys = [OnionPublicKeyContact.from_onion_address(a.decode('ascii')) for a in member_addresses]
            except (UnicodeDecodeError, ValidationError) as exc:
                raise ValidationError('Group database contained an invalid member address.') from exc

            stored_largest_group = max(stored_largest_group, len(stored_member_keys))
            available_members    = []
            for member_key in stored_member_keys:
                try:
                    available_members.append(self.__contact_list.get_contact_by_pub_key(member_key, profile_pub_key))
                except KeyError:
                    removed_missing_members = True

            group = Group(group_name           = group_name,
                          group_id             = GroupID(group_id_bytes),
                          log_messages         = BoolLogMessages(bytes_to_bool(log_messages_byte)),
                          notifications        = BoolShowNotifications(bytes_to_bool(notification_byte)),
                          show_message_preview = BoolShowMessagePreview(bytes_to_bool(preview_byte)),
                          members              = available_members,
                          settings             = load_settings,
                          store_groups         = self.store_groups,
                          profile_pub_key      = profile_pub_key,
                          order_no             = IntOrderNo(bytes_to_int(order_bytes)),
                          order_no_pinned      = IntOrderNoPinned(bytes_to_int(pinned_order_bytes)))
            identity = self._key_for_group(group)
            if identity in loaded_groups:
                raise ValidationError('Group database contained a duplicate identity.')
            loaded_groups[identity] = group
            group_counts[profile_pub_key] += 1

        if any(size != records_per_profile for size in partition_sizes.values()):
            raise ValidationError('Group database contained an incorrectly padded profile partition.')
        if max([0] + list(group_counts.values())) != groups_in_largest_profile:
            raise ValidationError('Group database header contained an incorrect group count.')
        if stored_largest_group != members_in_largest_group:
            raise ValidationError('Group database header contained an incorrect member count.')

        self.__groups = loaded_groups
        self.__update_db_size_setting(
            groups_in_largest_profile = groups_in_largest_profile,
            members_in_largest_group  = members_in_largest_group)
        for group in self.__groups.values():
            group.settings = self.__settings

        resize_required = (groups_per_profile != self.__settings.max_number_of_groups
                           or members_per_group != self.__settings.max_number_of_group_members)
        if resize_required or removed_missing_members:
            self.store_groups()

    def __update_db_size_setting(self,
                                 *,
                                 groups_in_largest_profile : int,
                                 members_in_largest_group  : int
                                 ) -> None:
        """\
        Adjust TFC's settings automatically if the loaded group database
        was stored using larger database setting values.

        The encrypted metadata allows a restored database to increase
        local padding settings when its partitions are larger.
        """
        update_db = False

        if groups_in_largest_profile > self.__settings.max_number_of_groups:
            capacity = round_up(groups_in_largest_profile, DatabaseLiterals.DB_PADDING_MULTIPLIER)
            self.__settings.max_number_of_groups = IntMaxNumberOfGroups(capacity)
            update_db = True

        if members_in_largest_group > self.__settings.max_number_of_group_members:
            capacity = round_up(members_in_largest_group, DatabaseLiterals.DB_PADDING_MULTIPLIER)
            self.__settings.max_number_of_group_members = IntMaxNumberOfGroupMembers(capacity)
            update_db = True

        if update_db:
            self.__settings.store_settings()

    def __generate_group_db_header(self) -> bytes:
        """Generate group database metadata header.

        The four 8-byte fields store the number of group slots per
        profile, member slots per group, groups in the fullest profile,
        and members in the largest group. The first two determine record
        boundaries; the latter two allow safe padding-setting increases
        after restoring a database.
        """
        values = (self.__settings.max_number_of_groups,
                  self.__settings.max_number_of_group_members,
                  self.size_of_largest_profile(),
                  self.size_of_largest_group())
        return b''.join(int_to_bytes(value) for value in values)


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
