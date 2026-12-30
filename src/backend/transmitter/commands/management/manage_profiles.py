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

import time

from dataclasses import dataclass
from datetime import datetime
from multiprocessing import Process
from queue import Empty
from random import SystemRandom
from typing import Callable, Optional as O, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.backend.transmitter.commands.profile_contact import serialize_contact_migration
from src.backend.transmitter.key_exchanges.key_trust_level import EXISTING_KEX_STATUSES
from src.backend.transmitter.queue_packet.queue_packet import GeneratedMessageWindow, MessageRequest, queue_command, queue_message
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.entities.profile import Profile, ProfileReplica, ProfileScheduleRow
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, ValidationError
from src.common.statics import KexStatus, KeyDBMgmt, RxCommand, SettingLimitsInt
from src.common.types_custom import BoolAllowContactRequests, IntOrderNo, IntOrderNoPinned, StrPlaintextMessage
from src.common.utils.encoding import int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.database.db_onion import ProfileList
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.queues import TxQueue
    from src.database.db_groups import GroupList
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import OnionService
    from src.database.db_pending_keys import PendingKeys
    from src.database.db_settings import Settings

PROFILE_RENAME_UNUSED_ORDER  = 0
MAX_PROFILE_SNAPSHOT_RECORDS = SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX


@dataclass(frozen=True, slots=True)
class ProfileSnapshotPayload:
    """Receiver-safe ordered profile state prepared for encrypted replication."""

    profiles               : tuple[ProfileReplica, ...]
    active_profile_pub_key : OnionPublicKeyProfile

    def __post_init__(self) -> None:
        """Reject a snapshot that cannot represent the Receiver's stored profile state."""
        if not isinstance(self.profiles, tuple):
            raise ValidationError('Profile snapshot records must be a tuple.')
        if not 1 <= len(self.profiles) <= MAX_PROFILE_SNAPSHOT_RECORDS:
            raise ValidationError('Profile snapshot count is invalid.')
        if not all(isinstance(profile, ProfileReplica) for profile in self.profiles):
            raise ValidationError('Profile snapshot contained an invalid record.')
        if not isinstance(self.active_profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Profile snapshot had an invalid active OnionPublicKeyProfile.')

        profile_pub_keys = tuple(profile.profile_pub_key for profile in self.profiles)

        if len(set(profile_pub_keys)) != len(profile_pub_keys):
            raise ValidationError('Profile snapshot contained duplicate IDs.')
        if len({profile.name.casefold() for profile in self.profiles}) != len(self.profiles):
            raise ValidationError('Profile snapshot contained duplicate names.')
        if {profile.order_no for profile in self.profiles} != set(range(len(self.profiles))):
            raise ValidationError('Profile snapshot ordering is invalid.')
        if self.active_profile_pub_key not in profile_pub_keys:
            raise ValidationError('Profile snapshot active ID is absent.')

    def serialize(self) -> bytes:
        """Serialize the bounded snapshot without Source-owned secret fields."""
        return (int_to_bytes(len(self.profiles))
                + self.active_profile_pub_key.public_bytes_raw
                + b''.join(profile.serialize() for profile in self.profiles))


@dataclass(frozen=True, slots=True)
class ProfileDisplay:
    """Trusted profile state exposed to a presentation layer."""
    profile_pub_key       : str
    name                  : str
    onion_address         : str
    truncated_address     : str
    active                : bool
    desired_online        : bool
    bring_online_on_login : bool
    timezone_name         : str
    schedule              : tuple[ProfileScheduleRow, ...]

    order_no_pinned : IntOrderNoPinned = IntOrderNoPinned(0)


@dataclass(frozen=True, slots=True)
class ProfileDeletionImpact:
    """Profile-owned state summarized before destructive deletion."""
    contacts          : int
    groups            : int
    pending_exchanges : int
    cached_keysets    : int

    @property
    def blocks_deletion(self) -> bool:
        """Return whether visible profile state must be removed first."""
        return bool(self.contacts or self.groups)


def profile_display(profile: Profile, *, active: bool) -> ProfileDisplay:
    """Build a trusted snapshot from the Transmitter's stored profiles."""
    return ProfileDisplay(profile_pub_key       = profile.profile_pub_key.public_bytes_raw.hex(),
                          name                  = profile.name,
                          onion_address         = profile.onion_address,
                          truncated_address     = f'U:{profile.onion_private_key.short_addr}',
                          active                = active,
                          desired_online        = profile.desired_online,
                          bring_online_on_login = profile.bring_online_on_login,
                          timezone_name         = profile.timezone_name,
                          schedule              = profile.schedule,
                          order_no_pinned       = profile.order_no_pinned)


class ProfileManagementBackend:
    """Manage Source profiles and send updates to Receiver and Relay."""

    queues        : 'TxQueue'
    settings      : 'Settings'
    contact_list  : ContactList
    group_list    : 'GroupList'
    local_key_db  : 'LocalKeyDB'
    master_key    : 'MasterKey'
    onion_service : 'OnionService'
    pending_keys  : 'PendingKeys'
    process_list  : list[Process]

    move_contact_logs: Callable[[OnionPublicKeyProfile, OnionPublicKeyContact,
                                 OnionPublicKeyProfile, OnionPublicKeyContact], None]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Profile State and Replication                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def list_profiles(self) -> list[ProfileDisplay]:
        """Return trusted profiles in stable display order."""
        active_profile_pub_key = self.onion_service.profiles.active_profile_pub_key

        ordered = sorted(self.onion_service.profiles,
                         key=lambda profile: (profile.order_no_pinned == 0, profile.order_no_pinned or profile.order_no))
        return [profile_display(profile, active=profile.profile_pub_key == active_profile_pub_key)
                for profile in ordered]

    def get_profile_contacts(self, profile_id_hex: str) -> list['Contact']:
        """Return the specified local profile's stored contacts."""
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        try:
            self.onion_service.profiles.get_profile(profile_pub_key)
        except KeyError as error:
            raise ValidationError('Profile no longer exists.') from error
        return self.contact_list.get_contacts_for_profile(profile_pub_key)

    def get_profile_public_key(self, profile_id_hex: str) -> OnionPublicKeyProfile:
        """Return the specified local profile's public key."""
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        try:
            profile = self.onion_service.profiles.get_profile(profile_pub_key)
        except KeyError as error:
            raise ValidationError('Profile no longer exists.') from error
        return profile.profile_pub_key

    def send_migration_request(self, record: MigrationRequestRecord) -> None:
        """Validate ownership and queue public requests with encrypted messages."""
        raise_if_traffic_masking(self.settings)
        try:
            self.onion_service.profiles.get_profile(record.existing_profile)
            self.onion_service.profiles.get_profile(record.new_profile)
        except KeyError as error:
            raise ValidationError('Migration profile no longer exists.') from error

        profile_contacts = self.contact_list.get_contacts_for_profile(record.existing_profile)
        contact_keys     = {contact.onion_pub_key for contact in profile_contacts}
        if not record.contacts_to_migrate:
            raise ValidationError('Select contacts to migrate.')
        if any(contact not in contact_keys for contact in record.contacts_to_migrate):
            raise ValidationError('Migration contact no longer belongs to the source profile.')

        selected_contacts = [contact for contact in profile_contacts if contact.onion_pub_key in record.contacts_to_migrate]
        if any(contact.is_blocked for contact in selected_contacts):
            raise ValidationError('Unblock selected contacts before sending a migration request.')
        if any(contact.receiver_migration_code is not None for contact in selected_contacts):
            raise ValidationError('Finish the Receiver confirmation before starting another migration for this contact.')
        if any(contact.profile_pub_key_migration not in (None, record.new_profile) for contact in selected_contacts):
            raise ValidationError('Finish the pending migration before choosing another destination for this contact.')

        self.contact_list.start_migrations(selected_contacts, record.new_profile)

        # Start destination-owned confirmation fetches before the recipient revokes the old route.
        self._queue_relay_profile_snapshot()
        for contact in selected_contacts:
            self._queue_migration_message(contact, record.new_profile)
            contact_record = MigrationRequestRecord(contact.profile_pub_key, record.new_profile, (contact.onion_pub_key,))
            request = DatagramMigrationRequest(contact_record,
                                                recipient         = contact.onion_pub_key,
                                                confirmation_code = contact.migration_confirmation_code)
            queue_relay_datagram(self.queues, request)

    def get_pending_migration(self, address: str) -> O[DatagramMigrationRequest]:
        """Return the selected profile's pending migration for this contact."""
        try:
            contact = self.contact_list.get_contact_by_address_or_nick(address)
        except KeyError:
            return None
        new_profile = contact.profile_pub_key_migration
        if new_profile is None:
            return None

        record = MigrationRequestRecord(contact.profile_pub_key, new_profile, (contact.onion_pub_key,))
        return DatagramMigrationRequest(record,
                                         recipient         = contact.onion_pub_key,
                                         confirmation_code = contact.migration_confirmation_code)

    def resend_migration_request(self, address: str) -> None:
        """Resend the pending request and encrypted message with the original code."""
        raise_if_traffic_masking(self.settings)
        request = self.get_pending_migration(address)
        if request is None:
            raise ValidationError('This contact has no pending migration.')
        try:
            self.onion_service.profiles.get_profile(request.migration_request.new_profile)
        except KeyError as error:
            raise ValidationError('Migration destination profile no longer exists.') from error
        contact = self.contact_list.get_contact_by_pub_key(request.pub_key_contact, request.profile_pub_key)
        self._queue_migration_message(contact, request.migration_request.new_profile)
        queue_relay_datagram(self.queues, request)

    def _queue_migration_message(self,
                                 contact     : 'Contact',
                                 new_profile : OnionPublicKeyProfile,
                                 ) -> None:
        """Send the destination address prefix through the contact's existing keys."""
        address   = new_profile.onion_address
        plaintext = StrPlaintextMessage(
            "This is an automated message. I'm migrating you to a new TFC address that starts with: "
            f'{address[:len(address) // 2]}. See the Migration Request on Relay Program for the full address.')

        timestamp = datetime.now()
        delete_at = int(timestamp.timestamp()) + contact.self_destruct_msg_timer if contact.self_destruct_msg_timer else 0
        message   = MessageRequest(plaintext, timestamp=timestamp, delete_at=delete_at)
        window    = GeneratedMessageWindow(WindowUID.for_contact(contact), [contact])
        queue_message(self.settings, self.queues, window, message)

    def begin_contact_migration(self,
                                old_profile : OnionPublicKeyProfile,
                                contact_key : OnionPublicKeyContact,
                                relay_code  : str
                                ) -> bool:
        """\
        Accept Relay's response code and send the encrypted move to Receiver.

        One contact database write reserves the Relay code and activates the
        Receiver code. A restart after that write resumes at Receiver with
        the same code. Hide the Relay code only after the write succeeds.
        """
        raise_if_traffic_masking(self.settings)
        contact = self._pending_migration_contact(old_profile, contact_key)
        if contact.receiver_migration_code is not None:
            raise ValidationError('Relay confirmation is complete. Enter the Receiver confirmation code.')
        if ConfirmationCodeMigration.from_hex(relay_code) != contact.migration_confirmation_code:
            return False
        self._validate_contact_migration(contact)

        self.contact_list.start_receiver_migration(contact)
        self._queue_contact_migration(contact)
        return True

    def awaits_receiver_migration_code(self,
                                       old_profile : OnionPublicKeyProfile,
                                       contact_key : OnionPublicKeyContact
                                       ) -> bool:
        """Return whether Relay was confirmed and the Receiver code was saved."""
        try:
            contact = self.contact_list.get_contact_by_pub_key(contact_key, old_profile)
        except KeyError:
            return False
        return contact.receiver_migration_code is not None

    def resend_contact_migration(self,
                                 old_profile : OnionPublicKeyProfile,
                                 contact_key : OnionPublicKeyContact
                                 ) -> None:
        """Resend this contact's Receiver command with the same confirmation code."""
        raise_if_traffic_masking(self.settings)
        contact = self._pending_migration_contact(old_profile, contact_key)
        self._queue_contact_migration(contact)

    def complete_contact_migration(self,
                                   old_profile   : OnionPublicKeyProfile,
                                   contact_key   : OnionPublicKeyContact,
                                   receiver_code : str
                                   ) -> bool:
        """Accept Receiver's code, move the contact, and close Relay's response."""
        raise_if_traffic_masking(self.settings)
        contact = self._pending_migration_contact(old_profile, contact_key)
        code    = contact.receiver_migration_code
        if code is None:
            raise ValidationError('Confirm the migration with Relay first.')
        if ConfirmationCodeMigration.from_hex(receiver_code) != code:
            return False

        new_profile, key_store = self._validate_contact_migration(contact)

        if key_store.has_keyset(contact_key, old_profile):
            sender = self._sender_process()
            if sender is not None and sender.is_alive():
                self.queues.key_store_mgmt.put((KeyDBMgmt.MIGRATE_CONTACT, old_profile, new_profile, contact_key))
                self._synchronized_key_store()
            else:
                key_store.migrate_contact(old_profile, new_profile, contact_key)
        self.move_contact_logs(old_profile, contact_key, new_profile, contact_key)
        self.contact_list.complete_contact_migration(old_profile, contact_key)

        new_uid = WindowUID.for_contact(contact)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.KEY_EX_CONFIRM, new_uid.raw_bytes))
        self._queue_relay_profile_snapshot()
        queue_relay_datagram(self.queues, DatagramCloseMigrationResponse(old_profile, contact_key))
        return True

    def _pending_migration_contact(self,
                                   old_profile : OnionPublicKeyProfile,
                                   contact_key : OnionPublicKeyContact
                                   ) -> 'Contact':
        """Find the source contact and require a saved pending migration."""
        try:
            contact = self.contact_list.get_contact_by_pub_key(contact_key, old_profile)
        except KeyError as error:
            raise ValidationError('The migration contact no longer belongs to the source profile.') from error
        if contact.profile_pub_key_migration is None:
            raise ValidationError('This contact has no pending migration.')
        return contact

    def _validate_contact_migration(self, contact: 'Contact') -> tuple[OnionPublicKeyProfile, KeyStore]:
        """Reject a move that would collide with destination state or orphan a group member."""
        new_profile = contact.profile_pub_key_migration
        if new_profile is None:
            raise ValidationError('This contact has no pending migration.')
        try:
            self.onion_service.profiles.get_profile(new_profile)
        except KeyError as error:
            raise ValidationError('Migration destination profile no longer exists.') from error
        if self.contact_list.has_onion_pub_key(contact.onion_pub_key, new_profile):
            raise ValidationError('The destination profile already contains this contact.')
        if len(self.contact_list.get_contacts_for_profile(new_profile)) >= self.settings.max_number_of_contacts:
            raise ValidationError('The destination profile has no room for this contact.')
        if any(contact in group.members for group in self.group_list.get_groups_for_profile(contact.profile_pub_key)):
            raise ValidationError('Remove this contact from its old-profile groups before migrating it.')

        key_store = self._synchronized_key_store()
        if not (key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key)
                or key_store.has_keyset(contact.onion_pub_key, new_profile)):
            raise ValidationError('Complete the key exchange before migrating this contact.')
        if (key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key)
                and key_store.has_keyset(contact.onion_pub_key, new_profile)):
            raise ValidationError('The destination profile already contains this contact keyset.')
        if (key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key)
                and len(key_store.get_keysets_for_profile(new_profile)) >= self.settings.max_number_of_contacts):
            raise ValidationError('The destination profile has no room for this contact keyset.')
        return new_profile, key_store

    def _queue_contact_migration(self, contact: 'Contact') -> None:
        """Queue the persisted Receiver stage and hide Relay's code again on retry."""
        new_profile = contact.profile_pub_key_migration
        if new_profile is None:
            raise ValidationError('This contact has no pending migration.')
        code = contact.receiver_migration_code
        if code is None:
            raise ValidationError('Confirm the migration with Relay first.')

        migration = MigrationRequestRecord(contact.profile_pub_key, new_profile, (contact.onion_pub_key,))
        command   = SerializedCommand(RxCommand.MIGRATE_CONTACT, serialize_contact_migration(migration, code))
        queue_command(self.settings, self.queues, command)
        queue_relay_datagram(self.queues, DatagramHideMigrationCCode(contact.profile_pub_key, contact.onion_pub_key))

    def queue_address_change_input(self,
                                   profile_pub_key : OnionPublicKeyProfile,
                                   partial_address : str,
                                   ) -> None:
        """Send replacement-account typing feedback under its explicit local profile."""
        raise_if_traffic_masking(self.settings)
        try:
            self.onion_service.profiles.get_profile(profile_pub_key)
        except KeyError as error:
            raise ValidationError('Profile no longer exists.') from error

        datagram = DatagramRelayDiffComparisonAddressChange(profile_pub_key, partial_address.encode('ascii'))
        queue_relay_datagram(self.queues, datagram)

    def create_profile(self, name: str) -> ProfileDisplay:
        """Create a profile and replicate the resulting authoritative state."""
        raise_if_traffic_masking(self.settings)
        key_store               = self._synchronized_key_store()
        relay_session_confirmed = self.onion_service.profiles.has_delivered_profiles
        profile                 = self.onion_service.profiles.create_profile(name, desired_online=True)
        self.contact_list.store_contacts()
        self.group_list.store_groups()
        self._update_key_store_profiles(key_store)

        if self.local_key_db.has_keyset:
            queue_command(self.settings, self.queues, profile_create_command(profile))
        self._queue_relay_profile_snapshot()
        if relay_session_confirmed:
            self.onion_service.profiles.mark_delivered(profile.profile_pub_key)

        return profile_display(profile,
                               active=profile.profile_pub_key == self.onion_service.profiles.active_profile_pub_key)

    def rename_profile(self, profile_id_hex: str, name: str) -> ProfileDisplay:
        """Rename a profile locally and on Receiver without changing identity."""
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        self.onion_service.profiles.rename(profile_pub_key, name)
        profile = self.onion_service.profiles.get_profile(profile_pub_key)

        if self.local_key_db.has_keyset:
            queue_command(self.settings,
                          self.queues,
                          profile_rename_command(ProfileReplica.from_profile(profile)))

        return profile_display(profile,
                               active=profile_pub_key == self.onion_service.profiles.active_profile_pub_key)

    def select_profile(self, profile_id_hex: str) -> ProfileDisplay:
        """Select the Source profile and make Receiver follow the selection."""
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        self.onion_service.profiles.set_active(profile_pub_key)
        if self.local_key_db.has_keyset:
            queue_command(self.settings, self.queues, profile_select_command(profile_pub_key))
        return profile_display(self.onion_service.profiles.active_profile, active=True)

    def delete_empty_profile(self, profile_id_hex: str) -> None:
        """Delete a profile after all profile-owned state has been removed."""
        raise_if_traffic_masking(self.settings)
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        if self.contact_list.get_contacts_for_profile(profile_pub_key):
            raise RuntimeError('Delete the profile contacts before deleting the profile.')
        if any(contact.profile_pub_key_migration == profile_pub_key for contact in self.contact_list.get_list_of_contacts()):
            raise RuntimeError('Complete the migrations targeting this profile before deleting it.')
        if any(group.profile_pub_key == profile_pub_key for group in self.group_list):
            raise RuntimeError('Delete the profile groups before deleting the profile.')

        for record in tuple(self.pending_keys.get_list_of_pending_keys()):
            if record.profile_pub_key == profile_pub_key:
                self.pending_keys.remove(record.address, profile_pub_key)

        key_store = self._ensure_profile_key_store_empty(profile_pub_key)
        self.onion_service.profiles.delete(profile_pub_key)
        self.contact_list.store_contacts()
        self.group_list.store_groups()
        self._update_key_store_profiles(key_store)
        if self.local_key_db.has_keyset:
            queue_command(self.settings, self.queues, profile_delete_command(profile_pub_key))
        self._queue_relay_profile_snapshot()

    def profile_deletion_impact(self, profile_id_hex: str) -> ProfileDeletionImpact:
        """Summarize profile-owned trusted state before deletion."""
        raise_if_traffic_masking(self.settings)
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        self.onion_service.profiles.get_profile(profile_pub_key)

        contacts          = self.contact_list.get_contacts_for_profile(profile_pub_key)
        groups            = [group for group in self.group_list if group.profile_pub_key == profile_pub_key]
        pending_exchanges = sum(record.profile_pub_key == profile_pub_key for record in self.pending_keys.get_list_of_pending_keys())
        key_store         = self._synchronized_key_store()
        cached_keysets    = len(key_store.get_keysets_for_profile(profile_pub_key))

        return ProfileDeletionImpact(len(contacts), len(groups), pending_exchanges, cached_keysets)

    def update_profile_schedule(self,
                                profile_id_hex        : str,
                                *,
                                bring_online_on_login : bool,
                                timezone_name         : str,
                                schedule              : tuple[ProfileScheduleRow, ...],
                                ) -> ProfileDisplay:
        """Validate, persist, and push profile schedule policy to Relay."""
        raise_if_traffic_masking(self.settings)
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        profile = self.onion_service.profiles.get_profile(profile_pub_key)
        if not isinstance(bring_online_on_login, bool):
            raise ValidationError('Bring-online-on-login must be boolean.')
        validated_timezone = profile.validate_timezone(timezone_name)
        if len(schedule) != 7 or not all(isinstance(row, ProfileScheduleRow) for row in schedule):
            raise ValidationError('Profile schedule must contain seven weekday rows.')

        profile.bring_online_on_login = bring_online_on_login
        profile.timezone_name         = validated_timezone
        profile.schedule              = schedule
        self.onion_service.profiles.store_profiles()
        self._queue_relay_profile_snapshot()

        return profile_display(profile,
                               active=profile_pub_key == self.onion_service.profiles.active_profile_pub_key)

    def set_profile_online(self, profile_id_hex: str, online: bool) -> ProfileDisplay:
        """Save the requested online state and tell Relay to bring the profile online or offline."""
        raise_if_traffic_masking(self.settings)
        if not isinstance(online, bool):
            raise ValidationError('Profile online state must be boolean.')

        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex)))
        profile = self.onion_service.profiles.get_profile(profile_pub_key)
        profile.desired_online = online
        self.onion_service.profiles.store_profiles()
        command = (DatagramRelayBringProfileOnline(profile_pub_key) if online else DatagramRelayTakeProfileOffline(profile_pub_key))
        queue_relay_datagram(self.queues, command)

        return profile_display(profile, active=profile_pub_key == self.onion_service.profiles.active_profile_pub_key)

    def _ensure_profile_key_store_empty(self, profile_pub_key: OnionPublicKeyProfile) -> KeyStore:
        """Delete orphan key rows and order deletion after their disk commit."""
        key_store = self._synchronized_key_store()
        keysets   = key_store.get_keysets_for_profile(profile_pub_key)
        sender    = self._sender_process()

        if keysets and sender is not None and sender.is_alive():
            for keyset in keysets:
                self.queues.key_store_mgmt.put((KeyDBMgmt.DELETE_ROW,
                                                keyset.onion_pub_key_contact,
                                                keyset.onion_pub_key_profile))
            key_store = self._synchronized_key_store()
        else:
            for keyset in keysets:
                key_store.remove_keyset(keyset.onion_pub_key_contact, keyset.onion_pub_key_profile)

        if key_store.get_keysets_for_profile(profile_pub_key):
            raise RuntimeError('Delete the profile key material before deleting the profile.')
        return key_store

    def _update_key_store_profiles(self, key_store: KeyStore) -> None:
        """Resize KeyStore partitions in the process that owns current ratchet state."""
        profile_pub_keys = tuple(self.onion_service.profiles.profile_pub_keys())
        sender = self._sender_process()
        if sender is not None and sender.is_alive():
            self.queues.key_store_mgmt.put((KeyDBMgmt.UPDATE_PROFILES, profile_pub_keys))
            self._synchronized_key_store()
        else:
            key_store.update_profiles(profile_pub_keys)

    def _sender_process(self) -> O[Process]:
        """Return the sender process when it is present in the backend process list."""
        return next((process for process in self.process_list if process.name == 'sender'), None)

    def _synchronized_key_store(self) -> KeyStore:
        """Return a disk view ordered after earlier sender KeyStore mutations."""
        sender = self._sender_process()
        if sender is not None and sender.is_alive():
            self.queues.key_store_mgmt.put((KeyDBMgmt.CONFIRM_SYNC,))
            deadline       = time.monotonic() + 5.0
            acknowledgment = None

            while time.monotonic() < deadline:
                try:
                    acknowledgment = self.queues.key_mgmt_ack.get(
                        timeout=max(0.01, deadline - time.monotonic()))
                except Empty:
                    break
                if acknowledgment == (KeyDBMgmt.CONFIRM_SYNC,):
                    break
                raise RuntimeError('KeyStore returned an unexpected synchronization response.')
            else:
                raise RuntimeError('Timed out waiting for KeyStore synchronization.')

            if acknowledgment != (KeyDBMgmt.CONFIRM_SYNC,):
                raise RuntimeError('Timed out waiting for KeyStore synchronization.')

            # The live sender owns pending writes, including writes started after its acknowledgment.
            return KeyStore(self.master_key, self.settings, self.onion_service.profiles, recover_pending_write=False)

        return KeyStore(self.master_key, self.settings, self.onion_service.profiles)

    def _queue_relay_profile_snapshot(self) -> None:
        """Queue an ordered Relay refresh after profile membership changes."""
        raise_if_traffic_masking(self.settings)
        if not self.onion_service.profiles.has_delivered_profiles:
            return

        datagram = relay_profile_snapshot(self.onion_service.profiles,
                                          self.contact_list,
                                          self.settings.allow_contact_requests,
                                          buffer_key=self.onion_service.buffer_key)
        queue_relay_datagram(self.queues, datagram)


def profile_snapshot_command(profiles: ProfileList) -> SerializedCommand:
    """Return the complete ordered Receiver replica command."""
    if not isinstance(profiles, ProfileList):
        raise ValidationError('Profile snapshot command requires a ProfileList.')

    payload = ProfileSnapshotPayload(tuple(ProfileReplica.from_profile(profile) for profile in profiles),
                                     profiles.active_profile_pub_key)
    return SerializedCommand(RxCommand.PROFILE_SNAPSHOT, payload.serialize())


def profile_create_command(profile: Profile) -> SerializedCommand:
    """Return an incremental encrypted profile creation command."""
    if not isinstance(profile, Profile):
        raise ValidationError('Profile creation command requires a Profile.')
    return SerializedCommand(RxCommand.PROFILE_CREATE, ProfileReplica.from_profile(profile).serialize())


def profile_rename_command(profile: ProfileReplica) -> SerializedCommand:
    """Return an incremental encrypted rename command."""
    if not isinstance(profile, ProfileReplica):
        raise ValidationError('Profile rename command requires a ProfileReplica.')

    rename_record = ProfileReplica(profile_pub_key = profile.profile_pub_key,
                                   name            = profile.name,
                                   order_no        = IntOrderNo(PROFILE_RENAME_UNUSED_ORDER),
                                   generation      = profile.generation)
    return SerializedCommand(RxCommand.PROFILE_RENAME, rename_record.serialize())


def profile_delete_command(profile_pub_key: OnionPublicKeyProfile) -> SerializedCommand:
    """Return an encrypted profile deletion command."""
    if not isinstance(profile_pub_key, OnionPublicKeyProfile):
        raise ValidationError('Profile deletion command requires a OnionPublicKeyProfile.')
    return SerializedCommand(RxCommand.PROFILE_DELETE, profile_pub_key.public_bytes_raw)


def profile_select_command(profile_pub_key: OnionPublicKeyProfile) -> SerializedCommand:
    """Return an encrypted active-profile selection command."""
    if not isinstance(profile_pub_key, OnionPublicKeyProfile):
        raise ValidationError('Profile selection command requires a OnionPublicKeyProfile.')
    return SerializedCommand(RxCommand.PROFILE_SELECT, profile_pub_key.public_bytes_raw)


def relay_profile_snapshot(profiles               : ProfileList,
                           contacts               : ContactList,
                           allow_contact_requests : BoolAllowContactRequests,
                           *,
                           buffer_key             : BufferKey,
                           ) -> DatagramRelaySetupProfiles:
    """Build a Relay snapshot without exposing stored profile or contact order."""
    all_profiles = list(profiles)
    if not all_profiles:
        raise ValidationError('Relay profile snapshot requires at least one profile.')

    active_profile_pub_key = profiles.active_profile_pub_key
    active_profile         = next((profile for profile in all_profiles if profile.profile_pub_key == active_profile_pub_key), all_profiles[0])
    confirmation_code      = profiles.confirmation_code(active_profile.profile_pub_key)
    all_contacts           = list(contacts.get_list_of_contacts())
    profile_pub_keys       = {profile.profile_pub_key for profile in all_profiles}
    if any(contact.profile_pub_key not in profile_pub_keys for contact in all_contacts):
        raise ValidationError('Contact referenced a profile absent from the Relay snapshot.')

    # Shuffle export copies so neither stored order nor active selection determines position.
    rng = SystemRandom()
    rng.shuffle(all_profiles)
    rng.shuffle(all_contacts)

    records = []
    for profile in all_profiles:
        owned    = tuple(contact               for contact in all_contacts if contact.profile_pub_key == profile.profile_pub_key)
        pending  = tuple(contact.onion_pub_key for contact in owned        if contact.kex_status == KexStatus.PUB_KEY_PENDING)
        existing = tuple(contact.onion_pub_key for contact in owned        if contact.kex_status in EXISTING_KEX_STATUSES)

        migration_contacts = list({contact.onion_pub_key for contact in all_contacts
                                    if contact.profile_pub_key_migration == profile.profile_pub_key}
                                   - set(pending) - set(existing))
        rng.shuffle(migration_contacts)

        records.append(RelayProfileSetupRecord(onion_private_key     = profile.onion_private_key,
                                               buffer_key            = buffer_key,
                                               confirmation_code     = confirmation_code,
                                               desired_online        = profile.desired_online,
                                               pending_contacts      = pending,
                                               existing_contacts     = existing,
                                               migration_contacts    = tuple(migration_contacts),
                                               generation            = profile.generation,
                                               bring_online_on_login = profile.bring_online_on_login,
                                               timezone_name         = profile.timezone_name,
                                               schedule              = profile.schedule))

    return DatagramRelaySetupProfiles(profiles               = tuple(records),
                                      allow_contact_requests = allow_contact_requests)
