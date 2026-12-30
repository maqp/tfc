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

import contextlib
import io

from dataclasses import dataclass
from multiprocessing import Process
from queue import Empty
from typing import cast, Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.manage_profiles import relay_profile_snapshot
from src.backend.transmitter.commands.profile_contact import (
    serialize_contact_address_change,
    serialize_profile_contact_identity,
    serialize_profile_contact_rename,
)
from src.backend.transmitter.commands.security.change_master_key import wait_for_log_writer_halt
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, SoftError, ValidationError
from src.common.statics import ContactSettingKey, ContactSettingValueHeader, FieldLength, FileReceptionMode, KeyDBMgmt, LogWriterMgmt, RxCommand
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolLogMessages,
    BoolRespectSelfDestructMsg,
    BoolRespectMsgDelReq,
    BoolRespectWhisperMsg,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntSelfDestructMsgTimer,
)
from src.common.utils.encoding import bool_to_bytes, int_to_bytes
from src.common.utils.validators import validate_int, validate_nick
from src.database.db_keys import KeyStore
from src.database.db_logs import MessageLog
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import OnionService
    from src.database.db_pending_keys import PendingKeys
    from src.database.db_settings import Settings

CONTACT_SETTING_COMMANDS: dict[ContactSettingKey, RxCommand] = {
    ContactSettingKey.LOGGING: RxCommand.CH_LOGGING,
    ContactSettingKey.STORE: RxCommand.CH_FILE_RECV,
    ContactSettingKey.NOTIFY: RxCommand.CH_NOTIFY,
    ContactSettingKey.PREVIEW: RxCommand.CH_MSG_PREVIEW,
    ContactSettingKey.RESPECT_WHISPER: RxCommand.CH_RESPECT_WHISPER,
    ContactSettingKey.RESPECT_SELF_DESTRUCT: RxCommand.CH_RESPECT_SELF_DESTRUCT,
    ContactSettingKey.RESPECT_MSG_DEL: RxCommand.CH_RESPECT_MSG_DEL,
}


class ContactManagementWindow(Protocol):
    """Selected-window state required by contact-management operations."""

    contact: O[Contact]
    traffic_masking_uid: O[bytes]
    traffic_masking_name: str

    @property
    def is_contact_window(self) -> bool:
        """Return whether a contact is selected."""
        ...

    @property
    def is_group_window(self) -> bool:
        """Return whether a group is selected."""
        ...

    @property
    def window_contacts(self) -> list[Contact]:
        """Return contacts in the selected recipient window."""
        ...

    def deselect(self) -> None:
        """Clear the current recipient selection."""
        ...

    def update_window(self, group_list: 'GroupList') -> None:
        """Refresh selected contacts and groups from their databases."""
        ...


def resolve_contact_selector(contact_list    : 'ContactList',
                             selector        : str,
                             profile_pub_key : O[OnionPublicKeyProfile] = None,
                             ) -> Contact:
    """Resolve an unambiguous nickname, address, or prefix within the supplied profile."""
    trimmed_selector = selector.strip()
    if trimmed_selector == '':
        raise RuntimeError('Error: No address specified.')

    # Prefer exact nick and address matches before accepting a partial address.
    contacts = [contact for contact in contact_list.get_list_of_contacts()
                if profile_pub_key is None or contact.profile_pub_key == profile_pub_key]

    exact_matches = [contact for contact in contacts
                     if trimmed_selector in (contact.nick.value, contact.onion_address)]
    if len(exact_matches) == 1:
        return exact_matches[0]
    if len(exact_matches) > 1:
        raise RuntimeError(f"Error: Contact selector '{trimmed_selector}' matches multiple contacts.")

    # A partial address is safe only when it names exactly one contact.
    prefix_matches = [contact for contact in contacts
                      if contact.onion_address.startswith(trimmed_selector)]
    if len(prefix_matches) == 1:
        return prefix_matches[0]
    if len(prefix_matches) > 1:
        raise RuntimeError(
            f"Error: Address prefix '{trimmed_selector}' matches multiple contacts.")

    raise RuntimeError('Error: Invalid selection.')


@dataclass(frozen=True, slots=True)
class PendingContactAddressChange:
    """Retain one proposed address replacement while waiting for Receiver delivery."""
    old_address       : OnionPublicKeyContact
    new_address       : OnionPublicKeyContact
    confirmation_code : ConfirmationCode


class ContactManagementBackend:
    """Own Transmitter contact display, sharing, settings, and removal."""
    settings      : 'Settings'
    queues        : 'TxQueue'
    contact_list  : 'ContactList'
    group_list    : 'GroupList'
    window        : ContactManagementWindow
    master_key    : 'MasterKey'
    pending_keys  : 'PendingKeys'
    onion_service : 'OnionService'
    process_list  : list[Process]

    _pending_address_changes : dict[WindowUID, PendingContactAddressChange]
    _relay_address_codes     : dict[WindowUID, ConfirmationCode]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Contact Summaries and Sharing                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def list_contacts(self, profile_pub_key: O[OnionPublicKeyProfile] = None) -> list[ContactDisplay]:
        """Return contact summaries for the specified profile or the active one."""
        owner    = profile_pub_key if profile_pub_key is not None else self.onion_service.profiles.active_profile_pub_key
        contacts = [contact for contact in self.contact_list.get_list_of_contacts()
                    if contact.profile_pub_key == owner]

        return [contact_display_from_contact(contact) for contact in contacts]

    def share_contact_card(self, shared_address: str, recipient_addresses: list[str]) -> int:
        """Queue a Relay-visible contact card for one or more recipients."""
        # Contact sharing exposes relationship metadata to Relay and is unavailable while masking traffic.
        raise_if_traffic_masking(self.settings)

        # Resolve the shared identity and discard duplicate or ineligible recipients.
        shared_contact  = self.contact_list.get_contact_by_address_or_nick(shared_address)
        recipients      = self._collect_contact_card_recipients(shared_contact, recipient_addresses)
        profile_pub_key = cast(O[OnionPublicKeyProfile], shared_contact.profile_pub_key)

        # Require an owned source contact and at least one destination before touching Relay state.
        if not recipients:
            raise RuntimeError('No eligible recipients selected.')
        if profile_pub_key is None:
            raise RuntimeError('Shared contact has no profile ownership.')

        # Keep every disclosed relationship inside the source contact's local profile.
        self._require_shared_profile(profile_pub_key, recipients)
        queue_relay_datagram(self.queues,
                             DatagramRelayContactCard(shared_contact.onion_pub_key,
                                                      recipients,
                                                      profile_pub_key=profile_pub_key))

        return len(recipients)

    def _collect_contact_card_recipients(self,
                                         shared_contact      : Contact,
                                         recipient_addresses : list[str],
                                         ) -> list[OnionPublicKeyContact]:
        """Return unique, unblocked, group-eligible recipients other than the shared contact."""
        recipients     : list[OnionPublicKeyContact] = []
        seen_addresses : set[str]                    = set()

        # Preserve user order while excluding the source, duplicates, blocked contacts, and unfinished exchanges.
        for address in recipient_addresses:
            contact = self.contact_list.get_contact_by_address_or_nick(address)
            if (contact.onion_address == shared_contact.onion_address
                    or contact.is_blocked
                    or not contact.can_be_group_member
                    or contact.onion_address in seen_addresses):
                continue

            seen_addresses.add(contact.onion_address)
            recipients.append(contact.onion_pub_key)

        return recipients

    def _require_shared_profile(self,
                                profile_pub_key : OnionPublicKeyProfile,
                                recipients      : list[OnionPublicKeyContact],
                                ) -> None:
        """Reject recipients that are not owned by the shared contact's profile."""
        if any(contact.profile_pub_key != profile_pub_key
               for contact in (self.contact_list.get_contact_by_pub_key(recipient, profile_pub_key)
                               for recipient in recipients)):
            raise RuntimeError('Contact cards cannot cross local profiles.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Contact Detail Changes                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def change_contact_address(self,
                               profile_pub_key : OnionPublicKeyProfile,
                               old_address     : OnionPublicKeyContact,
                               new_address     : OnionPublicKeyContact,
                               ) -> None:
        """Send the proposed address to Receiver or resume its pending confirmation."""
        raise_if_traffic_masking(self.settings)
        contact    = self._address_change_contact(profile_pub_key, old_address)
        window_uid = WindowUID.for_contact(contact)

        # Receiver may already have installed this attempt; keep its target and code until confirmation.
        pending = self._pending_address_changes.get(window_uid)
        if pending is not None:
            if pending.new_address == new_address:
                return
            raise ValidationError('Confirm the pending address change with Receiver first.')
        if contact.onion_pub_key_migration is not None:
            raise ValidationError('Confirm the pending address change with Relay first.')
        if new_address.onion_address == profile_pub_key.onion_address:
            raise ValidationError('Address change requires a remote address.')
        if old_address != new_address and self.contact_list.has_onion_pub_key(new_address, profile_pub_key):
            raise ValidationError('The new address already belongs to a contact in this profile.')

        key_store = KeyStore(self.master_key, self.settings, self.onion_service.profiles)

        old_keys = key_store.has_keyset(old_address, profile_pub_key)
        new_keys = key_store.has_keyset(new_address, profile_pub_key)
        if not (old_keys or new_keys):
            raise ValidationError('Complete the key exchange before changing this contact address.')
        if old_address != new_address and old_keys and new_keys:
            raise ValidationError('The new address already has keys in this profile.')

        pending = PendingContactAddressChange(old_address, new_address, ConfirmationCode.generate())

        self._queue_receiver_address_change(profile_pub_key, pending)
        self._pending_address_changes[window_uid] = pending
        self._relay_address_codes.pop(window_uid, None)

    def move_contact_logs(self,
                          old_profile : OnionPublicKeyProfile,
                          old_address : OnionPublicKeyContact,
                          new_profile : OnionPublicKeyProfile,
                          new_address : OnionPublicKeyContact,
                          ) -> None:
        """Flush and pause the log writer while moving a contact's stored history."""
        writer  = next((process for process in self.process_list if process.name == 'log_writer'), None)
        running = writer is not None and writer.is_alive()
        if running:
            self.queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))
            wait_for_log_writer_halt(self.queues)
        try:
            MessageLog(self.master_key, self.settings).move_contact_logs(old_profile, old_address,
                                                                        new_profile, new_address)
        finally:
            if running:
                self.queues.log_writer_mgmt.put((LogWriterMgmt.RELEASE_WAIT,))

    def _address_change_contact(self,
                                profile_pub_key : OnionPublicKeyProfile,
                                address         : OnionPublicKeyContact,
                                ) -> Contact:
        """Look up the stored contact and reject stale profile or address selections."""
        if profile_pub_key not in self.onion_service.profiles.profile_pub_keys():
            raise ValidationError('Contact profile no longer exists.')
        try:
            return self.contact_list.get_contact_by_pub_key(address, profile_pub_key)
        except KeyError as error:
            raise ValidationError('Contact no longer belongs to this profile.') from error

    def _queue_receiver_address_change(self,
                                       profile_pub_key : OnionPublicKeyProfile,
                                       pending         : PendingContactAddressChange,
                                       ) -> None:
        """Send or resend this attempt with the same private Receiver delivery code."""
        fields = serialize_contact_address_change(profile_pub_key, pending.old_address,
                                                   pending.new_address, pending.confirmation_code)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.CH_CONTACT_ACCOUNT, fields))

    def awaits_relay_address_code(self,
                                  profile_pub_key : OnionPublicKeyProfile,
                                  address         : OnionPublicKeyContact,
                                  ) -> bool:
        """Return whether Receiver has confirmed this contact's installed address."""
        contact = self._address_change_contact(profile_pub_key, address)
        return (contact.onion_pub_key_migration is not None
                or WindowUID.for_contact(contact) in self._relay_address_codes)

    def resend_address_change(self,
                              profile_pub_key : OnionPublicKeyProfile,
                              address         : OnionPublicKeyContact,
                              ) -> None:
        """Resend the current delivery stage, including Relay recovery after restart."""
        raise_if_traffic_masking(self.settings)
        contact    = self._address_change_contact(profile_pub_key, address)
        window_uid = WindowUID.for_contact(contact)

        if self.awaits_relay_address_code(profile_pub_key, address):
            code = self._relay_address_codes.get(window_uid)
            if code is None:
                code = ConfirmationCode.generate()

            old_address = contact.onion_pub_key_migration or contact.onion_pub_key
            queue_relay_datagram(self.queues,
                                 DatagramRelayChangeContactAddress(profile_pub_key, old_address, address))
            queue_relay_datagram(self.queues,
                                 DatagramMigrationResponse(profile_pub_key, old_address, address,
                                                           confirmation_code=code))
            self._relay_address_codes[window_uid] = code
        else:
            try:
                pending = self._pending_address_changes[window_uid]
            except KeyError as error:
                raise ValidationError('Enter a replacement address first.') from error
            self._queue_receiver_address_change(profile_pub_key, pending)

    def confirm_receiver_address_change(self,
                                        profile_pub_key : OnionPublicKeyProfile,
                                        address         : OnionPublicKeyContact,
                                        code_text       : str,
                                        ) -> O[ContactDisplay]:
        """Verify Receiver delivery, install locally, and begin Relay confirmation."""
        raise_if_traffic_masking(self.settings)
        window_uid = WindowUID.for_profile_contact(profile_pub_key, address)
        pending    = self._pending_address_changes.get(window_uid)
        if pending is None:
            raise ValidationError('Enter a replacement address first.')
        if ConfirmationCode.from_hex(code_text) != pending.confirmation_code:
            return None

        contact = self._address_change_contact(profile_pub_key, address)
        if pending.old_address != pending.new_address:
            self._change_contact_address_keys(profile_pub_key, pending.old_address, pending.new_address)
            self.move_contact_logs(profile_pub_key, pending.old_address, profile_pub_key, pending.new_address)
            self.contact_list.change_contact_address(profile_pub_key, pending.old_address,
                                                      pending.new_address, retain_previous=True)
            changed_groups = [group for group in self.group_list.get_groups_for_profile(profile_pub_key)
                              if contact in group.members]
            if changed_groups:
                self.group_list.store_groups()
            for group in changed_groups:
                queue_relay_datagram(self.queues,
                                     DatagramRelayGroupStructure(group.group_id,
                                                                 group.get_list_of_member_pub_keys(),
                                                                 profile_pub_key=profile_pub_key))
        new_uid = WindowUID.for_contact(contact)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.CH_ACCOUNT_CLOSE_CCODE, new_uid.raw_bytes))
        self._relay_address_codes[new_uid] = ConfirmationCode.generate()
        del self._pending_address_changes[window_uid]
        self.resend_address_change(profile_pub_key, contact.onion_pub_key)
        self.window.update_window(self.group_list)
        return contact_display_from_contact(contact)

    def confirm_relay_address_change(self,
                                     profile_pub_key : OnionPublicKeyProfile,
                                     address         : OnionPublicKeyContact,
                                     code_text       : str,
                                     ) -> bool:
        """Verify Relay delivery and close only this contact's migration request."""
        raise_if_traffic_masking(self.settings)
        contact    = self._address_change_contact(profile_pub_key, address)
        window_uid = WindowUID.for_contact(contact)
        code       = self._relay_address_codes.get(window_uid)
        if code is None:
            raise ValidationError('Resend the address change to Relay first.')
        if ConfirmationCode.from_hex(code_text) != code:
            return False

        old_address = contact.onion_pub_key_migration or address
        self.contact_list.confirm_contact_address_change(profile_pub_key, address)
        queue_relay_datagram(self.queues, DatagramCloseMigrationRequest(profile_pub_key, old_address))
        del self._relay_address_codes[window_uid]
        return True

    def _change_contact_address_keys(self,
                                     profile_pub_key : OnionPublicKeyProfile,
                                     old_address     : OnionPublicKeyContact,
                                     new_address     : OnionPublicKeyContact,
                                     ) -> None:
        """Move keys in their owning process and wait for its persisted snapshot."""
        key_store = KeyStore(self.master_key, self.settings, self.onion_service.profiles)
        if not key_store.has_keyset(old_address, profile_pub_key):
            # Retry the contact write if the preceding key-store move already succeeded.
            if key_store.has_keyset(new_address, profile_pub_key):
                return
            raise ValidationError('Complete the key exchange before changing this contact address.')
        if key_store.has_keyset(new_address, profile_pub_key):
            raise ValidationError('The new address already has keys in this profile.')

        sender = next((process for process in self.process_list if process.name == 'sender'), None)
        if sender is None or not sender.is_alive():
            key_store.change_contact_address(profile_pub_key, old_address, new_address)
            return

        self.queues.key_store_mgmt.put((KeyDBMgmt.CHANGE_ACCOUNT, profile_pub_key, old_address, new_address))
        self.queues.key_store_mgmt.put((KeyDBMgmt.CONFIRM_SYNC,))
        try:
            acknowledgment = self.queues.key_mgmt_ack.get(timeout=5.0)
        except Empty as exc:
            raise RuntimeError('Timed out waiting for the address keyset change.') from exc
        if acknowledgment != (KeyDBMgmt.CONFIRM_SYNC,):
            raise RuntimeError('KeyStore returned an unexpected address-change response.')

    def change_contact_nick(self, address: str, nick: str) -> ContactDisplay:
        """Change a contact nick locally and queue the Receiver-side update."""
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        return self.change_contact_details(address,
                                           nick,
                                           log_messages              = bool(contact.log_messages),
                                           file_reception            = contact.file_reception,
                                           notifications             = bool(contact.notifications),
                                           show_message_preview      = bool(contact.show_message_preview),
                                           self_destruct_msg_timer   = contact.self_destruct_msg_timer,
                                           respect_whisper_msg       = bool(contact.respect_whisper_msg),
                                           respect_self_destruct_msg = bool(contact.respect_self_destruct_msg),
                                           respect_msg_del_req       = bool(contact.respect_msg_del_req))

    def set_contact_blocked(self, address: str, is_blocked: bool) -> ContactDisplay:
        """Persist blocking, queue Receiver and Relay updates, and return contact state."""
        if not isinstance(is_blocked, bool):
            raise ValidationError('Contact blocking state must be a boolean.')

        contact        = self.contact_list.get_contact_by_address_or_nick(address)
        previous_state = contact.is_blocked
        if previous_state != is_blocked:
            contact.is_blocked = BoolContactIsBlocked(is_blocked)
            try:
                self.contact_list.store_contacts()
            except (OSError, ValidationError):
                contact.is_blocked = previous_state
                raise

            blocked_fields = (serialize_profile_contact_identity(contact.profile_pub_key, contact.onion_pub_key)
                              + bool_to_bytes(contact.is_blocked))
            queue_command(self.settings, self.queues, SerializedCommand(RxCommand.BLOCK_CONTACT, blocked_fields))
            queue_relay_datagram(self.queues,
                                 DatagramBlockContact(contact.profile_pub_key, contact.onion_pub_key, contact.is_blocked))

        self._refresh_selected_contact(contact)
        return contact_display_from_contact(contact)

    def change_contact_details(self,
                               address                   : str,
                               nick                      : str,
                               log_messages              : bool,
                               file_reception            : FileReceptionMode,
                               notifications             : bool,
                               *,
                               respect_whisper_msg       : bool,
                               respect_self_destruct_msg : bool,
                               respect_msg_del_req       : bool,
                               show_message_preview      : bool                    = False,
                               self_destruct_msg_timer   : IntSelfDestructMsgTimer = IntSelfDestructMsgTimer(0),
                               ) -> ContactDisplay:
        """Change contact details locally and queue Receiver-side updates."""
        if not isinstance(file_reception, FileReceptionMode):
            raise ValidationError('Expected a file reception mode.')

        # Look up the contact and validate the trimmed nickname within its profile.
        contact  = self.contact_list.get_contact_by_address_or_nick(address)
        new_nick = nick.strip()

        validate_int(self_destruct_msg_timer, max_value=2 ** (8 * FieldLength.ENCODED_INTEGER) - 1)
        validate_nick(new_nick,
                      self.contact_list,
                      self.group_list,
                      contact.onion_pub_key,
                      contact.profile_pub_key)

        previous_mode = contact.file_reception
        nick_changed  = self._change_contact_nick(contact, new_nick)
        changes       = self._change_contact_preferences(contact,
                                                         log_messages,
                                                         file_reception,
                                                         notifications,
                                                         show_message_preview      = show_message_preview,
                                                         respect_whisper_msg       = respect_whisper_msg,
                                                         respect_self_destruct_msg = respect_self_destruct_msg,
                                                         respect_msg_del_req       = respect_msg_del_req)

        # Save the updated contact once every requested change succeeds.
        previous_timer = contact.self_destruct_msg_timer
        timer_changed  = previous_timer != self_destruct_msg_timer
        if nick_changed or changes or timer_changed:
            contact.self_destruct_msg_timer = self_destruct_msg_timer
            try:
                self.contact_list.store_contacts()
            except (OSError, ValidationError):
                contact.self_destruct_msg_timer = previous_timer
                contact.file_reception          = previous_mode
                raise

        for command, value in changes:
            self._queue_contact_setting(command, value, contact)

        if timer_changed:
            timer_fields = (serialize_profile_contact_identity(contact.profile_pub_key, contact.onion_pub_key)
                            + int_to_bytes(self_destruct_msg_timer))
            queue_command(self.settings, self.queues, SerializedCommand(RxCommand.CH_SELF_DESTRUCT_MSG_TIMER,
                                                                       timer_fields))

        # Refresh the selected identity before returning its immutable GUI projection.
        self._refresh_selected_contact(contact)

        return contact_display_from_contact(contact)

    def _change_contact_nick(self, contact: Contact, new_nick: str) -> bool:
        """Queue and apply a changed nickname while retaining the masking lock."""
        if contact.nick.value == new_nick:
            return False

        # Bind the Receiver command to the contact's profile-scoped identity.
        contact.nick      = Nick(new_nick)
        serialized_fields = serialize_profile_contact_rename(contact.profile_pub_key,
                                                              contact.onion_pub_key,
                                                              contact.nick)

        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.CH_NICKNAME, serialized_fields))

        # Keep the masking lock's display name synchronized without changing its bound identity.
        if self.window.traffic_masking_uid == WindowUID.for_contact(contact).raw_bytes:
            self.window.traffic_masking_name = new_nick

        return True

    def _change_contact_preferences(self,
                                    contact                   : Contact,
                                    log_messages              : bool,
                                    file_reception            : FileReceptionMode,
                                    notifications             : bool,
                                    *,
                                    respect_whisper_msg       : bool,
                                    respect_self_destruct_msg : bool,
                                    respect_msg_del_req       : bool,
                                    show_message_preview      : bool,
                                    ) -> list[tuple[RxCommand, bool | FileReceptionMode]]:
        """Apply each changed contact preference and return its Receiver update."""
        requested_settings = ((ContactSettingKey.LOGGING,               bool(contact.log_messages             ), log_messages),
                              (ContactSettingKey.STORE,                 contact.file_reception,                  file_reception),
                              (ContactSettingKey.NOTIFY,                bool(contact.notifications            ), notifications),
                              (ContactSettingKey.PREVIEW,               bool(contact.show_message_preview     ), show_message_preview),
                              (ContactSettingKey.RESPECT_WHISPER,       bool(contact.respect_whisper_msg      ), respect_whisper_msg),
                              (ContactSettingKey.RESPECT_SELF_DESTRUCT, bool(contact.respect_self_destruct_msg), respect_self_destruct_msg),
                              (ContactSettingKey.RESPECT_MSG_DEL,       bool(contact.respect_msg_del_req      ), respect_msg_del_req))

        changes: list[tuple[RxCommand, bool | FileReceptionMode]] = []

        # Apply preferences in the stable logging, storage, counter, and preview order.
        for setting_key, current_value, new_value in requested_settings:
            if current_value == new_value:
                continue

            self._set_contact_setting(contact, setting_key, new_value)
            changes.append((CONTACT_SETTING_COMMANDS[setting_key], new_value))

        return changes

    def change_contact_setting(self,
                               setting   : str,
                               enabled   : bool | FileReceptionMode,
                               apply_all : bool,
                               address   : O[str] = None
                               ) -> list[ContactDisplay]:
        """Change a /logging, /store, or /notify-compatible contact setting."""
        # Convert the command boundary into the matching typed local and Receiver operations.
        setting_key = ContactSettingKey(setting)
        rx_command  = CONTACT_SETTING_COMMANDS[setting_key]
        if (setting_key == ContactSettingKey.STORE) != isinstance(enabled, FileReceptionMode):
            raise ValidationError('Invalid value type for contact setting.')

        # Bulk changes apply to every applicable local window before one Receiver-wide command.
        if apply_all:
            self._change_contact_setting_for_all(setting_key, enabled)
            self._queue_contact_setting_for_all(rx_command, enabled)
            return self.list_contacts()

        # A contact-scoped command must remain bound to an explicit address.
        if address is None:
            raise RuntimeError('No contact selected')

        # Persist the selected contact before sending its profile-scoped Receiver command.
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        self._change_contact_setting_for_contact(contact, setting_key, enabled)
        self._queue_contact_setting(rx_command, enabled, contact)
        self._refresh_selected_contact(contact)

        return self.list_contacts()

    def _set_contact_setting(self,
                             contact     : Contact,
                             setting_key : ContactSettingKey,
                             enabled     : bool | FileReceptionMode,
                             ) -> None:
        """Apply one typed preference to the stored contact."""
        if setting_key == ContactSettingKey.STORE:
            assert isinstance(enabled, FileReceptionMode)
            contact.file_reception = enabled
            return

        if setting_key == ContactSettingKey.LOGGING:
            log_setting = BoolLogMessages(bool(enabled))
            contact.log_messages = log_setting

            # The masking sender loads this value when it prepares the next noise packet.
            if self.settings.traffic_masking:
                self.queues.log_setting.put(log_setting)

        elif setting_key == ContactSettingKey.PREVIEW:               contact.show_message_preview      = BoolShowMessagePreview    (bool(enabled))
        elif setting_key == ContactSettingKey.RESPECT_WHISPER:       contact.respect_whisper_msg       = BoolRespectWhisperMsg     (bool(enabled))
        elif setting_key == ContactSettingKey.RESPECT_SELF_DESTRUCT: contact.respect_self_destruct_msg = BoolRespectSelfDestructMsg(bool(enabled))
        elif setting_key == ContactSettingKey.RESPECT_MSG_DEL:       contact.respect_msg_del_req       = BoolRespectMsgDelReq      (bool(enabled))
        else:                                                        contact.notifications             = BoolShowNotifications     (bool(enabled))

    def _refresh_selected_contact(self, contact: Contact) -> None:
        """Refresh the selected contact when it owns the changed identity."""
        if (self.window.contact is not None
                and self.window.contact.onion_pub_key == contact.onion_pub_key):
            self.window.contact = contact

    def _change_contact_setting_for_contact(self,
                                            contact     : Contact,
                                            setting_key : ContactSettingKey,
                                            enabled     : bool | FileReceptionMode
                                            ) -> None:
        """Apply a contact setting to one local contact."""
        self._set_contact_setting(contact, setting_key, enabled)
        self.contact_list.store_contacts()

    def _change_contact_setting_for_all(self, setting_key: ContactSettingKey, enabled: bool | FileReceptionMode) -> None:
        """Apply a contact setting to all local contacts and applicable groups."""
        if setting_key == ContactSettingKey.LOGGING:
            self._change_logging_for_all(bool(enabled))
        elif setting_key == ContactSettingKey.STORE:
            assert isinstance(enabled, FileReceptionMode)
            self._change_file_reception_for_all(enabled)
        elif setting_key == ContactSettingKey.PREVIEW:
            preview = BoolShowMessagePreview(bool(enabled))
            for contact in self.contact_list:
                contact.show_message_preview = preview
            self.contact_list.store_contacts()

            for group in self.group_list:
                group.show_message_preview = preview
            self.group_list.store_groups()
        elif setting_key == ContactSettingKey.NOTIFY:
            self._change_notifications_for_all(bool(enabled))
        else:
            for contact in self.contact_list:
                self._set_contact_setting(contact, setting_key, enabled)
            self.contact_list.store_contacts()

    def _change_logging_for_all(self, enabled: bool) -> None:
        """Persist logging for every contact and group and synchronize masking state."""
        log_setting = BoolLogMessages(enabled)

        # Logging applies to both contact and group windows.
        for contact in self.contact_list:
            contact.log_messages = log_setting
        self.contact_list.store_contacts()

        for group in self.group_list:
            group.log_messages = log_setting
        self.group_list.store_groups()

        # The masking sender consumes the new setting at its next noise packet.
        if self.settings.traffic_masking:
            self.queues.log_setting.put(log_setting)

    def _change_file_reception_for_all(self, mode: FileReceptionMode) -> None:
        """Persist file reception for every contact."""
        # Groups inherit file reception from their member contacts.
        for contact in self.contact_list:
            contact.file_reception = mode
        self.contact_list.store_contacts()

    def _change_notifications_for_all(self, enabled: bool) -> None:
        """Persist notifications for every contact and group."""
        notifications = BoolShowNotifications(enabled)

        # Notification counters are stored on both contact and group windows.
        for contact in self.contact_list:
            contact.notifications = notifications
        self.contact_list.store_contacts()

        for group in self.group_list:
            group.notifications = notifications
        self.group_list.store_groups()

    def _queue_contact_setting(self, command: RxCommand, enabled: bool | FileReceptionMode, contact: Contact) -> None:
        """Queue a contact setting update for the selected contact window."""
        # Pair the setting value with the contact's profile-scoped Receiver window identifier.
        if command == RxCommand.CH_FILE_RECV:
            assert isinstance(enabled, FileReceptionMode)
            value_header = enabled.to_byte()
        else:
            value_header = bytes(ContactSettingValueHeader.ENABLE if enabled else ContactSettingValueHeader.DISABLE)

        serialized_fields = value_header + WindowUID.for_contact(contact).raw_bytes
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(command, serialized_fields))

    def _queue_contact_setting_for_all(self, command: RxCommand, enabled: bool | FileReceptionMode) -> None:
        """Queue a contact setting update for all Receiver windows."""
        # The all-window value header carries its scope without a separate identity field.
        if command == RxCommand.CH_FILE_RECV:
            assert isinstance(enabled, FileReceptionMode)
            value_header = enabled.to_byte()
        else:
            value_header = bytes(ContactSettingValueHeader.ENABLE_ALL if enabled else ContactSettingValueHeader.DISABLE_ALL)
        queue_command(self.settings, self.queues, SerializedCommand(command, value_header))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Contact Removal                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_contact(self, address: str) -> str:
        """Remove a contact locally and queue removal to Receiver and Relay."""
        # Removal changes Relay-visible state and is unavailable while masking traffic.
        raise_if_traffic_masking(self.settings)

        # Use the same profile and contact IDs for every part of the deletion.
        contact = resolve_contact_selector(self.contact_list, address,
                                           self.onion_service.profiles.active_profile_pub_key)
        onion_pub_key = contact.onion_pub_key

        target = f'{contact.nick.value} ({contact.short_address})'

        # Queue Receiver removal before deleting its local key and contact state.
        queue_command(self.settings, self.queues,
                      SerializedCommand(RxCommand.REMOVE_CONTACT,
                                        serialize_profile_contact_identity(contact.profile_pub_key,
                                                                           onion_pub_key)))

        # Remove local history, request key deletion, and tell Relay to drop the address.
        selector = contact.profile_pub_key.public_bytes_raw + onion_pub_key.public_bytes_raw
        self._remove_contact_logs(selector)
        self.queues.key_store_mgmt.put((KeyDBMgmt.DELETE_ROW, onion_pub_key, contact.profile_pub_key))

        queue_relay_datagram(self.queues, DatagramRelayRemoveContact(onion_pub_key, contact.profile_pub_key))

        # Remove the contact from local recipient state and refresh the selection.
        removed_from_groups = False
        for group in self.group_list:
            if group.profile_pub_key != contact.profile_pub_key:
                continue
            if group.remove_members([onion_pub_key]):
                removed_from_groups = True

        self.contact_list.remove_contact(onion_pub_key, contact.profile_pub_key)
        self.pending_keys.remove(contact.onion_address, contact.profile_pub_key)

        if contact.profile_pub_key_migration is not None and self.onion_service.profiles.has_delivered_profiles:
            # Removing the source contact must also retire its temporary destination connection.
            queue_relay_datagram(self.queues, relay_profile_snapshot(self.onion_service.profiles,
                                                                     self.contact_list,
                                                                     self.settings.allow_contact_requests,
                                                                     buffer_key=self.onion_service.buffer_key))
        self._deselect_removed_contact(onion_pub_key)

        suffix = ' and group(s)' if removed_from_groups else ''
        return f'Removed {target} from contacts{suffix}.'

    def _remove_contact_logs(self, window_uid: bytes) -> None:
        """Remove contact logs while suppressing the terminal-oriented status path."""
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                MessageLog(self.master_key, self.settings).remove_logs(self.contact_list,
                                                                       self.group_list,
                                                                       window_uid)
            except SoftError:
                pass

    def _deselect_removed_contact(self, onion_pub_key: OnionPublicKeyContact) -> None:
        """Deselect or refresh active window after a contact removal."""
        if self.window.is_contact_window and self.window.contact is not None:
            if self.window.contact.onion_pub_key == onion_pub_key:
                self.window.deselect()
                return

        if self.window.is_group_window:
            self.window.update_window(self.group_list)
            if not self.window.window_contacts:
                self.window.deselect()
