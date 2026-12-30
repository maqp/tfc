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

import unittest

from multiprocessing import Process
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.contact_backend import ContactManagementBackend, resolve_contact_selector
from src.backend.transmitter.commands.profile_contact import serialize_profile_contact_identity
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FileReceptionMode, ContactSettingKey, ContactSettingValueHeader, KexStatus, KeyDBMgmt, LogWriterMgmt, RxCommand
from src.common.types_custom import BoolContactIsBlocked, BoolLogMessages, BoolShowNotifications, IntSelfDestructMsgTimer
from src.common.utils.encoding import bool_to_bytes, int_to_bytes
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from tests.factories import create_contact, nick_to_contact_pub_key, nick_to_profile_pub_key


def create_eligible_contact(nick: str = 'Alice'):
    """Create a real contact eligible for group and card traffic."""
    contact = create_contact(nick)
    contact.kex_status = KexStatus.PUB_KEY_UNVERIFIED_TOFU
    return contact


class ContactRepository:
    """Small in-memory repository retaining real contacts."""

    def __init__(self, *contacts) -> None:
        self.contacts = list(contacts)
        self.stores   = 0

    def __iter__(self):
        return iter(self.contacts)

    def get_list_of_contacts(self):
        """Return a copy of the stored contacts."""
        return list(self.contacts)

    def get_contact_by_address_or_nick(self, selector, profile_pub_key=None):
        """Resolve a contact by its exact nickname or account."""
        matches = [contact for contact in self.contacts
                   if selector in (contact.nick.value, contact.onion_address)]
        if profile_pub_key is not None:
            matches = [contact for contact in matches if contact.profile_pub_key == profile_pub_key]
        if not matches:
            raise KeyError(selector)
        return matches[0]

    def get_contact_by_pub_key(self, public_key, profile_pub_key=None):
        """Resolve a contact by public key and optional profile owner."""
        matches = [contact for contact in self.contacts if contact.onion_pub_key == public_key]
        if profile_pub_key is not None:
            matches = [contact for contact in matches if contact.profile_pub_key == profile_pub_key]
        if not matches:
            raise KeyError(public_key)
        return matches[0]

    def store_contacts(self) -> None:
        """Record one persistent write."""
        self.stores += 1

    def remove_contact(self, public_key, profile_pub_key) -> None:
        """Remove one profile-owned contact and persist the change."""
        self.contacts = [contact for contact in self.contacts
                         if (contact.onion_pub_key, contact.profile_pub_key) != (public_key, profile_pub_key)]
        self.stores += 1


class GroupRepository(list):
    """List-like group repository recording persistent writes."""

    def __init__(self, *groups) -> None:
        super().__init__(groups)
        self.store_groups = Mock()

class Backend(ContactManagementBackend):
    """Compose contact management with deterministic state."""

    contact_list  : Any
    group_list    : Any
    settings      : Any
    queues        : Any
    window        : Any
    master_key    : Any
    pending_keys  : Any
    onion_service : Any

    def __init__(self, *contacts, masking: bool = False) -> None:
        self.contact_list = ContactRepository(*contacts)
        self.group_list   = GroupRepository()
        self.settings     = SimpleNamespace(traffic_masking=masking)
        self.queues       = SimpleNamespace(log_setting=Queue(), key_store_mgmt=Queue())
        self.window       = SimpleNamespace(contact              = None,
                                            traffic_masking_uid  = None,
                                            traffic_masking_name = '',
                                            is_contact_window    = False,
                                            is_group_window      = False,
                                            window_contacts      = [],
                                            deselect             = Mock(),
                                            update_window        = Mock())
        self.master_key   = object()
        self.pending_keys = Mock()
        active = contacts[0].profile_pub_key if contacts else nick_to_profile_pub_key('Work')
        self.onion_service = SimpleNamespace(profiles=SimpleNamespace(active_profile_pub_key=active),
                                             buffer_key=BufferKey(b'B' * 32))


class TestResolveContactSelector(unittest.TestCase):
    """Test unambiguous contact selection."""

    def setUp(self) -> None:
        """Create two eligible contacts in one local profile."""
        self.alice = create_eligible_contact()
        self.bob   = create_eligible_contact('Bob')
        self.repo  = ContactRepository(self.alice, self.bob)

    def test_resolves_trimmed_nick_full_address_and_unique_prefix(self) -> None:
        """Prefer exact selectors while accepting one unique account prefix."""
        repository = cast(ContactList, cast(object, self.repo))
        self.assertIs(resolve_contact_selector(repository, ' Alice '), self.alice)
        self.assertIs(resolve_contact_selector(repository, self.bob.onion_address), self.bob)
        self.assertIs(resolve_contact_selector(repository, self.alice.onion_address[:20]), self.alice)

    def test_rejects_empty_unknown_and_ambiguous_prefixes(self) -> None:
        """Reject selectors that cannot identify exactly one account."""
        for selector, message in [('',        'No address specified'),
                                  ('unknown', 'Invalid selection'),
                                  ('same',    'matches multiple contacts')]:
            with self.subTest(selector=selector), self.assertRaisesRegex(RuntimeError, message):
                if selector == 'same':
                    contacts = [SimpleNamespace(nick=SimpleNamespace(value='Alice'), onion_address='same-one'),
                                SimpleNamespace(nick=SimpleNamespace(value='Bob'),   onion_address='same-two')]
                    resolve_contact_selector(cast(ContactList, cast(object, SimpleNamespace(
                        get_list_of_contacts=lambda: contacts))), selector)
                else:
                    resolve_contact_selector(cast(ContactList, cast(object, self.repo)), selector)

    def test_duplicate_nickname_requires_a_profile_selector(self) -> None:
        """Reject a shared nickname until its owning local profile is specified."""
        other = create_contact(profile_name='Home')
        self.repo.contacts.append(other)
        repository = cast(ContactList, cast(object, self.repo))

        with self.assertRaisesRegex(RuntimeError, "Contact selector 'Alice' matches multiple contacts"):
            resolve_contact_selector(repository, 'Alice')

        for contact in (self.alice, other):
            with self.subTest(profile=contact.profile_pub_key):
                self.assertIs(resolve_contact_selector(repository, 'Alice', contact.profile_pub_key), contact)


class TestContactSharing(unittest.TestCase):
    """Test profile-scoped Relay contact-card disclosure."""

    def setUp(self) -> None:
        """Create source and recipient contacts for card sharing."""
        self.alice   = create_eligible_contact()
        self.bob     = create_eligible_contact('Bob')
        self.charlie = create_eligible_contact('Charlie')
        self.backend = Backend(self.alice, self.bob, self.charlie)

    def test_lists_only_contacts_owned_by_the_active_profile(self) -> None:
        """Exclude unowned contacts and contacts belonging to another profile."""
        other_profile = create_eligible_contact('Other')
        unowned       = create_eligible_contact('Unowned')
        setattr(other_profile, '_Contact__profile_pub_key', nick_to_profile_pub_key('Cypherpunks'))
        setattr(unowned, '_Contact__profile_pub_key', None)
        self.backend.contact_list.contacts.extend((other_profile, unowned))

        displays = self.backend.list_contacts()

        self.assertEqual([display.address for display in displays],
                         [self.alice.onion_address, self.bob.onion_address, self.charlie.onion_address])

    def test_lists_an_explicit_profiles_contacts_without_changing_active_owner(self) -> None:
        """Browse another profile while preserving the default active-profile scope."""
        other = create_contact(profile_name='Home')
        self.backend.contact_list.contacts.append(other)

        displays = self.backend.list_contacts(other.profile_pub_key)

        self.assertEqual([display.address for display in displays], [other.onion_address])
        self.assertEqual(self.backend.onion_service.profiles.active_profile_pub_key, self.alice.profile_pub_key)
        self.assertEqual([display.address for display in self.backend.list_contacts()],
                         [self.alice.onion_address, self.bob.onion_address, self.charlie.onion_address])
        self.assertEqual(self.backend.contact_list.stores, 0)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram')
    def test_shares_unique_eligible_recipients_in_user_order(self, queue_relay: Mock) -> None:
        """Exclude the source, duplicates, and contacts unable to receive group traffic."""
        self.charlie.kex_status = KexStatus.PUB_KEY_PENDING
        count = self.backend.share_contact_card('Alice', ['Bob', 'Alice', 'Bob', 'Charlie'])
        self.assertEqual(count, 1)
        datagram = queue_relay.call_args.args[1]
        self.assertIsInstance(datagram, DatagramRelayContactCard)
        self.assertEqual(datagram.shared_pub_key, self.alice.onion_pub_key)
        self.assertEqual(datagram.recipient_pub_keys, (self.bob.onion_pub_key,))
        self.assertEqual(datagram.profile_pub_key, self.alice.profile_pub_key)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram')
    def test_rejects_empty_unowned_cross_profile_and_masked_shares(self, queue_relay: Mock) -> None:
        """Prevent empty or cross-profile relationship disclosure and all masked sharing."""
        with self.assertRaisesRegex(RuntimeError, 'No eligible recipients'):
            self.backend.share_contact_card('Alice', ['Alice'])

        unowned = Mock()
        unowned.onion_address       = 'ownerless'
        unowned.onion_pub_key       = self.alice.onion_pub_key
        unowned.profile_pub_key     = None
        unowned.can_be_group_member = True

        self.backend.contact_list.contacts[0] = unowned
        with self.assertRaisesRegex(RuntimeError, 'no profile ownership'):
            self.backend.share_contact_card('ownerless', ['Bob'])

        self.backend.contact_list.contacts[0] = self.alice
        setattr(self.bob, '_Contact__profile_pub_key', nick_to_profile_pub_key('Cypherpunks'))
        with patch.object(ContactRepository, 'get_contact_by_pub_key', return_value=self.bob):
            with self.assertRaisesRegex(RuntimeError, 'cannot cross local profiles'):
                self.backend.share_contact_card('Alice', ['Bob'])

        self.backend.settings.traffic_masking = True
        with self.assertRaises(SoftError):
            self.backend.share_contact_card('Alice', ['Bob'])
        queue_relay.assert_not_called()


class TestContactChanges(unittest.TestCase):
    """Test local contact state and exact Receiver commands."""

    def setUp(self) -> None:
        """Create one contact with a deterministic backend."""
        self.alice   = create_contact()
        self.backend = Backend(self.alice)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch('src.backend.transmitter.commands.management.contact_backend.validate_nick')
    def test_changes_nick_and_preferences_in_stable_order(self, validate_nick: Mock, queue_command: Mock) -> None:
        """Persist one snapshot and bind each update to the contact window identity."""
        self.backend.window.contact             = self.alice
        self.backend.window.traffic_masking_uid = WindowUID.for_contact(self.alice).raw_bytes

        display = self.backend.change_contact_details('Alice', ' Alicia ',
                                                       log_messages              = False,
                                                       file_reception            = FileReceptionMode.REJECT_AUTOMATICALLY,
                                                       notifications             = False,
                                                       respect_whisper_msg       = True,
                                                       respect_self_destruct_msg = True,
                                                       respect_msg_del_req       = True)
        self.assertEqual(display.nick, 'Alicia')
        self.assertEqual(self.backend.window.traffic_masking_name, 'Alicia')
        self.assertIs(self.backend.window.contact, self.alice)
        self.assertEqual(self.backend.contact_list.stores, 1)

        commands = [call.args[2] for call in queue_command.call_args_list]
        self.assertEqual([command.raw_bytes[:2] for command in commands],
                         [RxCommand.CH_NICKNAME,  RxCommand.CH_LOGGING,
                          RxCommand.CH_FILE_RECV, RxCommand.CH_NOTIFY])
        self.assertTrue(all(command.command_bytes.endswith(WindowUID.for_contact(self.alice).raw_bytes)
                            for command in commands[1:]))

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch('src.backend.transmitter.commands.management.contact_backend.validate_nick')
    def test_unchanged_details_do_not_write_or_queue(self, validate_nick: Mock, queue_command: Mock) -> None:
        """Avoid persistence and Receiver traffic for an identical snapshot."""
        display = self.backend.change_contact_nick('Alice', 'Alice')
        self.assertEqual(display.nick, 'Alice')
        self.assertEqual(self.backend.contact_list.stores, 0)
        queue_command.assert_not_called()

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch('src.backend.transmitter.commands.management.contact_backend.validate_nick')
    def test_changed_timer_is_persisted_before_profile_bound_delivery(self,
                                                                     validate_nick : Mock,
                                                                     queue_command : Mock,
                                                                     ) -> None:
        """Persist timer-only changes before sending the exact Receiver command."""
        self.alice.self_destruct_msg_timer = IntSelfDestructMsgTimer(600)
        identity                           = serialize_profile_contact_identity(self.alice.profile_pub_key, self.alice.onion_pub_key)

        for timer in (60, 0):
            with self.subTest(timer=timer):
                queue_command.reset_mock()
                previous_stores = self.backend.contact_list.stores

                def check_persistence(*_args: object) -> None:
                    """Observe a persisted timer before Receiver delivery."""
                    self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                    self.assertEqual(self.alice.self_destruct_msg_timer, timer)

                queue_command.side_effect = check_persistence
                display = self.backend.change_contact_details('Alice', 'Alice',
                                                               bool(self.alice.log_messages),
                                                               self.alice.file_reception,
                                                               bool(self.alice.notifications),
                                                               self_destruct_msg_timer   = IntSelfDestructMsgTimer(timer),
                                                               respect_whisper_msg       = True,
                                                               respect_self_destruct_msg = True,
                                                               respect_msg_del_req       = True)

                self.assertEqual(self.alice.self_destruct_msg_timer, timer)
                self.assertEqual(display.self_destruct_msg_timer, timer)
                queue_command.assert_called_once_with(
                    self.backend.settings, self.backend.queues,
                    SerializedCommand(RxCommand.CH_SELF_DESTRUCT_MSG_TIMER, identity + int_to_bytes(timer)))

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch('src.backend.transmitter.commands.management.contact_backend.validate_nick')
    def test_failed_timer_save_restores_value_and_does_not_deliver(self,
                                                                 validate_nick : Mock,
                                                                 queue_command : Mock,
                                                                 ) -> None:
        """Keep the old timer on both endpoints and raise the save error."""
        self.alice.self_destruct_msg_timer = IntSelfDestructMsgTimer(600)
        for error in (OSError('disk full'), ValidationError('invalid contact record')):
            with self.subTest(error=type(error).__name__):
                with patch.object(ContactRepository, 'store_contacts', side_effect=error) as store:
                    with self.assertRaises(type(error)) as raised:
                        self.backend.change_contact_details('Alice', 'Alice',
                                                             bool(self.alice.log_messages),
                                                             self.alice.file_reception,
                                                             bool(self.alice.notifications),
                                                             self_destruct_msg_timer   = IntSelfDestructMsgTimer(60),
                                                             respect_whisper_msg       = True,
                                                             respect_self_destruct_msg = True,
                                                             respect_msg_del_req       = True)

                self.assertIs(raised.exception, error)
                self.assertEqual(self.alice.self_destruct_msg_timer, 600)
                store.assert_called_once_with()
                queue_command.assert_not_called()
                self.assertEqual(self.backend.contact_list.stores, 0)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch('src.backend.transmitter.commands.management.contact_backend.validate_nick')
    def test_out_of_range_timer_is_rejected_before_changes(self,
                                                          validate_nick : Mock,
                                                          queue_command : Mock,
                                                          ) -> None:
        """Reject timers that cannot fit the unsigned wire field before mutation."""
        self.alice.self_destruct_msg_timer = IntSelfDestructMsgTimer(600)
        for timer in (-1, 2 ** 64):
            with self.subTest(timer=timer):
                with self.assertRaises(ValidationError):
                    self.backend.change_contact_details('Alice', 'Alicia',
                                                         log_messages              = False,
                                                         file_reception            = FileReceptionMode.REJECT_AUTOMATICALLY,
                                                         notifications             = False,
                                                         self_destruct_msg_timer   = IntSelfDestructMsgTimer(timer),
                                                         respect_whisper_msg       = True,
                                                         respect_self_destruct_msg = True,
                                                         respect_msg_del_req       = True)

                self.assertEqual(self.alice.self_destruct_msg_timer, 600)
                self.assertEqual(self.alice.nick.value, 'Alice')
                self.assertEqual(self.backend.contact_list.stores, 0)
                validate_nick.assert_not_called()
                queue_command.assert_not_called()

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_changes_each_single_setting_and_requires_selected_address(self, queue_command: Mock) -> None:
        """Store typed values and serialize enabled and disabled contact scopes."""
        with self.assertRaisesRegex(RuntimeError, 'No contact selected'):
            self.backend.change_contact_setting(ContactSettingKey.LOGGING, True, False)

        with self.assertRaisesRegex(ValidationError, 'Invalid value type for contact setting'):
            self.backend.change_contact_setting(ContactSettingKey.STORE, True, False, 'Alice')
        queue_command.assert_not_called()

        cases = [(ContactSettingKey.LOGGING, 'log_messages',   RxCommand.CH_LOGGING),
                 (ContactSettingKey.STORE,   'file_reception', RxCommand.CH_FILE_RECV),
                 (ContactSettingKey.NOTIFY,  'notifications',  RxCommand.CH_NOTIFY),
                 (ContactSettingKey.RESPECT_WHISPER, 'respect_whisper_msg', RxCommand.CH_RESPECT_WHISPER),
                 (ContactSettingKey.RESPECT_SELF_DESTRUCT, 'respect_self_destruct_msg', RxCommand.CH_RESPECT_SELF_DESTRUCT),
                 (ContactSettingKey.RESPECT_MSG_DEL, 'respect_msg_del_req', RxCommand.CH_RESPECT_MSG_DEL)]
        for setting, attribute, command in cases:
            with self.subTest(setting=setting):
                queue_command.reset_mock()
                value = FileReceptionMode.REJECT_AUTOMATICALLY if setting == ContactSettingKey.STORE else False
                self.backend.change_contact_setting(setting, value, False, 'Alice')
                self.assertFalse(getattr(self.alice, attribute))
                queued = queue_command.call_args.args[2]
                self.assertEqual(queued.raw_bytes[:2], command)
                self.assertEqual(queued.command_bytes,
                                 (b'\x00' if setting == ContactSettingKey.STORE else bytes(ContactSettingValueHeader.DISABLE))
                                 + WindowUID.for_contact(self.alice).raw_bytes)

    def test_contact_details_reject_boolean_file_reception(self) -> None:
        """Reject a Boolean before applying any requested contact changes."""
        with self.assertRaisesRegex(ValidationError, 'Expected a file reception mode'):
            self.backend.change_contact_details(self.alice.onion_address,
                                                'Updated name',
                                                log_messages              = True,
                                                file_reception            = cast(FileReceptionMode, cast(object, True)),
                                                notifications             = True,
                                                respect_whisper_msg       = True,
                                                respect_self_destruct_msg = True,
                                                respect_msg_del_req       = True)
        self.assertEqual(self.alice.nick.value, 'Alice')

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch('src.backend.transmitter.commands.management.contact_backend.validate_nick')
    def test_preview_details_are_saved_and_preserved_during_nickname_changes(self,
                                                                            validate_nick : Mock,
                                                                            queue_command : Mock,
                                                                            ) -> None:
        """Save preview drafts once and retain them through a subsequent rename."""
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                queue_command.reset_mock()
                previous_stores = self.backend.contact_list.stores
                display = self.backend.change_contact_details(self.alice.onion_address,
                                                               self.alice.nick.value,
                                                               log_messages              = True,
                                                               file_reception            = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                                               notifications             = True,
                                                               show_message_preview      = enabled,
                                                               respect_whisper_msg       = True,
                                                               respect_self_destruct_msg = True,
                                                               respect_msg_del_req       = True)

                self.assertEqual(self.alice.show_message_preview, enabled)
                self.assertEqual(display.show_message_preview, enabled)
                self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                value = ContactSettingValueHeader.ENABLE if enabled else ContactSettingValueHeader.DISABLE
                expected = SerializedCommand(RxCommand.CH_MSG_PREVIEW,
                                              bytes(value) + WindowUID.for_contact(self.alice).raw_bytes)
                queue_command.assert_called_once_with(self.backend.settings, self.backend.queues, expected)

                queue_command.reset_mock()
                self.backend.change_contact_details(self.alice.onion_address, self.alice.nick.value, True, self.alice.file_reception, True,
                                                    show_message_preview      = enabled,
                                                    respect_whisper_msg       = True,
                                                    respect_self_destruct_msg = True,
                                                    respect_msg_del_req       = True)
                self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                queue_command.assert_not_called()

                renamed = self.backend.change_contact_nick(self.alice.onion_address, 'Alicia' if enabled else 'Alice')
                self.assertEqual(renamed.show_message_preview, enabled)
                self.assertEqual(queue_command.call_count, 1)
                self.assertEqual(queue_command.call_args.args[2].raw_bytes[:2], RxCommand.CH_NICKNAME)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_contact_preview_command_preserves_other_profile_and_saves_before_delivery(self, queue_command: Mock) -> None:
        """Bind preview commands to one profiled contact after its persistent write."""
        other = create_contact(profile_name='Family')
        self.backend.contact_list.contacts.append(other)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                queue_command.reset_mock()
                previous_stores = self.backend.contact_list.stores

                def observe_delivery(*_args: object) -> None:
                    """Require the requested value to be saved before sending it."""
                    self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                    self.assertEqual(self.alice.show_message_preview, enabled)

                queue_command.side_effect = observe_delivery
                displays = self.backend.change_contact_setting(ContactSettingKey.PREVIEW, enabled, False, 'Alice')

                self.assertFalse(other.show_message_preview)
                self.assertEqual(displays[0].show_message_preview, enabled)
                self.assertTrue(self.alice.log_messages and self.alice.file_reception and self.alice.notifications)
                value = ContactSettingValueHeader.ENABLE if enabled else ContactSettingValueHeader.DISABLE
                expected = SerializedCommand(RxCommand.CH_MSG_PREVIEW,
                                              bytes(value) + WindowUID.for_contact(self.alice).raw_bytes)
                queue_command.assert_called_once_with(self.backend.settings, self.backend.queues, expected)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_bulk_preview_commands_save_all_profiles_and_groups_before_delivery(self, queue_command: Mock) -> None:
        """Persist both bulk preview values and send only the all-window header."""
        other = create_contact(profile_name='Family')
        self.backend.contact_list.contacts.append(other)
        group = Group(GroupName('Work'), GroupID(b'WORK'), BoolLogMessages(True), BoolShowNotifications(True),
                      [self.alice], cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=5))),
                      Mock(), self.alice.profile_pub_key)
        self.backend.group_list = GroupRepository(group)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                queue_command.reset_mock()
                self.backend.group_list.store_groups.reset_mock()
                previous_stores = self.backend.contact_list.stores

                def observe_delivery(*_args: object) -> None:
                    """Observe both stores before sending the global preview update."""
                    self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                    self.backend.group_list.store_groups.assert_called_once_with()
                    self.assertTrue(all(item.show_message_preview == enabled for item in (self.alice, other, group)))

                queue_command.side_effect = observe_delivery
                self.backend.change_contact_setting(ContactSettingKey.PREVIEW, enabled, True)

                self.assertTrue(all(item.log_messages and item.notifications for item in (self.alice, other, group)))
                self.assertTrue(self.backend.queues.log_setting.empty())
                value = ContactSettingValueHeader.ENABLE_ALL if enabled else ContactSettingValueHeader.DISABLE_ALL
                queue_command.assert_called_once_with(self.backend.settings, self.backend.queues,
                                                      SerializedCommand(RxCommand.CH_MSG_PREVIEW, bytes(value)))

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_bulk_settings_update_the_correct_local_windows(self, queue_command: Mock) -> None:
        """Apply all-window settings and queue one Receiver-wide scope header."""
        bob = create_contact('Bob')
        group = SimpleNamespace(log_messages=True, notifications=True)
        self.backend.contact_list.contacts.append(bob)
        self.backend.group_list = GroupRepository(group)

        for setting, attribute, header in [
                (ContactSettingKey.LOGGING, 'log_messages', ContactSettingValueHeader.DISABLE_ALL),
                (ContactSettingKey.STORE, 'file_reception', b'\x00'),
                (ContactSettingKey.NOTIFY, 'notifications', ContactSettingValueHeader.DISABLE_ALL)]:
            with self.subTest(setting=setting):
                disabled = FileReceptionMode.REJECT_AUTOMATICALLY if setting == ContactSettingKey.STORE else False
                self.backend.change_contact_setting(setting, disabled, True)
                self.assertTrue(all(not getattr(contact, attribute)
                                    for contact in self.backend.contact_list))
                self.assertEqual(queue_command.call_args.args[2].command_bytes, bytes(header))

        self.assertFalse(group.log_messages)
        self.assertFalse(group.notifications)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_bulk_message_preferences_persist_all_profiles_before_delivery(self, queue_command: Mock) -> None:
        """Enable and disable message preferences across profiles without changing groups."""
        other = create_contact(profile_name='Family')
        self.backend.contact_list.contacts.append(other)
        cases = ((ContactSettingKey.RESPECT_WHISPER, 'respect_whisper_msg', RxCommand.CH_RESPECT_WHISPER),
                 (ContactSettingKey.RESPECT_SELF_DESTRUCT, 'respect_self_destruct_msg', RxCommand.CH_RESPECT_SELF_DESTRUCT),
                 (ContactSettingKey.RESPECT_MSG_DEL, 'respect_msg_del_req', RxCommand.CH_RESPECT_MSG_DEL))
        for setting, attribute, command in cases:
            for enabled in (False, True):
                with self.subTest(setting=setting, enabled=enabled):
                    queue_command.reset_mock()
                    previous_stores = self.backend.contact_list.stores

                    def observe_delivery(*_args: object) -> None:
                        """Check the stored values before Receiver delivery."""
                        self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                        for contact in (self.alice, other):
                            self.assertEqual(getattr(contact, attribute), enabled)

                    queue_command.side_effect = observe_delivery
                    self.backend.change_contact_setting(setting, enabled, True)

                    value = ContactSettingValueHeader.ENABLE_ALL if enabled else ContactSettingValueHeader.DISABLE_ALL
                    queue_command.assert_called_once_with(self.backend.settings, self.backend.queues,
                                                          SerializedCommand(command, bytes(value)))
                    self.backend.group_list.store_groups.assert_not_called()
                    self.assertTrue(self.backend.queues.log_setting.empty())

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_masked_logging_updates_sender_queue(self, queue_command: Mock) -> None:
        """Synchronize the masking sender whenever contact logging changes."""
        self.backend.settings.traffic_masking = True
        self.backend.change_contact_setting(ContactSettingKey.LOGGING, False, True)
        self.assertEqual(self.backend.queues.log_setting.get_nowait(), BoolLogMessages(False))

        self.backend.change_contact_setting(ContactSettingKey.LOGGING, True, False, 'Alice')
        self.assertEqual(self.backend.queues.log_setting.get_nowait(), BoolLogMessages(True))

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_bulk_settings_can_be_reenabled_after_disabling(self, queue_command: Mock) -> None:
        """Restore contact and group preferences and send the corresponding enable-all command."""
        bob = create_contact('Bob')
        group = SimpleNamespace(log_messages=True, notifications=True)
        self.backend.contact_list.contacts.append(bob)
        self.backend.group_list = GroupRepository(group)
        cases = ((ContactSettingKey.LOGGING, 'log_messages', RxCommand.CH_LOGGING),
                 (ContactSettingKey.STORE, 'file_reception', RxCommand.CH_FILE_RECV),
                 (ContactSettingKey.NOTIFY, 'notifications', RxCommand.CH_NOTIFY))
        for setting, attribute, command in cases:
            with self.subTest(setting=setting):
                disabled = FileReceptionMode.REJECT_AUTOMATICALLY if setting == ContactSettingKey.STORE else False
                self.backend.change_contact_setting(setting, disabled, True)
                self.assertTrue(all(not getattr(contact, attribute) for contact in self.backend.contact_list))
                enabled = FileReceptionMode.ACCEPT_MANUALLY if setting == ContactSettingKey.STORE else True
                self.backend.change_contact_setting(setting, enabled, True)
                self.assertTrue(all(getattr(contact, attribute) for contact in self.backend.contact_list))
                if setting != ContactSettingKey.STORE:
                    self.assertTrue(getattr(group, attribute))
                queued = queue_command.call_args.args[2]
                self.assertEqual(queued.raw_bytes[:2], command)
                expected = b'\x01' if setting == ContactSettingKey.STORE else bytes(ContactSettingValueHeader.ENABLE_ALL)
                self.assertEqual(queued.command_bytes, expected)
        self.assertEqual(self.backend.contact_list.stores, 6)
        self.assertEqual(self.backend.group_list.store_groups.call_count, 4)
        self.assertTrue(self.backend.queues.log_setting.empty())

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    def test_renaming_unlocked_contact_preserves_masking_label(self, queue_command: Mock) -> None:
        """Do not retarget the masking label when another window owns the lock."""
        self.backend.window.traffic_masking_uid  = b'other-window'
        self.backend.window.traffic_masking_name = 'Bob'
        self.backend._change_contact_nick(self.alice, 'Alicia')  # noqa: SLF001
        self.assertEqual(self.backend.window.traffic_masking_name, 'Bob')


class TestContactBlocking(unittest.TestCase):
    """Test persisted contact blocking and its Receiver and Relay boundaries."""

    def setUp(self) -> None:
        """Populate the contact store and isolate outgoing command queues."""
        self.contact = create_contact()
        self.other   = create_contact(profile_name='Family')
        self.backend = Backend(self.contact, self.other)
        command = patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
        relay   = patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram')
        self.command = command.start()
        self.relay   = relay.start()
        self.addCleanup(command.stop)
        self.addCleanup(relay.stop)

    def test_block_and_unblock_persist_before_delivery_and_refresh_selected_contact(self) -> None:
        """Send scoped blocking commands after saving in normal and masked modes."""
        self.backend.window.contact = create_contact()
        identity = serialize_profile_contact_identity(self.contact.profile_pub_key, self.contact.onion_pub_key)
        for masking in (False, True):
            self.backend.settings.traffic_masking = masking
            for is_blocked in (True, False):
                with self.subTest(masking=masking, is_blocked=is_blocked):
                    self.command.reset_mock()
                    self.relay.reset_mock()
                    previous_stores = self.backend.contact_list.stores

                    def observe_delivery(*_args: object) -> None:
                        """Require the requested state to be saved before either outgoing update."""
                        self.assertEqual(self.backend.contact_list.stores, previous_stores + 1)
                        self.assertEqual(self.contact.is_blocked, is_blocked)

                    self.command.side_effect = observe_delivery
                    self.relay.side_effect   = observe_delivery
                    display = self.backend.set_contact_blocked('Alice', is_blocked)

                    self.command.assert_called_once_with(
                        self.backend.settings, self.backend.queues,
                        SerializedCommand(RxCommand.BLOCK_CONTACT, identity + bool_to_bytes(is_blocked)))
                    self.relay.assert_called_once()
                    self.assertIs(self.relay.call_args.args[0], self.backend.queues)
                    datagram = self.relay.call_args.args[1]
                    self.assertIsInstance(datagram, DatagramBlockContact)
                    self.assertEqual((datagram.profile_pub_key, datagram.onion_pub_key, datagram.is_blocked),
                                     (self.contact.profile_pub_key, self.contact.onion_pub_key, is_blocked))
                    self.assertEqual(display.is_blocked, is_blocked)
                    self.assertEqual(display.address, self.contact.onion_address)
                    self.assertIs(self.backend.window.contact, self.contact)
                    self.assertFalse(self.other.is_blocked)

    def test_repeated_state_returns_current_display_without_writes_or_delivery(self) -> None:
        """Refresh the selected contact even when its blocking state stays the same."""
        for is_blocked in (False, True):
            with self.subTest(is_blocked=is_blocked):
                self.contact.is_blocked = BoolContactIsBlocked(is_blocked)
                self.backend.window.contact = create_contact()
                display = self.backend.set_contact_blocked('Alice', is_blocked)
                self.assertEqual(display.is_blocked, is_blocked)
                self.assertIs(self.backend.window.contact, self.contact)
                self.assertEqual(self.backend.contact_list.stores, 0)
                self.command.assert_not_called()
                self.relay.assert_not_called()

    def test_invalid_state_is_rejected_before_lookup_or_side_effects(self) -> None:
        """Reject values that merely resemble booleans at the request boundary."""
        for value in (0, 1, None, 'True'):
            with self.subTest(value=value):
                with patch.object(ContactRepository, 'get_contact_by_address_or_nick') as lookup:
                    with self.assertRaisesRegex(ValidationError, 'must be a boolean'):
                        self.backend.set_contact_blocked('Alice', cast(bool, cast(object, value)))
                    lookup.assert_not_called()
                self.assertFalse(self.contact.is_blocked)
                self.assertEqual(self.backend.contact_list.stores, 0)
                self.command.assert_not_called()
                self.relay.assert_not_called()

    def test_failed_save_restores_previous_state_without_delivery_or_window_refresh(self) -> None:
        """Roll back either transition when persistence or record validation fails."""
        selected = create_contact()
        self.backend.window.contact = selected
        for previous_state in (False, True):
            for error in (OSError('disk full'), ValidationError('invalid contact record')):
                with self.subTest(previous_state=previous_state, error=type(error).__name__):
                    self.contact.is_blocked = BoolContactIsBlocked(previous_state)
                    with patch.object(ContactRepository, 'store_contacts', side_effect=error) as store:
                        with self.assertRaises(type(error)) as raised:
                            self.backend.set_contact_blocked('Alice', not previous_state)
                    self.assertIs(raised.exception, error)
                    store.assert_called_once_with()
                    self.assertEqual(self.contact.is_blocked, previous_state)
                    self.assertIs(self.backend.window.contact, selected)
                    self.assertFalse(self.other.is_blocked)
                    self.assertEqual(self.backend.contact_list.stores, 0)
                    self.command.assert_not_called()
                    self.relay.assert_not_called()

    def test_unknown_contact_is_rejected_without_writes_or_delivery(self) -> None:
        """Preserve the lookup failure without altering an existing contact."""
        with self.assertRaises(KeyError):
            self.backend.set_contact_blocked('Missing', True)
        self.assertFalse(self.contact.is_blocked)
        self.assertFalse(self.other.is_blocked)
        self.assertEqual(self.backend.contact_list.stores, 0)
        self.command.assert_not_called()
        self.relay.assert_not_called()


class TestContactAddressChange(unittest.TestCase):
    """Test Receiver-first account installation and recoverable Relay confirmation."""

    def setUp(self) -> None:
        """Use real contact ownership with isolated persistence and delivery effects."""
        contact = create_eligible_contact()
        self.backend    = Backend(contact)
        self.profile    = contact.profile_pub_key
        self.other      = nick_to_profile_pub_key('Home')
        self.new        = nick_to_contact_pub_key('New Alice')
        self.code       = ConfirmationCode.from_hex('ab')
        self.relay_code = ConfirmationCode.from_hex('cd')
        self.backend.settings.max_number_of_contacts               = 4
        self.backend.settings.new_message_notify_preview           = True
        self.backend.settings.respect_whisper_msg_by_default       = True
        self.backend.settings.respect_self_destruct_msg_by_default = True
        self.backend.settings.del_msg_on_request                   = True

        self.backend.process_list = []
        log_database = patch('src.backend.transmitter.commands.management.contact_backend.MessageLog')
        log_database.start()
        self.addCleanup(log_database.stop)
        self.backend._pending_address_changes = {}
        self.backend._relay_address_codes = {}
        self.backend.queues.key_mgmt_ack = Mock()

        profiles = Mock(active_profile_pub_key=self.profile)
        profiles.profile_pub_keys.return_value = (self.profile, self.other)
        self.backend.onion_service.profiles = profiles

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Mock(path_to_db=str(Path(directory.name) / 'contacts'))
        self.contacts = ContactList(Mock(), self.backend.settings, profiles, self.database)
        self.contact  = self.add_contact(contact)
        self.old      = self.contact.onion_pub_key
        self.uid      = WindowUID.for_contact(self.contact)
        self.backend.contact_list = Mock(spec=ContactList, wraps=self.contacts)
        self.backend.group_list = Mock()
        self.backend.group_list.get_groups_for_profile.return_value = []
        self.keys = Mock(spec=KeyStore)
        self.key_routes: set[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]] = {(self.profile, self.old)}
        self.keys.has_keyset.side_effect = self.has_keys

        key_store = patch('src.backend.transmitter.commands.management.contact_backend.KeyStore', return_value=self.keys)
        command   = patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
        relay     = patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram')
        code      = patch('src.backend.transmitter.commands.management.contact_backend.ConfirmationCode.generate',
                          return_value=self.code)
        self.command = command.start()
        self.relay   = relay.start()
        self.generate_code = code.start()
        key_store.start()
        for patcher in (key_store, command, relay, code):
            self.addCleanup(patcher.stop)
        self.database.reset_mock()

    def add_contact(self, contact: Contact) -> Contact:
        """Install a real contact through the normal profile-scoped database API."""
        self.contacts.add_contact(contact.onion_pub_key, contact.nick, contact.tx_fingerprint, contact.rx_fingerprint,
                                  contact.kex_status, contact.log_messages, contact.file_reception,
                                  contact.notifications, contact.profile_pub_key)
        return self.contacts.get_contact_by_pub_key(contact.onion_pub_key, contact.profile_pub_key)

    def has_keys(self, address: OnionPublicKeyContact, profile: OnionPublicKeyProfile) -> bool:
        """Return configured key availability under the exact owning profile."""
        return (profile, address) in self.key_routes

    def test_proposal_and_resend_preserve_old_address_until_receiver_confirmation(self) -> None:
        """Retain one Receiver code and leave contact and Relay state unchanged."""
        self.backend._relay_address_codes[self.uid] = self.relay_code
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.backend.resend_address_change(self.profile, self.old)

        expected = self.profile.public_bytes_raw + self.old.serialize() + self.new.serialize() + self.code.raw_bytes
        for call in self.command.call_args_list:
            self.assertEqual(call.args, (self.backend.settings, self.backend.queues,
                                         SerializedCommand(RxCommand.CH_CONTACT_ACCOUNT, expected)))
        self.assertEqual(self.command.call_count, 2)
        self.generate_code.assert_called_once_with()
        self.assertEqual(self.contact.onion_pub_key, self.old)
        self.assertEqual(self.backend._pending_address_changes[self.uid].confirmation_code, self.code)
        self.assertNotIn(self.uid, self.backend._relay_address_codes)
        self.assertFalse(self.backend.awaits_relay_address_code(self.profile, self.old))
        self.keys.change_contact_address.assert_not_called()
        self.database.store_database.assert_not_called()
        self.relay.assert_not_called()

    def test_pending_receiver_proposal_rejects_replacement_without_changing_state(self) -> None:
        """Keep the original target and confirmation code until Receiver confirms it."""
        self.backend.change_contact_address(self.profile, self.old, self.new)
        pending = self.backend._pending_address_changes[self.uid]
        self.command.reset_mock()
        self.generate_code.reset_mock()

        with self.assertRaisesRegex(ValidationError, 'Confirm the pending address change with Receiver first'):
            self.backend.change_contact_address(self.profile, self.old, nick_to_contact_pub_key('Another Alice'))

        self.assertEqual(self.backend._pending_address_changes, {self.uid: pending})
        self.assertEqual(pending.new_address, self.new)
        self.assertEqual(pending.confirmation_code, self.code)
        self.assertEqual(self.contact.onion_pub_key, self.old)
        self.assertEqual(self.backend._relay_address_codes, {})
        self.command.assert_not_called()
        self.relay.assert_not_called()
        self.generate_code.assert_not_called()
        self.keys.change_contact_address.assert_not_called()
        self.database.store_database.assert_not_called()

    def test_proposal_rejects_stale_scope_pending_relay_own_address_and_contact_collision(self) -> None:
        """Reject invalid account selections before emitting a Receiver command."""
        cases = ((nick_to_profile_pub_key('Missing'), self.old, self.new, 'profile no longer exists'),
                 (self.profile, nick_to_contact_pub_key('Missing'), self.new, 'no longer belongs'),
                 (self.profile, self.old, nick_to_contact_pub_key('Work'), 'remote address'))
        for profile, old, new, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                self.backend.change_contact_address(profile, old, new)

        self.add_contact(create_eligible_contact('New Alice'))
        with self.assertRaisesRegex(ValidationError, 'already belongs'):
            self.backend.change_contact_address(self.profile, self.old, self.new)
        self.contact.retain_previous_address(nick_to_contact_pub_key('Previous Alice'))
        with self.assertRaisesRegex(ValidationError, 'Relay first'):
            self.backend.change_contact_address(self.profile, self.old, self.new)
        self.command.assert_not_called()
        self.relay.assert_not_called()
        self.assertEqual(self.backend._pending_address_changes, {})

    def test_proposal_rejects_absent_or_colliding_keys_but_accepts_already_moved_keys(self) -> None:
        """Allow recovery after a key move while rejecting missing and duplicate keysets."""
        for routes, message in ((set(), 'Complete the key exchange'),
                                 ({(self.profile, self.old), (self.profile, self.new)}, 'already has keys')):
            with self.subTest(message=message):
                self.key_routes = routes
                with self.assertRaisesRegex(ValidationError, message):
                    self.backend.change_contact_address(self.profile, self.old, self.new)
                self.assertEqual(self.backend._pending_address_changes, {})
        self.key_routes = {(self.profile, self.new)}
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.command.assert_called_once()

    def test_missing_or_wrong_receiver_confirmation_keeps_pending_state_and_address(self) -> None:
        """Require a pending attempt and its exact code before changing local ownership."""
        with self.assertRaisesRegex(ValidationError, 'replacement address first'):
            self.backend.confirm_receiver_address_change(self.profile, self.old, self.code.hr_code)
        with self.assertRaisesRegex(ValidationError, 'replacement address first'):
            self.backend.resend_address_change(self.profile, self.old)
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.command.reset_mock()
        self.assertIsNone(self.backend.confirm_receiver_address_change(self.profile, self.old, 'ff'))
        self.assertEqual(self.contact.onion_pub_key, self.old)
        self.assertIn(self.uid, self.backend._pending_address_changes)
        self.command.assert_not_called()
        self.relay.assert_not_called()
        self.keys.change_contact_address.assert_not_called()

    def test_receiver_confirmation_installs_address_updates_groups_and_starts_relay_stage(self) -> None:
        """Preserve other-profile contacts and publish group state after the confirmed move."""
        other = self.add_contact(create_contact(profile_pub_key=self.other))
        group = Mock(group_id=GroupID(b'grp1'), members=[self.contact])
        group.get_list_of_member_pub_keys.side_effect = lambda: [self.contact.onion_pub_key]
        unrelated = Mock(members=[other])
        self.backend.group_list.get_groups_for_profile.return_value = [group, unrelated]
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.command.reset_mock()
        self.generate_code.return_value = self.relay_code

        display = self.backend.confirm_receiver_address_change(self.profile, self.old, self.code.hr_code)

        self.assertIs(self.contacts.get_contact_by_pub_key(self.new, self.profile), self.contact)
        self.assertIs(self.contacts.get_contact_by_pub_key(self.old, self.other), other)
        self.assertEqual(self.contact.onion_pub_key_migration, self.old)
        self.assertIsNotNone(display)
        self.keys.change_contact_address.assert_called_once_with(self.profile, self.old, self.new)
        self.backend.group_list.store_groups.assert_called_once_with()
        calls = self.relay.call_args_list
        structure = calls[0].args[1]
        self.assertIsInstance(structure, DatagramRelayGroupStructure)
        self.assertEqual(structure.members, (self.new,))
        self.assertEqual(structure.profile_pub_key, self.profile)
        self.assertIsInstance(calls[1].args[1], DatagramRelayChangeContactAddress)
        self.assertIsInstance(calls[2].args[1], DatagramMigrationResponse)
        self.assertEqual(calls[2].args[1].confirmation_code, self.relay_code)
        self.assertEqual(self.command.call_args.args[2],
                         SerializedCommand(RxCommand.CH_ACCOUNT_CLOSE_CCODE, WindowUID.for_contact(self.contact).raw_bytes))
        self.assertEqual(self.backend._pending_address_changes, {})
        self.assertTrue(self.backend.awaits_relay_address_code(self.profile, self.new))
        self.backend.window.update_window.assert_called_once_with(self.backend.group_list)

    def test_address_change_without_groups_keeps_group_storage_untouched(self) -> None:
        """Install an account without writing or publishing unrelated group state."""
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.backend.confirm_receiver_address_change(self.profile, self.old, self.code.hr_code)
        self.assertEqual(self.contact.onion_pub_key, self.new)
        self.backend.group_list.store_groups.assert_not_called()
        self.assertEqual(self.relay.call_count, 2)
        self.assertIsInstance(self.relay.call_args_list[0].args[1], DatagramRelayChangeContactAddress)
        self.assertIsInstance(self.relay.call_args_list[1].args[1], DatagramMigrationResponse)

    def test_same_address_confirmation_skips_contact_key_and_group_changes(self) -> None:
        """Allow an installed account to repeat delivery confirmation without changing identity."""
        self.backend.change_contact_address(self.profile, self.old, self.old)
        self.generate_code.return_value = self.relay_code
        self.backend.confirm_receiver_address_change(self.profile, self.old, self.code.hr_code)
        self.keys.change_contact_address.assert_not_called()
        self.backend.contact_list.change_contact_address.assert_not_called()
        self.backend.group_list.store_groups.assert_not_called()
        self.assertTrue(self.backend.awaits_relay_address_code(self.profile, self.old))
        self.assertEqual(self.relay.call_args_list[1].args[1].existing_address, self.old)
        self.assertEqual(self.relay.call_args_list[1].args[1].new_address, self.old)

    def test_relay_resend_recovers_from_restart_and_reuses_its_new_code(self) -> None:
        """Retain the previous account and regenerate Relay delivery feedback after restart."""
        self.contacts.change_contact_address(self.profile, self.old, self.new, retain_previous=True)
        self.generate_code.return_value = self.relay_code
        self.backend.resend_address_change(self.profile, self.new)
        self.backend.resend_address_change(self.profile, self.new)
        self.generate_code.assert_called_once_with()
        self.assertEqual(self.relay.call_count, 4)
        for call in self.relay.call_args_list[1::2]:
            datagram = call.args[1]
            self.assertEqual((datagram.existing_address, datagram.new_address, datagram.confirmation_code),
                             (self.old, self.new, self.relay_code))
        self.assertEqual(self.contact.onion_pub_key_migration, self.old)

    def test_relay_confirmation_requires_matching_code_and_closes_only_original_request(self) -> None:
        """Keep incorrect confirmations pending and clear the old account only after success."""
        with self.assertRaisesRegex(ValidationError, 'Resend the address change'):
            self.backend.confirm_relay_address_change(self.profile, self.old, self.relay_code.hr_code)
        self.contacts.change_contact_address(self.profile, self.old, self.new, retain_previous=True)
        self.backend._relay_address_codes[WindowUID.for_contact(self.contact)] = self.relay_code
        self.assertFalse(self.backend.confirm_relay_address_change(self.profile, self.new, 'ff'))
        self.relay.assert_not_called()
        self.assertEqual(self.contact.onion_pub_key_migration, self.old)
        self.assertTrue(self.backend.confirm_relay_address_change(self.profile, self.new, self.relay_code.hr_code))
        self.assertIsNone(self.contact.onion_pub_key_migration)
        self.assertEqual(self.backend._relay_address_codes, {})
        closed = self.relay.call_args.args[1]
        self.assertIsInstance(closed, DatagramCloseMigrationRequest)
        self.assertEqual((closed.profile_pub_key, closed.contact_pub_key), (self.profile, self.old))

    def test_key_move_recovers_from_prior_commit_or_rejects_missing_and_colliding_keys(self) -> None:
        """Avoid moving an installed destination keyset again and reject unsafe key state."""
        self.key_routes = {(self.profile, self.new)}
        self.backend._change_contact_address_keys(self.profile, self.old, self.new)
        self.keys.change_contact_address.assert_not_called()
        for routes, message in ((set(), 'Complete the key exchange'),
                                 ({(self.profile, self.old), (self.profile, self.new)}, 'already has keys')):
            with self.subTest(message=message):
                self.key_routes = routes
                with self.assertRaisesRegex(ValidationError, message):
                    self.backend._change_contact_address_keys(self.profile, self.old, self.new)

    def test_live_sender_key_move_waits_for_sync_and_reports_bad_or_missing_acknowledgment(self) -> None:
        """Use the ratchet-owning sender and require its persistence acknowledgment."""
        sender = Mock(name='sender')
        sender.name = 'sender'
        sender.is_alive.return_value = True
        self.backend.process_list = [sender]
        for response in ((KeyDBMgmt.CONFIRM_SYNC,), ('unexpected',), Empty()):
            with self.subTest(response=response):
                acknowledgment = self.backend.queues.key_mgmt_ack
                acknowledgment.reset_mock()
                acknowledgment.get.side_effect = response if isinstance(response, Empty) else None
                acknowledgment.get.return_value = response
                if response == (KeyDBMgmt.CONFIRM_SYNC,):
                    self.backend._change_contact_address_keys(self.profile, self.old, self.new)
                else:
                    with self.assertRaises(RuntimeError):
                        self.backend._change_contact_address_keys(self.profile, self.old, self.new)
                acknowledgment.get.assert_called_once_with(timeout=5.0)
                self.assertEqual(self.backend.queues.key_store_mgmt.get_nowait(),
                                 (KeyDBMgmt.CHANGE_ACCOUNT, self.profile, self.old, self.new))
                self.assertEqual(self.backend.queues.key_store_mgmt.get_nowait(), (KeyDBMgmt.CONFIRM_SYNC,))
        self.keys.change_contact_address.assert_not_called()

    def test_contact_persistence_failure_keeps_receiver_attempt_available_for_retry(self) -> None:
        """Preserve the old account and pending code when installation cannot persist."""
        self.backend.change_contact_address(self.profile, self.old, self.new)
        self.database.store_database.side_effect = OSError('contact write failed')
        self.command.reset_mock()
        with self.assertRaisesRegex(OSError, 'contact write failed'):
            self.backend.confirm_receiver_address_change(self.profile, self.old, self.code.hr_code)
        self.assertEqual(self.contact.onion_pub_key, self.old)
        self.assertIn(self.uid, self.backend._pending_address_changes)
        self.assertEqual(self.backend._relay_address_codes, {})
        self.command.assert_not_called()
        self.relay.assert_not_called()


class TestContactLogMigration(unittest.TestCase):
    """Test stored-history moves with and without a running log writer."""

    def setUp(self) -> None:
        """Provide a log database and synchronous management queues."""
        contact = create_eligible_contact()

        self.backend     = Backend(contact)
        self.profile     = contact.profile_pub_key
        self.new_profile = nick_to_profile_pub_key('Home')
        self.address     = contact.onion_pub_key
        self.log         = Mock(spec=MessageLog)
        self.backend.process_list = []
        self.backend.queues.log_writer_mgmt = Queue()
        self.backend.queues.log_writer_ack  = Queue()

        log_database = patch('src.backend.transmitter.commands.management.contact_backend.MessageLog',
                             return_value=self.log)
        self.log_database = log_database.start()
        self.addCleanup(log_database.stop)

    def test_absent_unrelated_and_stopped_writers_do_not_require_synchronization(self) -> None:
        """Move records directly when no running process owns the log file."""
        sender = Mock(spec=Process)
        sender.name = 'sender'
        sender.is_alive.return_value = True

        stopped = Mock(spec=Process)
        stopped.name = 'log_writer'
        stopped.is_alive.return_value = False

        process_lists: tuple[list[Process], ...] = ([], [sender], [stopped])
        for processes in process_lists:
            with self.subTest(processes=processes):
                self.backend.process_list = processes
                self.log_database.reset_mock()
                self.log.reset_mock()

                self.backend.move_contact_logs(self.profile, self.address, self.new_profile, self.address)

                self.log_database.assert_called_once_with(self.backend.master_key, self.backend.settings)
                self.log.move_contact_logs.assert_called_once_with(
                    self.profile, self.address, self.new_profile, self.address)
                self.assertTrue(self.backend.queues.log_writer_mgmt.empty())
                self.assertTrue(self.backend.queues.log_writer_ack.empty())
        sender.is_alive.assert_not_called()

    def test_running_writer_acknowledges_halt_before_log_move_and_resumes_afterward(self) -> None:
        """Require the writer to halt before opening and rewriting its database."""
        writer = Mock(spec=Process)
        writer.name = 'log_writer'
        writer.is_alive.return_value = True
        self.backend.process_list = [writer]
        self.backend.queues.log_writer_ack.put(LogWriterMgmt.RELEASE_WAIT)

        def open_halted_log(master_key: MasterKey, settings: Settings) -> Mock:
            """Open the database only after the worker's halt acknowledgment."""
            self.assertIs(master_key, self.backend.master_key)
            self.assertIs(settings, self.backend.settings)
            self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.WAIT_FOR_SYNC,))
            self.assertTrue(self.backend.queues.log_writer_ack.empty())
            self.assertTrue(self.backend.queues.log_writer_mgmt.empty())
            return self.log

        self.log_database.side_effect = open_halted_log

        def rewrite_halted_log(old_profile : OnionPublicKeyProfile,
                               old_address : OnionPublicKeyContact,
                               new_profile : OnionPublicKeyProfile,
                               new_address : OnionPublicKeyContact,
                               ) -> None:
            """Keep the writer paused throughout the database rewrite."""
            self.assertEqual((old_profile, old_address, new_profile, new_address),
                             (self.profile, self.address, self.new_profile, self.address))
            self.assertTrue(self.backend.queues.log_writer_mgmt.empty())

        self.log.move_contact_logs.side_effect = rewrite_halted_log

        self.backend.move_contact_logs(self.profile, self.address, self.new_profile, self.address)

        self.log.move_contact_logs.assert_called_once_with(
            self.profile, self.address, self.new_profile, self.address)
        self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.RELEASE_WAIT,))
        self.assertTrue(self.backend.queues.log_writer_mgmt.empty())

    def test_log_writer_resumes_before_open_or_rewrite_error_is_raised(self) -> None:
        """Resume the halted writer even when preserving the contact log fails."""
        writer = Mock(spec=Process)
        writer.name = 'log_writer'
        writer.is_alive.return_value = True
        self.backend.process_list = [writer]
        new_address = nick_to_contact_pub_key('New Alice')

        for failure in ('open', 'rewrite'):
            with self.subTest(failure=failure):
                error = OSError('log disk failed')
                self.log_database.side_effect = error if failure == 'open' else None
                self.log.move_contact_logs.side_effect = error if failure == 'rewrite' else None
                self.backend.queues.log_writer_ack.put(LogWriterMgmt.RELEASE_WAIT)

                with self.assertRaises(OSError) as raised:
                    self.backend.move_contact_logs(self.profile, self.address, self.profile, new_address)

                self.assertIs(raised.exception, error)
                self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.WAIT_FOR_SYNC,))
                self.assertEqual(self.backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.RELEASE_WAIT,))
                self.assertTrue(self.backend.queues.log_writer_mgmt.empty())
                self.assertTrue(self.backend.queues.log_writer_ack.empty())


class TestContactRemoval(unittest.TestCase):
    """Test ordered profile-scoped contact deletion."""

    def setUp(self) -> None:
        """Create one contact with all removal collaborators."""
        self.alice   = create_contact()
        self.backend = Backend(self.alice)

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch.object(ContactManagementBackend, '_remove_contact_logs')
    def test_masked_removal_preserves_contact_and_queues_no_cleanup(self,
                                                                    remove_logs   : Mock,
                                                                    queue_command : Mock,
                                                                    queue_relay   : Mock,
                                                                    ) -> None:
        """Reject removal before changing local state or notifying the other programs."""
        self.backend.settings.traffic_masking = True
        with self.assertRaisesRegex(SoftError, 'disabled during traffic masking'):
            self.backend.remove_contact('Alice')
        self.assertEqual(self.backend.contact_list.contacts, [self.alice])
        self.assertEqual(self.backend.contact_list.stores, 0)
        self.assertTrue(self.backend.queues.key_store_mgmt.empty())
        self.backend.pending_keys.remove.assert_not_called()
        self.backend.window.deselect.assert_not_called()
        remove_logs.assert_not_called()
        queue_command.assert_not_called()
        queue_relay.assert_not_called()

    @patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram')
    @patch('src.backend.transmitter.commands.management.contact_backend.queue_command')
    @patch.object(ContactManagementBackend, '_remove_contact_logs')
    def test_removes_contact_keys_pending_state_and_group_membership(self,
                                                                     remove_logs   : Mock,
                                                                     queue_command : Mock,
                                                                     queue_relay   : Mock,
                                                                     ) -> None:
        """Delete every profile-bound local and remote reference."""
        group = Mock(profile_pub_key=self.alice.profile_pub_key)
        group.remove_members.return_value     = True

        unrelated_group = Mock(profile_pub_key=nick_to_profile_pub_key('Other'))
        unchanged_group = Mock(profile_pub_key=self.alice.profile_pub_key)
        unchanged_group.remove_members.return_value = False

        self.backend.group_list               = [unrelated_group, unchanged_group, group]
        self.backend.window.is_contact_window = True
        self.backend.window.contact           = self.alice

        message = self.backend.remove_contact('Alice')
        self.assertIn('and group(s)', message)
        unrelated_group.remove_members.assert_not_called()
        unchanged_group.remove_members.assert_called_once_with([self.alice.onion_pub_key])
        group.remove_members.assert_called_once_with([self.alice.onion_pub_key])

        command = queue_command.call_args.args[2]
        self.assertIsInstance(command, SerializedCommand)
        self.assertEqual(command.raw_bytes[:2], RxCommand.REMOVE_CONTACT)

        selector = self.alice.profile_pub_key.public_bytes_raw + self.alice.onion_pub_key.public_bytes_raw
        remove_logs.assert_called_once_with(selector)
        self.assertEqual(self.backend.queues.key_store_mgmt.get_nowait(),
                         (KeyDBMgmt.DELETE_ROW, self.alice.onion_pub_key, self.alice.profile_pub_key))
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramRelayRemoveContact)
        self.backend.pending_keys.remove.assert_called_once_with(
            self.alice.onion_address, self.alice.profile_pub_key)
        self.backend.window.deselect.assert_called_once_with()
        self.assertEqual(self.backend.contact_list.contacts, [])

    @patch('src.backend.transmitter.commands.management.contact_backend.MessageLog')
    def test_log_removal_suppresses_missing_history_soft_error(self, message_log: Mock) -> None:
        """Treat absent local history as a successful contact cleanup."""
        message_log.return_value.remove_logs.side_effect = SoftError('missing', output=False)
        self.backend._remove_contact_logs(b'uid')  # noqa: SLF001

    def test_migrating_contact_removal_refreshes_only_an_established_relay_session(self) -> None:
        """Retire the temporary destination route using a snapshot built after local deletion."""
        self.alice.set_migration(nick_to_profile_pub_key('Destination'), ConfirmationCodeMigration.from_hex('0ab'))
        for delivered in (False, True):
            with self.subTest(delivered=delivered):
                backend = Backend(self.alice)
                backend.onion_service.profiles.has_delivered_profiles = delivered
                backend.settings.allow_contact_requests = True
                profile_snapshot = Mock()

                def snapshot_after_removal(*args: object, buffer_key: BufferKey) -> Mock:
                    """Build Relay's replacement routes only after the source contact is removed."""
                    self.assertEqual(args, (backend.onion_service.profiles, backend.contact_list, True))
                    self.assertIs(buffer_key, backend.onion_service.buffer_key)
                    self.assertEqual(backend.contact_list.contacts, [])
                    backend.pending_keys.remove.assert_called_once_with(
                        self.alice.onion_address, self.alice.profile_pub_key)
                    return profile_snapshot

                with patch.object(ContactManagementBackend, '_remove_contact_logs'), \
                     patch('src.backend.transmitter.commands.management.contact_backend.queue_command'), \
                     patch('src.backend.transmitter.commands.management.contact_backend.queue_relay_datagram') as relay, \
                     patch('src.backend.transmitter.commands.management.contact_backend.relay_profile_snapshot',
                           side_effect=snapshot_after_removal) as snapshot:
                    backend.remove_contact('Alice')

                self.assertEqual(backend.contact_list.contacts, [])
                self.assertIsInstance(relay.call_args_list[0].args[1], DatagramRelayRemoveContact)
                self.assertEqual(relay.call_count, 2 if delivered else 1)
                if delivered:
                    snapshot.assert_called_once_with(backend.onion_service.profiles, backend.contact_list, True,
                                                     buffer_key=backend.onion_service.buffer_key)
                    self.assertEqual(relay.call_args.args, (backend.queues, profile_snapshot))
                else:
                    snapshot.assert_not_called()

    def test_group_window_refresh_deselects_only_when_empty(self) -> None:
        """Refresh a surviving group and clear it only after its last member leaves."""
        self.backend.window.is_group_window = True
        self.backend.window.window_contacts = [create_contact('Bob')]
        self.backend._deselect_removed_contact(self.alice.onion_pub_key)  # noqa: SLF001
        self.backend.window.deselect.assert_not_called()
        self.backend.window.window_contacts = []
        self.backend._deselect_removed_contact(self.alice.onion_pub_key)  # noqa: SLF001
        self.assertEqual(self.backend.window.update_window.call_count, 2)
        self.backend.window.deselect.assert_called_once_with()

    def test_unselected_or_different_contact_needs_no_refresh(self) -> None:
        """Leave unrelated and absent selections unchanged after deletion."""
        self.backend._deselect_removed_contact(self.alice.onion_pub_key)  # noqa: SLF001
        self.backend.window.is_contact_window = True
        self.backend.window.contact = create_contact('Bob')
        self.backend._deselect_removed_contact(self.alice.onion_pub_key)  # noqa: SLF001
        self.backend.window.deselect.assert_not_called()
        self.backend.window.update_window.assert_not_called()


if __name__ == '__main__':
    unittest.main()
