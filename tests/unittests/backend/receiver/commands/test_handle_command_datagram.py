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

from contextlib import ExitStack
from datetime import datetime
from hashlib import sha256
from importlib import import_module
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

import nacl.exceptions

from src.backend.receiver.commands.handle_command_datagram import decrypt_command_datagram, handle_command_datagram
from src.backend.receiver.commands.security.clear_screens import reset_screen
from src.backend.receiver.commands.security.exit_wipe import exit_tfc
from src.backend.receiver.payload_buffer import PayloadBuffer
from src.common.entities.assembly_packet import CommandAssemblyPacket
from src.common.entities.payload import CommandPayload
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.queues import RxQueue
from src.common.statics import AsmPacket, CryptoVarLength, RxCommand
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.gui.receiver.backend_and_state.window_state import WindowList


command_module: Any = import_module('src.backend.receiver.commands.handle_command_datagram')


class TestCommandDispatch(unittest.TestCase):
    """Test command assembly, exhaustive routing, and cleanup."""

    def setUp(self) -> None:
        """Create distinctive dependencies for exact argument assertions."""
        self.ts           = datetime(2026, 9, 20, 12, 30)
        self.window_list  = SimpleNamespace(sys_msg_win=object())
        self.contact_list = object()
        self.group_list   = object()
        self.key_store    = object()
        self.local_key_db = object()
        self.msg_log      = object()
        self.settings     = SimpleNamespace(max_decompress_size_mb=42)
        self.master_key   = object()
        self.profiles     = object()
        self.gateway      = object()
        self.queues       = object()
        self.datagram     = SimpleNamespace(ts=self.ts)

    def dispatch(self, payload_buffer: Any) -> None:
        """Invoke the command handler with the fixture dependencies."""
        handle_command_datagram(cast(DatagramReceiverCommand, cast(object, self.datagram)),
                                cast(WindowList, cast(object, self.window_list)),
                                payload_buffer,
                                cast(ContactList, self.contact_list),
                                cast(GroupList, self.group_list),
                                cast(KeyStore, self.key_store),
                                cast(LocalKeyDB, self.local_key_db),
                                cast(MessageLog, self.msg_log),
                                cast(Settings, cast(object, self.settings)),
                                cast(MasterKey, self.master_key),
                                cast(ProfileDirectory, self.profiles),
                                cast(Gateway, self.gateway),
                                cast(RxQueue, self.queues))

    def routes(self, command: SerializedCommand) -> dict[RxCommand, tuple[str, tuple[Any, ...]]]:
        """Return the exhaustive command-to-handler contract."""
        ts, windows, contacts = self.ts, self.window_list, self.contact_list
        groups, keys, local   = self.group_list, self.key_store, self.local_key_db
        logs, settings        = self.msg_log, self.settings
        master, profiles      = self.master_key, self.profiles
        gateway, queues       = self.gateway, self.queues
        return {
            RxCommand.CLASSIFY_FILE              : ('authorize',                      (command.command_bytes,)),
            RxCommand.PASSTHROUGH_FILE           : ('receive_passthrough_file',      (command, windows, queues)),
            RxCommand.LOCAL_KEY_RDY              : ('local_key_rdy',                  (ts, windows, contacts, local, queues)),
            RxCommand.WIN_SELECT                 : ('win_select',                     (command, windows, queues)),
            RxCommand.CLEAR_PACKET_HISTORY       : ('clear_packet_tracking_history',  (windows, settings, queues)),
            RxCommand.CLEAR_SCREEN               : ('clear_screen_command',           (queues,)),
            RxCommand.RESET_SCREEN               : ('reset_screen',                   (command, windows, queues)),
            RxCommand.LOCK_SCREEN                : ('lock_screen',                    (ts, queues)),
            RxCommand.EXIT_PROGRAM               : ('exit_tfc',                       (queues,)),
            RxCommand.LOG_DISPLAY                : ('show_logs',                      (command, windows, contacts, settings, master)),
            RxCommand.LOG_DISPLAY_SINCE          : ('show_logs',                      (command, windows, contacts, settings, master)),
            RxCommand.LOG_EXPORT                 : ('export_logs',                    (command, ts, windows, contacts, settings, master, queues)),
            RxCommand.LOG_REMOVE                 : ('remove_message_log',             (command, windows, contacts, groups, settings, master, queues)),
            RxCommand.LOG_SEARCH                 : ('search_logs',                    (command, windows, queues)),
            RxCommand.CH_MASTER_KEY              : ('change_master_key',              (logs, ts, windows, contacts, groups, settings, master, keys, local, profiles, queues)),
            RxCommand.CH_NICKNAME                : ('change_nick',                    (command, ts, windows, contacts)),
            RxCommand.CH_CONTACT_ACCOUNT         : ('change_contact_address',         (command, ts, windows, contacts, groups, keys, logs, queues)),
            RxCommand.CH_ACCOUNT_CLOSE_CCODE     : ('clear_confirmation_code',        (command, windows, queues)),
            RxCommand.MIGRATE_CONTACT            : ('migrate_contact',                (command, ts, windows, contacts, groups, keys, logs, queues)),
            RxCommand.CH_SETTING                 : ('change_setting',                 (command, ts, windows, contacts, groups, settings, keys, gateway, queues)),
            RxCommand.CH_LOGGING                 : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_LOGGING)),
            RxCommand.CH_FILE_RECV               : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_FILE_RECV)),
            RxCommand.CH_RESPECT_WHISPER         : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_RESPECT_WHISPER)),
            RxCommand.CH_RESPECT_SELF_DESTRUCT   : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_RESPECT_SELF_DESTRUCT)),
            RxCommand.CH_RESPECT_MSG_DEL         : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_RESPECT_MSG_DEL)),
            RxCommand.CH_NOTIFY                  : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_NOTIFY)),
            RxCommand.CH_MSG_PREVIEW             : ('change_contact_setting',         (command, ts, windows, contacts, groups, RxCommand.CH_MSG_PREVIEW)),
            RxCommand.CH_SELF_DESTRUCT_MSG_TIMER : ('change_self_destruct_msg_timer', (command, ts, windows, contacts)),
            RxCommand.BLOCK_CONTACT              : ('set_contact_blocked',            (command, ts, windows, contacts)),
            RxCommand.SET_ACCENT_COLOR           : ('set_accent_color',               (command, queues)),
            RxCommand.SET_PROFILE_ACCOUNT_SCOPE  : ('set_profile_address_scope',      (command, queues)),
            RxCommand.SET_CONTACT_ACCOUNT_SCOPE  : ('set_contact_address_scope',      (command, queues)),
            RxCommand.SET_GROUP_ID_SCOPE         : ('set_group_id_scope',             (command, queues)),
            RxCommand.PROFILE_SNAPSHOT           : ('profile_snapshot',               (command, profiles, contacts, groups, keys)),
            RxCommand.PROFILE_CREATE             : ('profile_create',                 (command, profiles, contacts, groups, keys)),
            RxCommand.PROFILE_RENAME             : ('profile_rename',                 (command, profiles)),
            RxCommand.PROFILE_DELETE             : ('profile_delete',                 (command, profiles, contacts, groups, keys)),
            RxCommand.PROFILE_SELECT             : ('profile_select',                 (command, profiles, queues)),
            RxCommand.SORT_PROFILES              : ('sort_profiles',                  (command, profiles)),
            RxCommand.SORT_PROFILES_PINNED       : ('sort_profiles',                  (command, profiles)),
            RxCommand.SORT_CONVERSATIONS         : ('sort_conversations',             (command, profiles, contacts, groups)),
            RxCommand.SORT_CONVERSATIONS_PINNED  : ('sort_conversations',             (command, profiles, contacts, groups)),
            RxCommand.GROUP_CREATE               : ('group_create',                   (command, ts, windows, contacts, groups, settings)),
            RxCommand.GROUP_ADD                  : ('group_add',                      (command, ts, windows, contacts, groups, settings)),
            RxCommand.GROUP_REMOVE               : ('group_remove',                   (command, ts, windows, contacts, groups)),
            RxCommand.GROUP_DELETE               : ('group_delete',                   (command, ts, windows, groups)),
            RxCommand.GROUP_RENAME               : ('group_rename',                   (command, ts, windows, contacts, groups)),
            RxCommand.ADD_PENDING_CONTACT        : ('key_ex_add_pending_contact',     (command, ts, windows, contacts, settings, keys, queues)),
            RxCommand.KEY_EX_ECDHE               : ('key_ex_hybrid',                  (command, ts, windows, contacts, settings, keys, queues)),
            RxCommand.KEY_EX_PSK_TX              : ('key_ex_psk_tx',                  (command, ts, windows, contacts, settings, keys)),
            RxCommand.KEY_EX_PSK_RX              : ('key_ex_psk_rx',                  (command, ts, windows, contacts, settings, keys, queues)),
            RxCommand.KEY_EX_PSK_RESET           : ('key_ex_psk_reset',               (command, ts, windows, contacts, keys)),
            RxCommand.KEY_EX_CONFIRM             : ('clear_confirmation_code',        (command, windows, queues)),
            RxCommand.REMOVE_CONTACT             : ('delete_contact',                 (command, ts, windows, contacts, groups, settings, master, keys)),
            RxCommand.WIPE_SYSTEM                : ('wipe_system',                    (queues,)),
        }

    def test_every_command_routes_exact_dependencies_and_clears_payload(self) -> None:
        """Dispatch every authenticated command without swapping scoped dependencies."""
        handler_names = {
            'local_key_rdy', 'win_select',
            'receive_passthrough_file', 'clear_packet_tracking_history', 'clear_screen_command', 'reset_screen',
            'lock_screen', 'exit_tfc', 'show_logs', 'export_logs', 'remove_message_log', 'search_logs',
            'change_master_key', 'change_nick', 'change_setting', 'change_contact_setting',
            'change_contact_address', 'migrate_contact', 'change_self_destruct_msg_timer', 'set_contact_blocked',
            'set_accent_color', 'set_profile_address_scope', 'set_contact_address_scope',
            'set_group_id_scope', 'profile_snapshot', 'profile_create', 'profile_rename',
            'profile_delete', 'profile_select', 'group_create', 'group_add', 'group_remove',
            'sort_profiles', 'sort_conversations',
            'group_delete', 'group_rename', 'key_ex_add_pending_contact', 'key_ex_hybrid',
            'key_ex_psk_tx', 'key_ex_psk_rx', 'key_ex_psk_reset', 'clear_confirmation_code', 'delete_contact', 'wipe_system',
        }
        representative = SerializedCommand(RxCommand.CLEAR_SCREEN, b'payload')
        self.assertEqual(set(self.routes(representative)), set(RxCommand))

        for header in RxCommand:
            with self.subTest(header=header), ExitStack() as stack:
                command = SerializedCommand(header, b'payload')

                target_name, expected_args = self.routes(command)[header]

                handlers        = {name: stack.enter_context(patch.object(command_module, name)) for name in handler_names}
                assembly_packet = object()
                stack.enter_context(patch.object(command_module, decrypt_command_datagram.__name__,
                                                 return_value=assembly_packet))
                payload = Mock(is_complete=True)
                payload.assemble_command.return_value = header, command

                authorize = Mock()

                payload_buffer = SimpleNamespace(get_command_payload=Mock(return_value=payload),
                                                 classify_import=SimpleNamespace(authorize=authorize))
                handlers['authorize'] = authorize

                with self.assertRaises(SoftError) as raised:
                    self.dispatch(payload_buffer)

                self.assertEqual(raised.exception.message, 'Command completed.')
                self.assertFalse(raised.exception.output)

                payload.add_assembly_packet.assert_called_once_with(assembly_packet)
                payload.assemble_command.assert_called_once_with(42)
                payload.clear_assembly_packets.assert_called_once_with()
                expected_kwargs = ({'pinned': True} if header in (RxCommand.SORT_PROFILES_PINNED,
                                                                RxCommand.SORT_CONVERSATIONS_PINNED) else {})
                handlers[target_name].assert_called_once_with(*expected_args, **expected_kwargs)
                for name, handler in handlers.items():
                    if name != target_name:
                        handler.assert_not_called()

    def test_only_authenticated_non_noise_commands_restart_the_fallback_timer(self) -> None:
        """Reject forged commands and authenticated cover traffic without recording activity."""
        self.settings.last_user_activity = 10.0
        noise = CommandAssemblyPacket(AsmPacket.C_N_HEADER + bytes(CryptoVarLength.PADDING))
        command = SerializedCommand(RxCommand.EXIT_PROGRAM)
        packet = next(iter(CommandPayload.from_bytes(command)))
        buffer = PayloadBuffer()

        with (patch.object(command_module, decrypt_command_datagram.__name__,
                           side_effect=[SoftError('Invalid MAC.', output=False), noise, packet]),
              patch.object(command_module, exit_tfc.__name__) as exit_handler,
              patch('src.backend.receiver.commands.handle_command_datagram.time.monotonic', return_value=100.0)):
            for reason in ('Invalid MAC.', 'noise packet'):
                with self.subTest(reason=reason), self.assertRaisesRegex(SoftError, reason):
                    self.dispatch(buffer)
                self.assertEqual(self.settings.last_user_activity, 10.0)
                exit_handler.assert_not_called()
            with self.assertRaisesRegex(SoftError, 'Command completed'):
                self.dispatch(buffer)

        self.assertEqual(self.settings.last_user_activity, 100.0)
        exit_handler.assert_called_once_with(self.queues)

    def test_incomplete_command_retains_packets_for_later_assembly(self) -> None:
        """Cache an incomplete authenticated command without dispatching or clearing it."""
        assembly_packet = object()
        payload         = Mock(is_complete=False)
        payload_buffer  = SimpleNamespace(get_command_payload=Mock(return_value=payload))

        with patch.object(command_module, decrypt_command_datagram.__name__, return_value=assembly_packet), \
             self.assertRaises(SoftError) as raised:
            self.dispatch(payload_buffer)

        self.assertEqual(raised.exception.message, 'Incomplete command.')
        self.assertFalse(raised.exception.output)

        payload.add_assembly_packet.assert_called_once_with(assembly_packet)
        payload.assemble_command.assert_not_called()
        payload.clear_assembly_packets.assert_not_called()

    def test_real_short_and_long_commands_dispatch_only_after_complete_assembly(self) -> None:
        """Retain real fragments until the whole command can be dispatched once."""
        long_data = b''.join(sha256(bytes([index])).digest() for index in range(32))
        for name, data in (('short', b'window'), ('long', long_data)):
            with self.subTest(command=name):
                command = SerializedCommand(RxCommand.RESET_SCREEN, data)
                packets = list(CommandPayload.from_bytes(command))
                self.assertEqual(len(packets) == 1, name == 'short')
                buffer = PayloadBuffer()

                with patch.object(command_module, decrypt_command_datagram.__name__, side_effect=packets), \
                     patch.object(command_module, reset_screen.__name__) as reset:
                    for index in range(len(packets)):
                        with self.assertRaises(SoftError) as raised:
                            self.dispatch(buffer)
                        if index < len(packets) - 1:
                            self.assertEqual(raised.exception.message, 'Incomplete command.')
                            self.assertTrue(buffer.get_command_payload().has_packets)
                            reset.assert_not_called()
                        else:
                            self.assertEqual(raised.exception.message, 'Command completed.')

                    reset.assert_called_once_with(command, self.window_list, self.queues)
                    self.assertFalse(buffer.get_command_payload().has_packets)

    def test_dispatch_failure_clears_assembled_plaintext(self) -> None:
        """Clear command assembly state even when the selected handler fails."""
        command         = SerializedCommand(RxCommand.EXIT_PROGRAM)
        handler_name, _ = self.routes(command)[RxCommand.EXIT_PROGRAM]
        payload         = Mock(is_complete=True)
        payload.assemble_command.return_value = RxCommand.EXIT_PROGRAM, command
        payload_buffer = SimpleNamespace(get_command_payload=Mock(return_value=payload))

        with patch.object(command_module, decrypt_command_datagram.__name__, return_value=object()), \
             patch.object(command_module, handler_name, side_effect=RuntimeError('display failed')):
            with self.assertRaisesRegex(RuntimeError, 'display failed'):
                self.dispatch(payload_buffer)

        payload.clear_assembly_packets.assert_called_once_with()


class TestDecryptCommandDatagram(unittest.TestCase):
    """Test command header and payload authentication boundaries."""

    def setUp(self) -> None:
        """Create one real typed command assembly packet and encrypted fields."""
        self.packet   = CommandAssemblyPacket(AsmPacket.C_S_HEADER + bytes(CryptoVarLength.PADDING))
        self.datagram = SimpleNamespace(ct_header          = b'header ciphertext',
                                        ct_assembly_packet = b'payload ciphertext')
        self.messages = Mock()
        self.windows  = SimpleNamespace(sys_msg_win=SimpleNamespace(add_new_system_message=self.messages))

    def test_valid_header_offset_authenticates_payload(self) -> None:
        """Use the authenticated header offset to decrypt the command packet."""
        local_keys = SimpleNamespace(auth_and_decrypt_header=Mock(return_value=7),
                                     auth_and_decrypt_packet=Mock(return_value=self.packet))

        result = decrypt_command_datagram(cast(WindowList, cast(object, self.windows)),
                                          cast(LocalKeyDB, cast(object, local_keys)),
                                          cast(DatagramReceiverCommand, cast(object, self.datagram)))

        self.assertIs(result, self.packet)
        local_keys.auth_and_decrypt_header.assert_called_once_with(b'header ciphertext')
        local_keys.auth_and_decrypt_packet.assert_called_once_with(b'payload ciphertext', offset=7)
        self.messages.assert_not_called()

    def test_invalid_header_mac_prevents_payload_decryption(self) -> None:
        """Reject an unauthenticated ratchet offset before touching payload ciphertext."""
        local_keys = SimpleNamespace(auth_and_decrypt_header=Mock(side_effect=nacl.exceptions.CryptoError()),
                                     auth_and_decrypt_packet=Mock())

        with self.assertRaises(SoftError) as raised:
            decrypt_command_datagram(cast(WindowList, cast(object, self.windows)),
                                     cast(LocalKeyDB, cast(object, local_keys)),
                                     cast(DatagramReceiverCommand, cast(object, self.datagram)))

        self.assertEqual(raised.exception.message,
                         'Warning! Received command had an invalid header MAC. Please re-run local key setup')

        local_keys.auth_and_decrypt_packet.assert_not_called()
        self.assertEqual(self.messages.call_args.args[1], raised.exception.message)
        self.assertEqual(self.messages.call_args.kwargs, {})

    def test_invalid_payload_mac_reports_error_after_header_authentication(self) -> None:
        """Reject unauthenticated command plaintext after using the verified offset."""
        local_keys = SimpleNamespace(auth_and_decrypt_header=Mock(return_value=11),
                                     auth_and_decrypt_packet=Mock(side_effect=nacl.exceptions.CryptoError()))

        with self.assertRaises(SoftError) as raised:
            decrypt_command_datagram(cast(WindowList, cast(object, self.windows)),
                                     cast(LocalKeyDB, cast(object, local_keys)),
                                     cast(DatagramReceiverCommand, cast(object, self.datagram)))

        self.assertEqual(raised.exception.message, 'Warning! Received command had an invalid payload MAC.')

        local_keys.auth_and_decrypt_packet.assert_called_once_with(b'payload ciphertext', offset=11)
        self.assertEqual(self.messages.call_args.args[1], raised.exception.message)
        self.assertEqual(self.messages.call_args.kwargs, {})


if __name__ == '__main__':
    unittest.main()
