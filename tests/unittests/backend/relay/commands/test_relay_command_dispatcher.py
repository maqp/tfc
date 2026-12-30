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

import queue

from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest import mock
from unittest.mock import MagicMock, sentinel

from src.backend.relay.commands import relay_command_dispatcher as dispatcher
from src.backend.relay.commands.management.manage_contacts import (
    clear_public_key_input,
    compare_address_change,
    compare_addresses,
    compare_partial_address,
    compare_partial_pub_key,
    compare_pub_keys,
    export_fingerprints,
)
from src.backend.relay.entities import RelayGroupSnapshotBegin, RelayGroupSnapshotComplete, RelayPublicKeyInput, RelaySetupState
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import SoftError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, ProgramID, PublicKeyEncoding, RelayCommand, TFCSettingKey
from src.common.types_custom import BoolContactIsBlocked, BytesRelayCommand
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key
from tests.utils import TFCTestCase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW     = datetime(2026, 1, 2, 3, 4, 5)
PAYLOAD = b'payload'


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def command(header: RelayCommand, payload: bytes = PAYLOAD) -> BytesRelayCommand:
    """Build a Relay command with an independently selected header."""
    return BytesRelayCommand(header + payload)


class TestRelayCommandDispatcher(TFCTestCase):
    """Test command selection, parser arguments, and exact downstream routing."""

    def setUp(self) -> None:
        """Create synchronous queues and gateway settings."""
        self.queues  = relay_queues()
        self.gateway = cast(Gateway, cast(object, SimpleNamespace(
            settings=SimpleNamespace(program_id=ProgramID.RP))))

    def test_security_commands_dispatch_exact_dependencies(self) -> None:
        """Route each no-payload security command to its intended boundary."""
        with mock.patch('src.backend.relay.commands.relay_command_dispatcher.race_condition_delay') as delay, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.clear_ciphertext_cache') as clear_cache, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.clear_packet_tracking_history') as clear_history, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.exit_tfc') as exit_tfc, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.wipe') as wipe:
            for header in (RelayCommand.CLEAR_CIPHERTEXT_CACHE,
                           RelayCommand.CLEAR_PACKET_HISTORY,
                           RelayCommand.RESET_SCREEN,
                           RelayCommand.EXIT_TFC,
                           RelayCommand.WIPE_SYSTEM):
                dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(header))

        delay.assert_called_once_with(self.gateway)
        clear_cache  .assert_called_once_with(self.gateway, self.queues)
        clear_history.assert_called_once_with(self.queues)
        exit_tfc     .assert_called_once_with(self.gateway, self.queues)
        wipe         .assert_called_once_with(self.gateway, self.queues)

    def test_individual_setting_commands_parse_full_command_and_dispatch(self) -> None:
        """Pass the original framed command to each typed setting parser."""
        setting = sentinel.setting
        with mock.patch.object(DatagramRelayChangeSetting, 'from_txp_rep_bytes', return_value=setting) as parse, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_ec_ratio') as ec_ratio, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_baudrate') as baudrate, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_contact_requests') as contact_requests, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_require_resends') as require_resends, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_autoreplay_times') as replay_times:
            headers = (RelayCommand.SET_ERROR_CORRECTION,
                       RelayCommand.SET_BAUDRATE,
                       RelayCommand.MANAGE_CONTACT_REQUESTS,
                       RelayCommand.SET_REQUIRE_RESENDS,
                       RelayCommand.SET_AUTOREPLAY_TIMES)
            for header in headers:
                dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(header))

        self.assertEqual(parse.call_args_list, [mock.call(NOW, command(header)) for header in headers])
        ec_ratio        .assert_called_once_with(self.gateway, self.queues, setting)
        baudrate        .assert_called_once_with(self.gateway, self.queues, setting)
        contact_requests.assert_called_once_with(self.queues, setting)
        require_resends .assert_called_once_with(self.gateway, self.queues, setting)
        replay_times    .assert_called_once_with(self.queues, setting)

    def test_interface_warning_commands_parse_and_dispatch_to_gateway(self) -> None:
        """Route both warning policies with their validated key and integer value."""
        cases = ((RelayCommand.SET_DEAD_INTERFACE_DELAY, TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, 60),
                 (RelayCommand.SET_DEAD_INTERFACE_THRESHOLD, TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, 20))
        for header, setting_key, value in cases:
            with self.subTest(header=header), \
                 mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_interface_notification') as change:
                dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                                  command(header, str(value).encode('ascii')))

                change.assert_called_once()
                gateway, datagram = change.call_args.args
                self.assertIs(gateway, self.gateway)
                self.assertEqual(datagram.setting_key, setting_key)
                self.assertEqual(datagram.integer_value, value)
                self.assertEqual(datagram.ts, NOW)

    def test_invalid_serial_settings_cannot_persist_or_publish_success(self) -> None:
        """Reject malformed wire values through the real parser before any effects."""
        settings = SimpleNamespace(program_id=ProgramID.RP, serial_error_correction=5,
                                   serial_baudrate=9600, store_settings=MagicMock())
        gateway = cast(Gateway, cast(object, SimpleNamespace(settings=settings)))
        cases = ((RelayCommand.SET_ERROR_CORRECTION, b'a'),
                 (RelayCommand.SET_ERROR_CORRECTION, b'-1'),
                 (RelayCommand.SET_BAUDRATE, b'a'),
                 (RelayCommand.SET_BAUDRATE, b'1300'))
        for header, value in cases:
            with self.subTest(header=header, value=value):
                queues = relay_queues()
                with self.assertRaises(ValidationError):
                    dispatcher.dispatch_relay_command(queues, gateway, NOW, command(header, value))
                self.assertEqual((settings.serial_error_correction, settings.serial_baudrate), (5, 9600))
                settings.store_settings.assert_not_called()
                self.assertTrue(queues.relay_status_messages.empty())
                self.assertTrue(queues.relay_gui_status_messages.empty())

    def test_real_serial_setting_commands_persist_only_the_selected_field(self) -> None:
        """Decode valid wire commands and retain the unrelated serial setting."""
        settings = SimpleNamespace(program_id=ProgramID.RP, serial_error_correction=5,
                                   serial_baudrate=9600, store_settings=MagicMock())
        gateway = cast(Gateway, cast(object, SimpleNamespace(settings=settings)))
        dispatcher.dispatch_relay_command(self.queues, gateway, NOW,
                                         command(RelayCommand.SET_ERROR_CORRECTION, b'3'))
        self.assertEqual((settings.serial_error_correction, settings.serial_baudrate), (3, 9600))
        self.assertEqual(self.queues.relay_status_messages.get_nowait(),
                         'Error correction ratio will change on restart.')

        dispatcher.dispatch_relay_command(self.queues, gateway, NOW,
                                         command(RelayCommand.SET_BAUDRATE, b'115200'))
        self.assertEqual((settings.serial_error_correction, settings.serial_baudrate), (3, 115200))
        self.assertEqual(self.queues.relay_status_messages.get_nowait(),
                         'Baud rate will change on restart.')
        self.assertEqual(settings.store_settings.call_count, 2)
        self.assertTrue(self.queues.relay_status_messages.empty())

    def test_runtime_snapshot_parser_receives_payload_without_header(self) -> None:
        """Strip the command header before parsing the atomic runtime snapshot."""
        snapshot = sentinel.snapshot
        with mock.patch.object(DatagramRelayRuntimeSettings, 'from_txp_rep_bytes', return_value=snapshot) as parse, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_runtime_settings') as change:
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.SET_RUNTIME_SETTINGS))

        parse.assert_called_once_with(NOW, PAYLOAD)
        change.assert_called_once_with(self.gateway, self.queues, snapshot)

    def test_contact_commands_use_profile_key_and_leave_client_management_to_onion_service(self) -> None:
        """Mutate contact state with the matching profile key before Onion orchestration."""
        profile    = nick_to_profile_pub_key('Work')
        buffer_key = sentinel.buffer_key
        key_map    = {profile: buffer_key}
        pending    = SimpleNamespace(profile_pub_key=profile)
        existing   = SimpleNamespace(profile_pub_key=profile)
        removed    = SimpleNamespace(profile_pub_key=profile)
        deleted    = SimpleNamespace(profile_pub_key=profile)

        with mock.patch.object(DatagramRelayAddContact, 'from_txp_rep_bytes', side_effect=[pending, existing]) as parse_add, \
             mock.patch.object(DatagramRelayRemoveContact, 'from_txp_rep_bytes', return_value=removed) as parse_remove, \
             mock.patch.object(DatagramRelayDeletePublicKey, 'from_txp_rep_bytes', return_value=deleted) as parse_delete, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.add_pending_contact') as add_pending, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.add_existing_contact') as add_existing, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.remove_contact') as remove, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.delete_public_key') as delete:
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.ADD_NEW_CONTACT),      key_map)
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.ADD_EXISTING_CONTACT), key_map)
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.REMOVE_CONTACT),       key_map)
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.DELETE_PUBLIC_KEY),    key_map)

        self.assertEqual(parse_add.call_args_list, [mock.call(NOW, PAYLOAD), mock.call(NOW, PAYLOAD)])
        parse_remove.assert_called_once_with(NOW, PAYLOAD)
        parse_delete.assert_called_once_with(NOW, PAYLOAD)
        add_pending.assert_called_once_with(self.queues, pending, ProgramID.RP, buffer_key, schedule_client=False)
        add_existing.assert_called_once_with(self.queues, existing, buffer_key, schedule_client=False)
        remove.assert_called_once_with(self.queues, ProgramID.RP, buffer_key, removed)
        delete.assert_called_once_with(self.queues, ProgramID.RP, buffer_key, deleted)
        self.assertEqual([self.queues.from_txp_to_onion_profile_contact_updates.get_nowait() for _ in range(3)],
                         [(True, True, pending), (True, False, existing), (False, False, removed)])

    def test_blocking_routes_to_scheduler_before_onion_and_unblocking_waits_for_onion(self) -> None:
        """Preserve the profile and stop fetching before Relay revokes the token."""
        contact = nick_to_contact_pub_key('Alice')
        for profile in (nick_to_profile_pub_key('Work'), nick_to_profile_pub_key('Family')):
            for is_blocked in (True, False):
                with self.subTest(profile=profile, is_blocked=is_blocked):
                    queues = relay_queues()
                    datagram = DatagramBlockContact(profile, contact, BoolContactIsBlocked(is_blocked), NOW)
                    relay_command = BytesRelayCommand(datagram.to_txp_rep_bytes()[len(DatagramHeader.RELAY_COMMAND):])
                    publish_onion_update = queues.from_txp_to_onion_profile_contact_updates.put

                    def observe_onion_update(onion_command: tuple[bool, bool, DatagramBlockContact]) -> None:
                        """Check that blocking has reached the scheduler before Onion."""
                        self.assertEqual(queues.from_rec_to_sch_client_contact_mgmt_commands.qsize(),
                                         1 if is_blocked else 0)
                        publish_onion_update(onion_command)

                    with mock.patch.object(queues.from_txp_to_onion_profile_contact_updates,
                                           publish_onion_update.__name__,
                                           side_effect=observe_onion_update) as onion_update:
                        dispatcher.dispatch_relay_command(queues, self.gateway, NOW, relay_command)

                    update = queues.from_txp_to_onion_profile_contact_updates.get_nowait()
                    self.assertEqual(update[:2], (False, False))
                    parsed = update[2]
                    assert isinstance(parsed, DatagramBlockContact)
                    onion_update.assert_called_once_with((False, False, parsed))
                    self.assertEqual((parsed.profile_pub_key, parsed.onion_pub_key, parsed.is_blocked, parsed.ts),
                                     (profile, contact, is_blocked, NOW))
                    if is_blocked:
                        self.assertIs(queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(), parsed)
                    self.assertTrue(queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
                    self.assertTrue(queues.from_txp_to_onion_profile_contact_updates.empty())

    def test_profile_setup_replaces_key_map_and_queues_snapshot_start(self) -> None:
        """Atomically replace profile keys and publish setup to both consumers."""
        private_key = OnionServicePrivateKey(nick_to_key('Work'))
        profile     = nick_to_profile_pub_key('Work')
        record      = RelayProfileSetupRecord(onion_private_key = private_key,
                                             buffer_key        = BufferKey(b'B' * 32),
                                             confirmation_code = ConfirmationCode(b'C'),
                                             desired_online    = True)
        setup       = SimpleNamespace(profiles=(record,))
        key_map     = {nick_to_profile_pub_key('Cypherpunks'): sentinel.old_key}
        state       = RelaySetupState(buffer_key=record.buffer_key)

        with mock.patch.object(DatagramRelaySetupProfiles, 'from_txp_rep_bytes', return_value=setup) as parse:
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.ONION_SERVICE_SETUP_PROFILES), key_map, state)

        parse.assert_called_once_with(timestamp=NOW, datagram_bytes=PAYLOAD, buffer_key=record.buffer_key)
        self.assertTrue(state.snapshot_received)
        self.assertEqual(key_map, {profile: record.buffer_key})

        queued_map = self.queues.from_txp_to_gmm_profile_buffer_keys.get_nowait()
        self.assertEqual(queued_map, key_map)

        snapshot = self.queues.from_any_to_gmm_group_structures.get_nowait()
        self.assertEqual(snapshot, RelayGroupSnapshotBegin(NOW, (profile,)))
        self.assertEqual(self.queues.relay_gui_profiles.get_nowait(),
                         ((private_key.onion_addr, '43', False),))
        self.assertIs(self.queues.from_rec_to_onion_service_process_profile_setup_data.get_nowait(), setup)

    def test_address_change_parses_profile_old_and_new_addresses_before_dispatch(self) -> None:
        """Pass a timestamped, profile-owned account replacement to contact management."""
        profile = nick_to_profile_pub_key('Work')
        old     = nick_to_contact_pub_key('Alice')
        new     = nick_to_contact_pub_key('New Alice')
        payload = profile.serialize() + old.serialize() + new.serialize()

        with mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_contact_address') as change:
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                              command(RelayCommand.CHANGE_CONTACT_ACCOUNT, payload))

        change.assert_called_once()
        queues, datagram = change.call_args.args
        self.assertIs(queues, self.queues)
        self.assertEqual((datagram.profile_pub_key, datagram.old_address, datagram.new_address, datagram.ts),
                         (profile, old, new, NOW))

    def test_migration_close_and_hide_commands_use_separate_profile_scoped_queues(self) -> None:
        """Queue each migration action with its exact contact, profile, and timestamp."""
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')
        payload = profile.serialize() + contact.serialize()

        dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                          command(RelayCommand.HIDE_MIGRATION_CCODE, payload))
        self.assertTrue(self.queues.relay_gui_close_migration_requests.empty())
        self.assertTrue(self.queues.relay_gui_close_migration_responses.empty())

        hidden = self.queues.relay_gui_hide_migration_ccodes.get_nowait()
        self.assertIsInstance(hidden, DatagramHideMigrationCCode)
        self.assertTrue(self.queues.relay_gui_hide_migration_ccodes.empty())

        dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                          command(RelayCommand.CLOSE_MIGRATION_REQUEST, payload))
        request = self.queues.relay_gui_close_migration_requests.get_nowait()
        self.assertIsInstance(request, DatagramCloseMigrationRequest)
        self.assertTrue(self.queues.relay_gui_close_migration_responses.empty())

        dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                          command(RelayCommand.CLOSE_MIGRATION_RESPONSE, payload))
        response = self.queues.relay_gui_close_migration_responses.get_nowait()
        self.assertIsInstance(response, DatagramCloseMigrationResponse)

        for datagram in (hidden, request, response):
            self.assertEqual((datagram.profile_pub_key, datagram.contact_pub_key, datagram.ts),
                             (profile, contact, NOW))
        self.assertTrue(self.queues.relay_gui_close_migration_requests.empty())
        self.assertTrue(self.queues.relay_gui_close_migration_responses.empty())
        self.assertTrue(self.queues.relay_gui_hide_migration_ccodes.empty())

    def test_malformed_migration_commands_cannot_publish_actions(self) -> None:
        """Reject invalid public-account payloads before contact or GUI state changes."""
        headers = (RelayCommand.CHANGE_CONTACT_ACCOUNT, RelayCommand.CLOSE_MIGRATION_REQUEST,
                   RelayCommand.CLOSE_MIGRATION_RESPONSE, RelayCommand.HIDE_MIGRATION_CCODE)
        with mock.patch('src.backend.relay.commands.relay_command_dispatcher.change_contact_address') as change:
            for header in headers:
                with self.subTest(header=header), self.assertRaises(ValidationError):
                    dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(header, b'invalid'))

        change.assert_not_called()
        self.assertTrue(self.queues.relay_gui_close_migration_requests.empty())
        self.assertTrue(self.queues.relay_gui_close_migration_responses.empty())
        self.assertTrue(self.queues.relay_gui_hide_migration_ccodes.empty())
        self.assertTrue(self.queues.from_txp_to_onion_profile_contact_updates.empty())

    def test_profile_setup_supports_absent_external_key_map(self) -> None:
        """Still publish derived setup keys when no mutable cache was supplied."""
        private_key = OnionServicePrivateKey(nick_to_key('Work'))
        record      = RelayProfileSetupRecord(onion_private_key = private_key,
                                             buffer_key        = BufferKey(b'B' * 32),
                                             confirmation_code = ConfirmationCode(b'C'),
                                             desired_online    = True)
        setup       = SimpleNamespace(profiles=(record,))
        with mock.patch.object(DatagramRelaySetupProfiles, 'from_txp_rep_bytes', return_value=setup):
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.ONION_SERVICE_SETUP_PROFILES))

        self.assertEqual(self.queues.from_txp_to_gmm_profile_buffer_keys.get_nowait(),
                         {nick_to_profile_pub_key('Work'): record.buffer_key})
        self.assertEqual(self.queues.relay_gui_profiles.get_nowait(),
                         ((private_key.onion_addr, '43', False),))
        self.assertIs(self.queues.from_rec_to_onion_service_process_profile_setup_data.get_nowait(), setup)

    def test_setup_markers_dispatch_and_preserve_ordered_group_completion(self) -> None:
        """Parse both setup markers and publish group completion before GUI completion."""
        confirmation = sentinel.confirmation
        complete     = sentinel.complete
        key          = BufferKey(b'B' * 32)
        state        = RelaySetupState(buffer_key=key, snapshot_received=True)
        with mock.patch.object(DatagramRelaySetupConfirmation, 'from_txp_rep_bytes', return_value=confirmation) as parse_confirmation, \
             mock.patch.object(DatagramRelaySetupComplete,     'from_txp_rep_bytes', return_value=complete) as parse_complete, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.confirm_relay_setup') as confirm, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.complete_relay_setup') as finish:
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.RELAY_SETUP_CONFIRMATION))
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.RELAY_SETUP_COMPLETE), setup=state)

        parse_confirmation.assert_called_once_with(NOW, PAYLOAD)
        parse_complete.assert_called_once_with(timestamp=NOW, datagram_bytes=PAYLOAD)
        confirm.assert_called_once_with(self.queues, confirmation)
        finish.assert_called_once_with(self.queues, complete)
        self.assertEqual(self.queues.from_any_to_gmm_group_structures.get_nowait(), RelayGroupSnapshotComplete(NOW))
        self.assertIs(self.gateway.buffer_key, key)
        self.assertIs(self.queues.from_gwd_to_dst_buffer_key.get_nowait(), key)
        self.assertIs(self.queues.relay_gui_buffer_key.get_nowait(), key)

    def test_invalid_profile_snapshot_resets_bootstrap_state_without_changing_active_profiles(self) -> None:
        """Require a fresh bootstrap after parsing fails and preserve the installed key map."""
        profile = nick_to_profile_pub_key('Work')
        key     = BufferKey(b'B' * 32)
        for error in (ValidationError('invalid snapshot'), ValueError('invalid snapshot')):
            for state in (None, RelaySetupState(buffer_key=key, snapshot_received=True)):
                with self.subTest(error=type(error), state=state):
                    key_map = {profile: key}
                    with mock.patch('src.backend.relay.commands.relay_command_dispatcher.'
                                    'DatagramRelaySetupProfiles.from_txp_rep_bytes', side_effect=error):
                        with self.assertRaises(type(error)) as raised:
                            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                                               command(RelayCommand.ONION_SERVICE_SETUP_PROFILES),
                                                               key_map, state)
                    self.assertIs(raised.exception, error)
                    self.assertEqual(key_map, {profile: key})
                    if state is not None:
                        self.assertIsNone(state.buffer_key)
                        self.assertFalse(state.snapshot_received)
                    self.assertTrue(self.queues.from_txp_to_gmm_profile_buffer_keys.empty())
                    self.assertTrue(self.queues.from_any_to_gmm_group_structures.empty())
                    self.assertTrue(self.queues.relay_gui_profiles.empty())

    def test_setup_completion_requires_an_accepted_snapshot(self) -> None:
        """Reject completion markers before a snapshot without publishing success."""
        for state in (None, RelaySetupState()):
            with self.subTest(state=state):
                with self.assertRaisesRegex(SoftError, 'Relay setup is incomplete'):
                    dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW,
                                                       command(RelayCommand.RELAY_SETUP_COMPLETE), setup=state)
        self.assertTrue(self.queues.from_any_to_gmm_group_structures.empty())
        self.assertTrue(self.queues.relay_gui_setup_completed.empty())

    def test_online_and_offline_commands_queue_parsed_datagrams(self) -> None:
        """Send profile online and offline requests to Onion Service."""
        online  = sentinel.online
        offline = sentinel.offline
        with mock.patch('src.backend.relay.commands.relay_command_dispatcher.DatagramRelayBringProfileOnline') as online_datagram, \
             mock.patch('src.backend.relay.commands.relay_command_dispatcher.DatagramRelayTakeProfileOffline') as offline_datagram:

            online_datagram.from_txp_rep_bytes.return_value  = online
            offline_datagram.from_txp_rep_bytes.return_value = offline
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.PROFILE_ONLINE))
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.PROFILE_OFFLINE))

        online_datagram.from_txp_rep_bytes.assert_called_once_with(NOW, PAYLOAD)
        offline_datagram.from_txp_rep_bytes.assert_called_once_with(NOW, PAYLOAD)
        self.assertIs(self.queues.from_txp_to_onion_profile_online_commands.get_nowait(), online)
        self.assertIs(self.queues.from_txp_to_onion_profile_online_commands.get_nowait(), offline)

    def test_group_structure_and_accent_color_queue_exact_projection(self) -> None:
        """Project group identities and GUI accent values without field reordering."""
        profile = nick_to_profile_pub_key('Work')
        alice   = nick_to_contact_pub_key('Alice')
        bob     = nick_to_contact_pub_key('Bob')
        group   = SimpleNamespace(profile_pub_key = profile,
                                  group_id        = SimpleNamespace(hr_value='group-id'),
                                  members         = (alice, bob))
        accent  = SimpleNamespace(accent_color='blue')
        with mock.patch.object(DatagramRelayGroupStructure, 'from_txp_rep_bytes', return_value=group), \
             mock.patch.object(DatagramSetAccentColor, 'from_txp_rep_bytes', return_value=accent):
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.GROUP_STRUCTURE))
            dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(RelayCommand.SET_ACCENT_COLOR))

        self.assertEqual(self.queues.from_any_to_gmm_group_structures.get_nowait(),
                         (NOW, profile, 'group-id', '', (alice.onion_address, bob.onion_address), DatagramHeader.GROUP_STRUCTURE))
        self.assertEqual(self.queues.relay_gui_accent_colors.get_nowait(), 'blue')

    def test_comparison_commands_parse_payload_and_dispatch(self) -> None:
        """Route every manual-input feedback command through its typed parser."""
        cases = ((RelayCommand.CHECK_ACCOUNT_INPUT,        DatagramRelayDiffComparisonAddress,        compare_addresses),
                 (RelayCommand.CHECK_ACCOUNT_CHANGE_INPUT, DatagramRelayDiffComparisonAddressChange,  compare_address_change),
                 (RelayCommand.CHECK_PUBLIC_KEY_INPUT,     DatagramRelayDiffComparisonPublicKey,      compare_pub_keys),
                 (RelayCommand.PARTIAL_PUBLIC_KEY_INPUT,   DatagramRelayPartialMLKEM1024X448PublicKey, compare_partial_pub_key),
                 (RelayCommand.CLEAR_PUBLIC_KEY_INPUT,     DatagramRelayClearPublicKeyInput,          clear_public_key_input),
                 (RelayCommand.PARTIAL_ACCOUNT_INPUT,      DatagramRelayPartialTFCAddress,            compare_partial_address),
                 (RelayCommand.EXPORT_FINGERPRINTS,        DatagramRelayExportFingerprints,           export_fingerprints))

        for header, datagram_type, handler_function in cases:
            with self.subTest(header=header):
                parsed = MagicMock()
                with (mock.patch.object(datagram_type, datagram_type.from_txp_rep_bytes.__name__) as parse,
                      mock.patch.object(dispatcher, handler_function.__name__) as handler):
                    parse.return_value = parsed
                    dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, command(header),
                                                       packet_number=42)

                parse.assert_called_once_with(NOW, PAYLOAD)
                if header in (RelayCommand.PARTIAL_PUBLIC_KEY_INPUT, RelayCommand.CLEAR_PUBLIC_KEY_INPUT):
                    handler.assert_called_once_with(self.queues, parsed, 42)
                else:
                    handler.assert_called_once_with(self.queues, parsed)

    def test_public_key_edit_preserves_wire_fields_and_packet_number(self) -> None:
        """Queue a parsed compact edit with its original packet order."""
        edit = DatagramRelayPublicKeyEdit(b'p' * 16, b'c' * 16, PublicKeyEncoding.BASE32, 7, b'abc ')
        wire_command = BytesRelayCommand(edit.to_txp_rep_bytes()[len(DatagramHeader.RELAY_COMMAND):])

        dispatcher.dispatch_relay_command(self.queues, self.gateway, NOW, wire_command, packet_number=43)

        queued = self.queues.relay_gui_partial_public_keys.get_nowait()
        assert isinstance(queued, RelayPublicKeyInput)
        self.assertEqual(queued.packet_number, 43)
        self.assertIsInstance(queued.datagram, DatagramRelayPublicKeyEdit)
        self.assertEqual(queued.datagram.ts, NOW)
        self.assertEqual(queued.datagram.to_txp_rep_bytes(), edit.to_txp_rep_bytes())
        self.assertTrue(self.queues.relay_gui_partial_public_keys.empty())

    def test_invalid_header_raises_exact_soft_error(self) -> None:
        """Reject unknown Relay commands before any downstream side effect."""
        self.assert_se('Error: Received an invalid command.',
                       dispatcher.dispatch_relay_command,
                       self.queues,
                       self.gateway,
                       NOW,
                       BytesRelayCommand(b'??payload'))

    def test_profile_buffer_key_requires_an_explicit_matching_profile(self) -> None:
        """Never borrow cache keys across local profiles."""
        profile = nick_to_profile_pub_key('Work')
        key_map = {profile: sentinel.buffer_key}

        self.assertIsNone(dispatcher._profile_buffer_key(None, key_map))
        self.assertIsNone(dispatcher._profile_buffer_key(profile, None))
        self.assertIsNone(dispatcher._profile_buffer_key(nick_to_profile_pub_key('Cypherpunks'), key_map))
        self.assertIs(dispatcher._profile_buffer_key(profile, key_map), sentinel.buffer_key)
