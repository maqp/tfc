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
import queue
import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from multiprocessing import Process
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast, Optional as O
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.backend.relay.classify_file import ClassifyFileUpload
from src.backend.relay.entities import (
    RelayContactCircuits,
    RelayContactRequest,
    RelayGroupDeletion,
    RelayGroupEvent,
    RelayMigrationRequest,
    RelayMigrationResponse,
    RelayOnionCircuit,
    RelayPartialTFCAddress,
    RelayProfile,
    RelayPublicKeyInput,
)
from src.backend.relay.relay_program import RelayProgram
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.launch_args import LaunchArgumentsRelay
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, MonitorQueueSignal, ProgramID, PublicKeyEncoding, QueueSignal
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun
from src.database.db_relay_migration_requests import RelayMigrationRequests
from src.database.db_relay_migration_responses import RelayMigrationInbox, RelayMigrationResponses
from src.database.db_settings_relay import RelaySettings
from src.datagrams.rp_rx.classify_file import DatagramClassifyFileCancel
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


NOW             = datetime(2026, 2, 3, 4, 5, 6)
ALICE_ACCOUNT   = nick_to_contact_pub_key('Alice').onion_address
BOB_ACCOUNT     = nick_to_contact_pub_key('Bob').onion_address
PROFILE_ACCOUNT = nick_to_profile_pub_key('Work').onion_address


def relay_queues() -> RelayQueue:
    """Create Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def program(*, processes: O[list[Process]] = None) -> RelayProgram:
    """Create a RelayProgram without opening hardware or databases."""
    launch_arguments = mock.Mock()
    launch_arguments.program_id = 'NC'

    settings = mock.Mock()
    settings.allow_contact_requests = False
    settings.autoreplay_times = 3

    gateway = mock.Mock()
    gateway.settings.program_id = 'NC'
    gateway.settings.require_resends = True

    return RelayProgram(launch_arguments,
                        relay_queues(),
                        gateway,
                        processes or [],
                        settings)


class TestRelayPublicKeyInput(unittest.TestCase):
    """Test reconstruction of profile-scoped drafts across reordered packets."""

    def test_delayed_snapshots_preserve_newer_edits_and_clear_blocks_stale_packets(self) -> None:
        """Apply edits by position and reject packets predating the latest sync."""
        relay   = program()
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')

        snapshot = DatagramRelayPartialMLKEM1024X448PublicKey
        edit     = DatagramRelayPublicKeyEdit
        encoding = PublicKeyEncoding.BASE32

        prefixes = profile.public_bytes_raw[:16], contact.public_bytes_raw[:16]
        events   = ((snapshot(profile, contact, b'ABC', encoding, NOW), 10),
                    (edit(*prefixes, encoding, 1, b'XY', NOW), 13),
                    (edit(*prefixes, encoding, 0, b'DEF', NOW), 12),
                    (snapshot(profile, contact, b'GHI', encoding, NOW), 11),
                    (snapshot(profile, contact, b'JKL', encoding, NOW), 11),
                    (DatagramRelayClearPublicKeyInput(profile, contact, encoding, NOW), 14),
                    (edit(*prefixes, encoding, 0, b'Z', NOW), 14),
                    (edit(*prefixes, encoding, 0, b'Z', NOW), 0),
                    (snapshot(profile, contact, b'ABC', encoding, NOW), 0))
        for datagram, number in events:
            relay.queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(datagram, number))

        results = relay.drain_partial_public_keys()
        self.assertEqual([item.partial_key for item in results], ['ABC', 'AXY', 'DXY', 'DXY', '', 'Z', 'ABC'])
        for result in results:
            self.assertEqual(result.timestamp, NOW)
            self.assertEqual(result.address, contact.onion_address)
            self.assertEqual(result.profile_address, profile.onion_address)
            self.assertIs(result.encoding, encoding)
        self.assertEqual(relay.drain_partial_public_keys(), [])

    def test_encoding_changes_require_a_snapshot_newer_than_all_edits(self) -> None:
        """Reject mismatched edits and stale encoding switches before accepting a new sync."""
        relay   = program()
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')

        snapshot = DatagramRelayPartialMLKEM1024X448PublicKey
        edit     = DatagramRelayPublicKeyEdit

        prefixes = profile.public_bytes_raw[:16], contact.public_bytes_raw[:16]
        events   = ((snapshot(profile, contact, b'ABC', PublicKeyEncoding.BASE32, NOW), 10),
                    (edit(*prefixes, PublicKeyEncoding.BASE58, 0, b'Z', NOW), 11),
                    (edit(*prefixes, PublicKeyEncoding.BASE32, 3, b'Z', NOW), 20),
                    (snapshot(profile, contact, b'XYZ', timestamp=NOW), 19),
                    (snapshot(profile, contact, b'XYZ', timestamp=NOW), 21),
                    (snapshot(profile, contact, b'ABC', PublicKeyEncoding.BASE32, NOW), 0))
        for datagram, number in events:
            relay.queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(datagram, number))

        results = relay.drain_partial_public_keys()
        self.assertEqual([item.partial_key for item in results], ['ABC', 'ABCZ', 'XYZ', 'ABC'])
        self.assertEqual([item.encoding for item in results],
                         [PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE32,
                          PublicKeyEncoding.BASE58, PublicKeyEncoding.BASE32])

    def test_edits_require_one_matching_profile_and_contact_prefix(self) -> None:
        """Reject unknown and ambiguous prefixes while keeping other identities separate."""
        relay   = program()
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')

        encoding = PublicKeyEncoding.BASE32

        edit = DatagramRelayPublicKeyEdit(profile.public_bytes_raw[:16], contact.public_bytes_raw[:16],
                                          encoding, 0, b'Z', NOW)
        relay.queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(edit, 1))
        self.assertEqual(relay.drain_partial_public_keys(), [])

        # Two complete identities can share the compact edit's contact prefix.
        collision = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(
            contact.public_bytes_raw[:16] + b'X' * 16))
        identities = ((nick_to_profile_pub_key('Other'), contact),
                      (profile, nick_to_contact_pub_key('Bob')),
                      (profile, contact),
                      (profile, collision))
        for owner, recipient in identities:
            snapshot = DatagramRelayPartialMLKEM1024X448PublicKey(owner, recipient, b'ABC', encoding, NOW)
            relay.queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(snapshot, 2))
        self.assertEqual(len(relay.drain_partial_public_keys()), 4)
        relay.queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(edit, 3))
        self.assertEqual(relay.drain_partial_public_keys(), [])


class TestRelayProgramCreation(unittest.TestCase):
    """Test worker creation, startup, and shutdown."""

    def test_local_e2e_port_requires_local_testing_and_valid_range(self) -> None:
        """Reject an invalid loopback setup before creating Relay resources."""
        launch = mock.Mock(local_test=False, e2e_test_port_number=19051)
        with mock.patch('src.backend.relay.relay_program.RelayQueue') as queues:
            with self.assertRaisesRegex(ValueError, 'requires local testing and a valid port'):
                RelayProgram.create(launch)
            launch.local_test = True
            for port in (0, 65536):
                with self.subTest(port=port), self.assertRaisesRegex(
                        ValueError, 'requires local testing and a valid port'):
                    launch.e2e_test_port_number = port
                    RelayProgram.create(launch)
        queues.assert_not_called()

    def test_create_builds_runtime_and_every_named_worker(self) -> None:
        """Wire the shared queues, gateway, keys, ports, and launch flags exactly once."""
        launch = mock.Mock()
        launch.test_run   = True
        launch.local_test = False
        launch.e2e_test_port_number = None
        launch.program_id = 'NC'

        queues                   = mock.Mock()
        gateway                  = mock.Mock()

        created_processes: list[mock.Mock] = []

        def process_factory(**kwargs: Any) -> mock.Mock:
            """Retain each constructed process and its launch arguments."""
            process = mock.Mock()
            process.kwargs = kwargs
            created_processes.append(process)
            return process

        with mock.patch('src.backend.relay.relay_program.RelayQueue',                   return_value=queues), \
             mock.patch('src.backend.relay.relay_program.Gateway',                      return_value=gateway) as gateway_type, \
             mock.patch('src.backend.relay.relay_program.Process',                      side_effect=process_factory), \
             mock.patch('src.backend.relay.relay_program.RelaySettings',                return_value='settings') as settings_type, \
             mock.patch.object(RelayProgram, '_stdin_fd',                               return_value=9):
            relay = RelayProgram.create(launch)

        self.assertIs(relay.queues, queues)
        self.assertIs(relay.gateway, gateway)
        self.assertEqual(relay.relay_settings, 'settings')
        gateway_type.assert_called_once_with(launch)
        settings_type.assert_called_once_with(program_id='NC')
        self.assertEqual([item.kwargs['name'] for item in created_processes],
                         ['gateway_reader', 'gateway_dispatcher', 'dst_outgoing', 'client_scheduler',
                          'traffic_masking_void', 'group_msg_manager', 'contact_request_manager',
                          'server_proxy', 'onion_service', 'address_diff_checker',
                          'pub_key_diff_checker'])
        self.assertEqual(created_processes[8].kwargs['args'],
                         (queues, True))

    def test_create_uses_generic_reader_without_serial_input(self) -> None:
        """Use the generic gateway reader during a test run without serial input."""
        launch = mock.Mock(local_test_input=None, local_test=False, qubes=False,
                           test_run=True, e2e_test_port_number=None)
        with mock.patch('src.backend.relay.relay_program.RelayQueue'), \
             mock.patch('src.backend.relay.relay_program.Gateway'), \
             mock.patch('src.backend.relay.relay_program.Process') as process, \
             mock.patch('src.backend.relay.relay_program.RelaySettings'), \
             mock.patch('src.backend.relay.relay_program.process_gateway_reader') as reader, \
             mock.patch.object(RelayProgram, '_stdin_fd', return_value=9):
            relay = RelayProgram.create(launch)

        self.assertEqual(process.call_args_list[0].kwargs,
                         {'name': 'gateway_reader', 'target': reader, 'args': (relay.queues, relay.gateway)})

    def test_start_and_stop_only_touch_processes_in_applicable_states(self) -> None:
        """Start unstarted workers, terminate live workers, and join only started workers."""
        unstarted = mock.Mock(pid=None, name='new')
        live      = mock.Mock(pid=10, name='live')
        live.is_alive.return_value = True

        stopped = mock.Mock(pid=11, name='stopped')
        stopped.is_alive.return_value = False

        relay = program(processes=[unstarted, live, stopped])
        relay.start_processes()
        relay.stop_processes()

        unstarted.start  .assert_called_once_with()
        live.start       .assert_not_called()
        stopped.start    .assert_not_called()
        live.terminate   .assert_called_once_with()
        stopped.terminate.assert_not_called()
        unstarted.join   .assert_not_called()
        live.join        .assert_called_once_with(timeout=1.0)
        stopped.join     .assert_called_once_with(timeout=1.0)

    def test_health_check_accepts_running_workers(self) -> None:
        """Check every required worker when all workers are running."""
        first  = mock.Mock()
        second = mock.Mock()

        first.is_alive.return_value  = True
        second.is_alive.return_value = True

        program(processes=[first, second]).check_processes()

        first.is_alive.assert_called_once_with()
        second.is_alive.assert_called_once_with()

    def test_health_check_reports_failed_worker_name_and_exit_code(self) -> None:
        """Identify the first failed worker and stop the health check immediately."""
        failed = mock.Mock()
        later  = mock.Mock()

        failed.name                  = 'onion_service'
        failed.exitcode              = 17
        failed.is_alive.return_value = False

        with self.assertRaisesRegex(
                RuntimeError, r'^Relay worker onion_service is not running \(exit code 17\)\.$'):
            program(processes=[failed, later]).check_processes()

        failed.is_alive.assert_called_once_with()
        later.is_alive.assert_not_called()

    def test_stdin_fd_uses_terminal_or_read_only_devnull_fallback(self) -> None:
        """Use the current terminal descriptor and recover when it is unavailable."""
        stdin = mock.Mock()
        stdin.fileno.return_value = 7
        with mock.patch('src.backend.relay.relay_program.sys.stdin', stdin):
            self.assertEqual(RelayProgram._stdin_fd(), 7)

        stdin.fileno.side_effect = OSError
        with mock.patch('src.backend.relay.relay_program.sys.stdin', stdin), \
             mock.patch('src.backend.relay.relay_program.os.open', return_value=8) as open_fd:
            self.assertEqual(RelayProgram._stdin_fd(), 8)

        open_fd.assert_called_once_with(os.devnull, os.O_RDONLY)
        stdin.fileno.side_effect = ValueError
        with mock.patch('src.backend.relay.relay_program.sys.stdin', stdin), \
             mock.patch('src.backend.relay.relay_program.os.open', return_value=9):
            self.assertEqual(RelayProgram._stdin_fd(), 9)


class TestRelayProgramEventDrains(unittest.TestCase):
    """Test conversion of worker queue tuples into immutable GUI entities."""

    def setUp(self) -> None:
        """Create a fresh Relay runtime."""
        self.relay = program()

    def test_log_partial_address_key_deletion_and_fingerprint_shapes(self) -> None:
        """Decode fixed queue formats with explicit profile fields."""
        self.relay.queues.relay_gui_log_messages        .put((NOW, 'log'))
        self.relay.queues.relay_gui_partial_tfc_addresses.put((NOW, 'partial', ''))
        self.relay.queues.relay_gui_partial_tfc_addresses.put((NOW, 'partial', PROFILE_ACCOUNT))
        empty_instruction = (NOW, ALICE_ACCOUNT, 'key', '', '')
        self.relay.queues.relay_gui_public_keys         .put(empty_instruction)
        self.relay.queues.relay_gui_public_keys         .put((NOW, ALICE_ACCOUNT, 'key', 'instruction', ''))
        self.relay.queues.relay_gui_public_keys         .put((NOW, ALICE_ACCOUNT, 'key', 'instruction', PROFILE_ACCOUNT))
        self.relay.queues.relay_gui_deleted_public_keys .put((NOW, ALICE_ACCOUNT, ''))
        self.relay.queues.relay_gui_deleted_public_keys .put((NOW, ALICE_ACCOUNT, PROFILE_ACCOUNT))
        self.relay.queues.relay_gui_fingerprints        .put((NOW, b'user', b'contact'))

        self.assertEqual(self.relay.drain_log_events()[0].message, 'log')
        self.assertEqual([item.profile_address for item in self.relay.drain_partial_tfc_addresses()],
                         ['', PROFILE_ACCOUNT])

        public_keys = self.relay.drain_public_keys()
        self.assertEqual([(item.instruction, item.profile_address) for item in public_keys],
                         [('',            ''),
                          ('instruction', ''),
                          ('instruction', PROFILE_ACCOUNT)])
        self.assertEqual([item.profile_address for item in self.relay.drain_deleted_public_keys()],
                         ['', PROFILE_ACCOUNT])
        self.assertEqual(self.relay.drain_fingerprints()[0].contact_fingerprint, b'contact')

    def test_partial_key_group_refresh_and_contact_update_shapes(self) -> None:
        """Decode typed partial-key events and fixed profile-bearing tuples."""
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')
        for text, encoding in ((b'a', PublicKeyEncoding.BASE58),
                               (b'b', PublicKeyEncoding.BASE32),
                               (b'c', PublicKeyEncoding.BASE58)):
            datagram = DatagramRelayPartialMLKEM1024X448PublicKey(profile, contact, text, encoding, NOW)
            self.relay.queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(datagram, 0))
        self.relay.queues.relay_gui_group_events        .put((NOW, DatagramHeader.GROUP_JOIN, 'group', ALICE_ACCOUNT, ('a',), ''))
        self.relay.queues.relay_gui_group_events        .put((NOW, DatagramHeader.GROUP_JOIN, 'group', ALICE_ACCOUNT, ('a',), PROFILE_ACCOUNT))
        self.relay.queues.relay_gui_group_refresh_events.put((NOW, 'group', ALICE_ACCOUNT, ''))
        self.relay.queues.relay_gui_group_refresh_events.put((NOW, 'group', ALICE_ACCOUNT, PROFILE_ACCOUNT))
        self.relay.queues.relay_gui_contact_updates     .put((QueueSignal.RP_ADD_CONTACT_HEADER, ALICE_ACCOUNT, ''))
        self.relay.queues.relay_gui_contact_updates     .put((QueueSignal.RP_REMOVE_CONTACT_HEADER, ALICE_ACCOUNT, PROFILE_ACCOUNT))

        partial = self.relay.drain_partial_public_keys()
        self.assertEqual([(item.encoding, item.profile_address) for item in partial],
                         [(PublicKeyEncoding.BASE58, PROFILE_ACCOUNT),
                          (PublicKeyEncoding.BASE32, PROFILE_ACCOUNT),
                          (PublicKeyEncoding.BASE58, PROFILE_ACCOUNT)])
        group_events = self.relay.drain_group_events()
        self.assertEqual(len(group_events), 2)
        self.assertEqual([item.profile_address for item in group_events if isinstance(item, RelayGroupEvent)],
                         ['', PROFILE_ACCOUNT])
        self.assertEqual([item.profile_address for item in self.relay.drain_group_refresh_events()], ['', PROFILE_ACCOUNT])
        self.assertEqual([item.profile_address for item in self.relay.drain_contact_updates()],      ['', PROFILE_ACCOUNT])

    def test_contact_requests_cache_deduplicate_profile_owned_cards_and_requests(self) -> None:
        """Replay cached events then retain the newest profile/account identity."""
        old = RelayContactRequest(NOW, ALICE_ACCOUNT, profile_address=PROFILE_ACCOUNT)
        self.relay._cached_contact_request_replay = [old]
        self.relay.queues.relay_gui_contact_requests.put((NOW, PROFILE_ACCOUNT, ALICE_ACCOUNT, ''))
        self.relay.queues.relay_gui_contact_requests.put((NOW, PROFILE_ACCOUNT, ALICE_ACCOUNT, BOB_ACCOUNT))
        self.relay.queues.relay_gui_contact_requests.put((NOW, '', ALICE_ACCOUNT, BOB_ACCOUNT))
        self.relay.queues.relay_gui_contact_requests.put((NOW, '', BOB_ACCOUNT, ''))

        with mock.patch.object(RelayProgram, '_cache_contact_request', autospec=True) as cache:
            requests = self.relay.drain_contact_requests()

        self.assertEqual(cache.call_count, 4)
        self.assertEqual(self.relay._cached_contact_request_replay, [])
        self.assertEqual(len(requests), 3)
        profiled_card = next(item for item in requests
                             if item.profile_address == PROFILE_ACCOUNT and item.address == BOB_ACCOUNT)
        self.assertEqual(profiled_card.source_address, ALICE_ACCOUNT)

    def test_deduplication_moves_updated_identity_to_newest_position(self) -> None:
        """Keep one event per profile/account and preserve last-seen ordering."""
        first  = RelayContactRequest(NOW, ALICE_ACCOUNT,                  profile_address='one')
        other  = RelayContactRequest(NOW, BOB_ACCOUNT,                    profile_address='two')
        latest = RelayContactRequest(datetime(2026, 2, 4), ALICE_ACCOUNT, profile_address='one')

        self.assertEqual(RelayProgram._deduplicate_contact_requests((first, other, latest)),
                         [other, latest])

    def test_group_member_requests_preserve_profile_and_input_order(self) -> None:
        """Queue typed Receiver whois and one refresh request per selected contact."""
        with mock.patch('src.backend.relay.relay_program.datetime') as dt:
            dt.now.return_value = NOW
            self.relay.request_group_member_whois(ALICE_ACCOUNT, PROFILE_ACCOUNT)

        whois = self.relay.queues.from_gui_to_rxp_whois_group_members.get_nowait()
        self.assertEqual(whois.pub_key_contact.onion_address, ALICE_ACCOUNT)
        self.assertEqual(whois.profile_pub_key.onion_address, PROFILE_ACCOUNT)
        self.assertEqual(whois.ts, NOW)

        self.relay.request_group_member_refresh('group', (ALICE_ACCOUNT, BOB_ACCOUNT), PROFILE_ACCOUNT)
        self.assertEqual([self.relay.queues.from_gui_to_sch_group_member_refresh.get_nowait() for _ in range(2)],
                         [(ALICE_ACCOUNT, 'group', PROFILE_ACCOUNT),
                          (BOB_ACCOUNT, 'group', PROFILE_ACCOUNT)])

    def test_group_id_whois_preserves_explicit_profile_and_timestamp(self) -> None:
        """Queue lookups under their requested owner even when another profile is active."""
        group_id = GroupID(b'abcd')
        self.relay.active_profile_address = PROFILE_ACCOUNT

        for profile_name in ('Work', 'Family'):
            with self.subTest(profile=profile_name):
                profile = nick_to_profile_pub_key(profile_name)
                with mock.patch('src.backend.relay.relay_program.datetime') as dt:
                    dt.now.return_value = NOW
                    self.relay.request_group_id_whois(str(group_id), profile.onion_address)

                request = self.relay.queues.from_gui_to_rxp_whois_group_ids.get_nowait()
                self.assertIsInstance(request, DatagramWhoisGroupID)
                self.assertEqual(request.group_id, group_id)
                self.assertEqual(request.profile_pub_key, profile)
                self.assertEqual(request.ts, NOW)
                self.assertTrue(self.relay.queues.from_gui_to_rxp_whois_group_ids.empty())
                self.assertTrue(self.relay.queues.from_gui_to_rxp_whois_group_members.empty())

    def test_invalid_group_id_whois_does_not_queue_request(self) -> None:
        """Reject invalid group-ID input before queuing a Receiver lookup."""
        with self.assertRaises(ValueError):
            self.relay.request_group_id_whois('invalid-group-id', PROFILE_ACCOUNT)

        self.assertTrue(self.relay.queues.from_gui_to_rxp_whois_group_ids.empty())

    def test_group_deletion_uses_the_captured_profile_and_drains_its_acknowledgment(self) -> None:
        """Use the group row's owner even if the active profile changes."""
        self.relay.active_profile_address = PROFILE_ACCOUNT
        owner    = nick_to_profile_pub_key('Family')
        group_id = GroupID(b'abcd')

        self.relay.request_group_deletion(group_id.hr_value, owner.onion_address)
        deletion = self.relay.queues.from_any_to_gmm_group_structures.get_nowait()
        self.assertEqual(deletion, RelayGroupDeletion(owner, group_id))
        assert isinstance(deletion, RelayGroupDeletion)
        self.relay.queues.relay_gui_group_events.put(deletion)
        self.assertEqual(self.relay.drain_group_events(), [deletion])

    def test_simple_status_color_packet_and_history_drains(self) -> None:
        """Drain exact status-like values and preserve packet event identity."""
        packet_event = PacketTrackingEvent(PacketDirection.RELAY_FROM_SOURCE, PacketStatus.RECEIVED, NOW)
        self.relay.queues.relay_gui_status_messages.put((NOW, 'unrecognized'))
        self.relay.queues.relay_gui_accent_colors.put(cast(str, cast(object, 123)))
        self.relay.queues.packet_tracking_events.put(packet_event)

        self.assertEqual(self.relay.drain_status_messages()[0].message, 'unrecognized')
        self.assertEqual(self.relay.drain_accent_colors(), ['123'])
        self.assertEqual(self.relay.drain_packet_tracking_events(), [packet_event])
        self.relay.buffer_key = BufferKey(nick_to_key('tracking-buffer'))
        self.relay.queues.packet_tracking_events.put(packet_event)
        with mock.patch('src.backend.relay.relay_program.persist_packet_tracking_event') as persist:
            self.assertEqual(self.relay.drain_packet_tracking_events(), [packet_event])
            self.assertEqual(self.relay.drain_packet_tracking_events(), [])
        persist.assert_called_once_with(self.relay.launch_arguments.program_id, packet_event,
                                        buffer_key=self.relay.buffer_key)
        with mock.patch('src.backend.relay.relay_program.clear_packet_history') as clear_history:
            self.assertFalse(self.relay.drain_packet_tracking_history_clear())
            clear_history.assert_not_called()
            self.relay.queues.packet_tracking_history_clear.put(True)
            self.assertTrue(self.relay.drain_packet_tracking_history_clear())
            clear_history.assert_called_once_with(self.relay.launch_arguments.program_id)


class TestRelayProgramCachedState(unittest.TestCase):
    """Test contact-request and pending-key state restoration."""

    def setUp(self) -> None:
        """Create typed profile keys and a fresh runtime."""
        self.relay      = program()
        self.profile    = nick_to_profile_pub_key('Work')
        self.buffer_key = BufferKey(nick_to_key('buffer'))

    def test_buffer_key_map_prunes_removed_profiles_and_restores_received_keys(self) -> None:
        """Keep runtime settings, prune caches, and expose only received pending keys."""
        removed_profile = nick_to_profile_pub_key('Removed').onion_address
        self.relay._contact_request_caches = {removed_profile: mock.Mock(), PROFILE_ACCOUNT: mock.Mock()}
        self.relay._contact_request_cache_replayed_profiles = {removed_profile, PROFILE_ACCOUNT}
        self.relay._cached_contact_request_replay = [RelayContactRequest(NOW, ALICE_ACCOUNT,
                                                                         profile_address=removed_profile)]
        self.relay._deferred_contact_requests = {(removed_profile, ALICE_ACCOUNT): RelayContactRequest(NOW, ALICE_ACCOUNT, profile_address=removed_profile)}
        received = mock.Mock(spec=PendingKey)
        received.record_state = PendingKeyState.RECEIVED_PUBLIC_KEY
        received.address = ALICE_ACCOUNT

        ignored = mock.Mock(spec=PendingKey)
        ignored.record_state = next(state for state in PendingKeyState
                                    if state is not PendingKeyState.RECEIVED_PUBLIC_KEY)

        pending_keys = mock.Mock()
        pending_keys.get_list_of_pending_keys.return_value = [ignored, received]
        self.relay.queues.relay_gui_buffer_key.put(self.buffer_key)
        self.relay.queues.relay_gui_profile_buffer_keys.put({self.profile: self.buffer_key})

        with mock.patch.object(RelayProgram, '_load_contact_request_cache', autospec=True) as load_cache, \
             mock.patch.object(RelayProgram, '_load_migration_request_cache', autospec=True), \
             mock.patch.object(RelayProgram, '_load_migration_response_cache', autospec=True), \
             mock.patch('src.backend.relay.relay_program.PendingKeys',   return_value=pending_keys) as pending_type, \
             mock.patch.object(RelayProgram, '_pending_public_key_text', return_value='encoded'):
            restored = self.relay.drain_buffer_key()

        settings = cast(mock.Mock, cast(object, self.relay.relay_settings))
        self.assertEqual(settings.mock_calls, [])
        self.assertIs(self.relay.buffer_key, self.buffer_key)
        load_cache.assert_called_once_with(self.relay, self.buffer_key, self.profile)
        pending_type.assert_called_once_with(self.buffer_key, 'NC', profile_pub_key=self.profile)

        self.assertEqual(self.relay.profile_pending_keys, {self.profile.onion_address: pending_keys})
        self.assertEqual([(item.address, item.public_key, item.profile_address) for item in restored],
                         [(ALICE_ACCOUNT, 'encoded', self.profile.onion_address)])
        self.assertEqual(set(self.relay._contact_request_caches), {self.profile.onion_address})
        self.assertEqual(self.relay._cached_contact_request_replay, [])
        self.assertEqual(self.relay._deferred_contact_requests, {})

    def test_buffer_key_restore_tolerates_pending_database_failures(self) -> None:
        """Continue restoring other profile state after pending-key persistence failures."""
        second_profile = nick_to_profile_pub_key('Second')
        second_key     = BufferKey(nick_to_key('second-buffer'))

        self.relay._relay_settings_received = True
        self.relay.queues.relay_gui_profile_buffer_keys.put({self.profile: self.buffer_key,
                                                             second_profile: second_key})

        with mock.patch.object(RelayProgram, '_load_contact_request_cache', autospec=True) as load_cache, \
             mock.patch.object(RelayProgram, '_load_migration_request_cache', autospec=True), \
             mock.patch.object(RelayProgram, '_load_migration_response_cache', autospec=True), \
             mock.patch('src.backend.relay.relay_program.PendingKeys',
                        side_effect=[ValueError('bad'), mock.Mock(get_list_of_pending_keys=lambda: [])]):
            self.assertEqual(self.relay.drain_buffer_key(), [])

        self.assertEqual(load_cache.call_count, 2)
        self.assertEqual(list(self.relay.profile_pending_keys), [second_profile.onion_address])

    def test_empty_buffer_key_map_clears_profile_bound_state(self) -> None:
        """Clear all cached profile objects without attaching an empty key map."""
        self.relay.profile_pending_keys = {'old': mock.Mock()}
        self.relay.queues.relay_gui_profile_buffer_keys.put({})

        self.assertEqual(self.relay.drain_buffer_key(), [])

        cast(mock.Mock, cast(object, self.relay.relay_settings)).attach_profile_buffer_keys.assert_not_called()
        self.assertEqual(self.relay.profile_pending_keys, {})

    def test_cache_load_flushes_deferred_requests_once_and_replays_database_once(self) -> None:
        """Persist deferred requests and avoid duplicate GUI replay on repeated key maps."""
        deferred = RelayContactRequest(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, self.profile.onion_address)
        other    = RelayContactRequest(NOW, BOB_ACCOUNT, profile_address='other')

        self.relay._deferred_contact_requests = {
            (self.profile.onion_address, ALICE_ACCOUNT): deferred,
            ('other', BOB_ACCOUNT): other}

        cache = mock.Mock()
        cache.get_list_of_contact_requests.return_value = [(NOW, BOB_ACCOUNT, '')]
        with mock.patch('src.backend.relay.relay_program.RelayContactRequests', return_value=cache):
            self.relay._load_contact_request_cache(self.buffer_key, self.profile)
            self.relay._load_contact_request_cache(self.buffer_key, self.profile)

        cache.add_contact_request.assert_called_once_with(NOW, ALICE_ACCOUNT, BOB_ACCOUNT)
        self.assertNotIn((self.profile.onion_address, ALICE_ACCOUNT), self.relay._deferred_contact_requests)
        self.assertIn(('other', BOB_ACCOUNT), self.relay._deferred_contact_requests)
        self.assertEqual(self.relay._cached_contact_request_replay,
                         [RelayContactRequest(NOW, BOB_ACCOUNT, '', self.profile.onion_address)])

    def test_cache_load_tolerates_constructor_and_deferred_write_failures(self) -> None:
        """Reset failed cache state and retain deferred requests that could not persist."""
        address = self.profile.onion_address

        self.relay._contact_request_caches[address] = mock.Mock()
        self.relay._contact_request_cache_replayed_profiles.add(address)

        with mock.patch('src.backend.relay.relay_program.RelayContactRequests', side_effect=ValueError):
            self.relay._load_contact_request_cache(self.buffer_key, self.profile)

        self.assertNotIn(address, self.relay._contact_request_caches)
        self.assertNotIn(address, self.relay._contact_request_cache_replayed_profiles)

        deferred = RelayContactRequest(NOW, ALICE_ACCOUNT, profile_address=address)
        self.relay._deferred_contact_requests[(address, ALICE_ACCOUNT)] = deferred

        cache = mock.Mock()
        cache.add_contact_request.side_effect = OSError
        cache.get_list_of_contact_requests.return_value = []

        with mock.patch('src.backend.relay.relay_program.RelayContactRequests', return_value=cache):
            self.relay._load_contact_request_cache(self.buffer_key, self.profile)
        self.assertIn((address, ALICE_ACCOUNT), self.relay._deferred_contact_requests)

    def test_live_request_is_deferred_without_cache_or_persisted_with_cache(self) -> None:
        """Hold requests until a key exists and tolerate a failed encrypted-cache write."""
        request = RelayContactRequest(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, PROFILE_ACCOUNT)
        self.relay._cache_contact_request(request)
        self.assertEqual(self.relay._deferred_contact_requests[(PROFILE_ACCOUNT, ALICE_ACCOUNT)], request)

        cache = mock.Mock()
        self.relay._contact_request_caches[PROFILE_ACCOUNT] = cache
        self.relay._cache_contact_request(request)
        cache.add_contact_request.assert_called_once_with(NOW, ALICE_ACCOUNT, BOB_ACCOUNT)
        cache.add_contact_request.side_effect = ValueError
        self.relay._cache_contact_request(request)

    def test_remove_cached_request_updates_memory_and_handles_cache_outcomes(self) -> None:
        """Dismiss matching replay/deferred state before attempting durable removal."""
        request = RelayContactRequest(NOW, ALICE_ACCOUNT, profile_address=PROFILE_ACCOUNT)
        self.relay._cached_contact_request_replay = [request]
        self.relay._deferred_contact_requests[(PROFILE_ACCOUNT, ALICE_ACCOUNT)] = request
        self.relay.remove_cached_contact_request(ALICE_ACCOUNT, PROFILE_ACCOUNT)

        self.assertEqual(self.relay._cached_contact_request_replay, [])
        self.assertEqual(self.relay._deferred_contact_requests, {})

        cache = mock.Mock()
        self.relay._contact_request_caches[PROFILE_ACCOUNT] = cache
        self.relay.remove_cached_contact_request(ALICE_ACCOUNT, PROFILE_ACCOUNT)

        cache.remove_contact_request.assert_called_once_with(ALICE_ACCOUNT)
        cache.remove_contact_request.side_effect = ValueError
        self.relay.remove_cached_contact_request(ALICE_ACCOUNT, PROFILE_ACCOUNT)

    def test_encrypted_contact_requests_survive_restart_and_persistent_removal(self) -> None:
        """Persist ordinary and shared-contact requests without exposing their accounts."""
        profile      = nick_to_profile_pub_key('Persistent')
        buffer_key   = BufferKey(nick_to_key('persistent-buffer'))
        ordinary     = nick_to_contact_pub_key('Ordinary').onion_address
        sender       = nick_to_contact_pub_key('Sender').onion_address
        shared       = nick_to_contact_pub_key('Shared').onion_address
        shared_time  = NOW + timedelta(seconds=1)

        def persistent_program() -> RelayProgram:
            """Create a runtime backed by production encrypted cache classes."""
            launch = LaunchArgumentsRelay(BoolLocalTest(False),
                                          BoolDataDiodeSockets(False),
                                          BoolQubes(False),
                                          BoolTestRun(True))
            gateway = mock.Mock()
            gateway.settings.program_id = ProgramID.RP
            return RelayProgram(launch, relay_queues(), gateway, [], RelaySettings())

        def load_profile_cache(relay: RelayProgram) -> None:
            """Attach the profile key that opens its encrypted request cache."""
            relay.queues.relay_gui_profile_buffer_keys.put({profile: buffer_key})
            relay.drain_buffer_key()

        with TemporaryDirectory() as directory, \
             mock.patch('src.database.database.get_working_dir', return_value=directory):
            first = persistent_program()
            load_profile_cache(first)
            first.queues.relay_gui_contact_requests.put((NOW,         profile.onion_address, ordinary, ''))
            first.queues.relay_gui_contact_requests.put((shared_time, profile.onion_address, sender,   shared))

            received = first.drain_contact_requests()
            self.assertEqual([(item.address, item.source_address) for item in received],
                             [(ordinary, ''), (shared, sender)])

            cache_paths = list((Path(directory) / 'user_data').glob(f'{ProgramID.RP}_relay_contact_requests_*'))
            self.assertEqual(len(cache_paths), 1)
            ciphertext = cache_paths[0].read_bytes()
            self.assertNotIn(ordinary.encode(), ciphertext)
            self.assertNotIn(shared.encode(),   ciphertext)

            restarted = persistent_program()
            load_profile_cache(restarted)
            restored = restarted.drain_contact_requests()
            self.assertEqual([(item.timestamp, item.address, item.source_address) for item in restored],
                             [(NOW, ordinary, ''), (shared_time, shared, sender)])

            restarted.remove_cached_contact_request(ordinary, profile.onion_address)
            restarted_again = persistent_program()
            load_profile_cache(restarted_again)
            self.assertEqual([(item.address, item.source_address)
                              for item in restarted_again.drain_contact_requests()],
                             [(shared, sender)])


class TestRelayProgramMigration(unittest.TestCase):
    """Test migration persistence, confirmation ownership, and session-only hiding."""

    def setUp(self) -> None:
        """Create distinct migration identities and isolate encrypted caches on disk."""
        self.relay       = program()
        self.profile     = nick_to_profile_pub_key('Work')
        self.destination = nick_to_profile_pub_key('Home')
        self.contact     = nick_to_contact_pub_key('Alice')
        self.code        = ConfirmationCodeMigration.from_hex('0ab')
        self.buffer_key  = BufferKey(nick_to_key('migration-buffer'))
        self.identity    = self.profile.onion_address, self.contact.onion_address
        self.request     = RelayMigrationRequest(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, PROFILE_ACCOUNT)
        self.response    = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address, PROFILE_ACCOUNT)

        record = MigrationRequestRecord(self.profile, self.destination, (self.contact,))
        self.sent = DatagramMigrationRequest(record, self.contact, confirmation_code=self.code)

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        working_dir = mock.patch('src.database.database.get_working_dir', return_value=directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)
        self.relay.launch_arguments = LaunchArgumentsRelay(BoolLocalTest(False), BoolDataDiodeSockets(False),
                                                            BoolQubes(False), BoolTestRun(True))

    def test_request_drain_deduplicates_by_profile_and_does_not_cache_delivery_retries(self) -> None:
        """Keep the newest live notice and isolate identical contacts in other profiles."""
        stale = RelayMigrationRequest(NOW - timedelta(seconds=1), ALICE_ACCOUNT, BOB_ACCOUNT, PROFILE_ACCOUNT)
        other = RelayMigrationRequest(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, self.destination.onion_address)
        retry = RelayMigrationRequest(NOW, BOB_ACCOUNT, BOB_ACCOUNT, PROFILE_ACCOUNT, ConfirmationCode.from_hex('ab'))
        cache = mock.Mock(spec=RelayMigrationRequests)
        self.relay._migration_request_caches[PROFILE_ACCOUNT] = cache
        self.relay._cached_migration_requests = [stale, other]
        self.relay.queues.relay_gui_migration_requests.put(self.request)
        self.relay.queues.relay_gui_migration_requests.put(retry)

        self.assertEqual(self.relay.drain_migration_requests(), [self.request, other, retry])
        cache.add_migration_request.assert_called_once_with(NOW, ALICE_ACCOUNT, BOB_ACCOUNT)
        self.assertEqual(self.relay.drain_migration_requests(), [])
        self.assertEqual(self.relay._deferred_migration_requests, {})

    def test_request_cache_restores_once_and_flushes_only_its_profiles_deferred_notices(self) -> None:
        """Persist a deferred notice while leaving another profile's pending notice alone."""
        other = RelayMigrationRequest(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, self.destination.onion_address)
        self.relay._cache_migration_request(self.request)
        self.relay._cache_migration_request(other)

        self.relay._load_migration_request_cache(self.buffer_key, self.profile)
        self.relay._load_migration_request_cache(self.buffer_key, self.profile)

        self.assertEqual(self.relay._cached_migration_requests, [self.request])
        self.assertEqual(self.relay._deferred_migration_requests,
                         {(self.destination.onion_address, ALICE_ACCOUNT): other})
        self.assertEqual(self.relay.drain_migration_requests(), [self.request])
        self.assertEqual(self.relay.drain_migration_requests(), [])

    def test_request_cache_load_and_write_failures_remain_retryable(self) -> None:
        """Log failed storage, drop failed cache handles, and retain the pending notice."""
        cache = mock.Mock(spec=RelayMigrationRequests)
        cache.add_migration_request.side_effect = OSError('write failed')
        self.relay._migration_request_caches[PROFILE_ACCOUNT] = cache
        self.relay._cache_migration_request(self.request)
        self.assertEqual(self.relay._deferred_migration_requests, {self.identity: self.request})
        self.assertEqual(self.relay.drain_log_events()[0].message, 'Could not save migration request: write failed')

        with mock.patch('src.backend.relay.relay_program.RelayMigrationRequests', side_effect=ValueError('load failed')):
            self.relay._load_migration_request_cache(self.buffer_key, self.profile)
        self.assertNotIn(PROFILE_ACCOUNT, self.relay._migration_request_caches)
        self.assertEqual(self.relay.drain_log_events()[0].message, 'Could not load migration requests: load failed')

        self.relay._load_migration_request_cache(self.buffer_key, self.profile)
        self.assertEqual(self.relay.drain_migration_requests(), [self.request])
        self.assertEqual(self.relay._deferred_migration_requests, {})

    def test_request_removal_requires_persistence_before_removing_profile_scoped_memory(self) -> None:
        """Keep a failed dismissal recoverable and leave other profiles' replay untouched."""
        other = RelayMigrationRequest(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, self.destination.onion_address)
        self.relay._cached_migration_requests = [self.request, other]
        self.relay._deferred_migration_requests = {self.identity: self.request}
        with self.assertRaisesRegex(ValidationError, 'cache is not available yet'):
            self.relay.remove_cached_migration_request(ALICE_ACCOUNT, PROFILE_ACCOUNT)

        cache = mock.Mock(spec=RelayMigrationRequests)
        cache.remove_migration_request.side_effect = OSError('remove failed')
        self.relay._migration_request_caches[PROFILE_ACCOUNT] = cache
        with self.assertRaisesRegex(OSError, 'remove failed'):
            self.relay.remove_cached_migration_request(ALICE_ACCOUNT, PROFILE_ACCOUNT)
        self.assertEqual(self.relay._cached_migration_requests, [self.request, other])
        self.assertEqual(self.relay._deferred_migration_requests, {self.identity: self.request})

        cache.remove_migration_request.side_effect = None
        self.relay.remove_cached_migration_request(ALICE_ACCOUNT, PROFILE_ACCOUNT)
        self.assertEqual(self.relay._cached_migration_requests, [other])
        self.assertEqual(self.relay._deferred_migration_requests, {})
        self.assertEqual(cache.remove_migration_request.call_args_list,
                         [mock.call(ALICE_ACCOUNT), mock.call(ALICE_ACCOUNT)])

    def test_migration_closures_and_partial_address_drains_preserve_exact_scope(self) -> None:
        """Expose closure datagrams and account input without changing their identities."""
        request  = DatagramCloseMigrationRequest(self.profile, self.contact, NOW)
        response = DatagramCloseMigrationResponse(self.profile, self.contact, NOW)
        self.relay.queues.relay_gui_close_migration_requests.put(request)
        self.relay.queues.relay_gui_close_migration_responses.put(response)
        self.relay.queues.relay_gui_partial_address_changes.put((NOW, 'abc234', PROFILE_ACCOUNT))

        self.assertEqual(self.relay.drain_migration_request_closures(), [request])
        self.assertEqual(self.relay.drain_migration_response_closures(), [response])
        self.assertEqual(self.relay.drain_partial_address_changes(), [RelayPartialTFCAddress(NOW, 'abc234', PROFILE_ACCOUNT)])
        self.assertEqual(self.relay.drain_migration_request_closures(), [])
        self.assertEqual(self.relay.drain_migration_response_closures(), [])
        self.assertEqual(self.relay.drain_partial_address_changes(), [])

    def test_response_received_before_local_code_is_refreshed_once_when_code_arrives(self) -> None:
        """Retain a public reply until its local confirmation arrives over IPC."""
        self.relay.queues.relay_gui_migration_responses.put(self.response)
        self.assertEqual(self.relay.drain_migration_responses(), [self.response])

        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        confirmed = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address, PROFILE_ACCOUNT, self.code)
        self.assertEqual(self.relay.drain_migration_responses(), [confirmed])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: confirmed})
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.assertEqual(self.relay.drain_migration_responses(), [])

    def test_destination_delivered_response_matches_original_profile_and_local_code(self) -> None:
        """Present a destination-delivered reply on its original source profile's migration."""
        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, '', True),
                               RelayProfile(self.destination.onion_address, '', True))
        response = replace(self.response, profile_address=self.destination.onion_address, source_address=PROFILE_ACCOUNT)
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.relay.queues.relay_gui_migration_responses.put(response)

        expected = replace(response, profile_address=PROFILE_ACCOUNT, confirmation_code=self.code)
        self.assertEqual(self.relay.drain_migration_responses(), [expected])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: expected})
        self.assertEqual(self.relay._deferred_migration_responses, {self.identity: expected})
        self.assertEqual(self.relay.drain_migration_responses(), [])

    def test_destination_response_waits_for_local_request_before_reattribution(self) -> None:
        """Retain an early reply without displaying or caching it until its local request arrives."""
        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, '', True),)
        response = replace(self.response, profile_address=self.destination.onion_address, source_address=PROFILE_ACCOUNT)
        self.relay.queues.relay_gui_migration_responses.put(response)

        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: response})
        self.assertEqual(self.relay._deferred_migration_responses, {})
        self.assertEqual(self.relay.drain_migration_responses(), [])

        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        expected = replace(response, profile_address=PROFILE_ACCOUNT, confirmation_code=self.code)
        self.assertEqual(self.relay.drain_migration_responses(), [expected])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: expected})
        self.assertEqual(self.relay.drain_migration_responses(), [])

    def test_destination_response_with_unknown_source_is_discarded(self) -> None:
        """Reject source attribution to a profile absent from the local catalog."""
        self.relay.profiles = (RelayProfile(self.destination.onion_address, '', True),)
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.relay.queues.relay_gui_migration_responses.put(
            replace(self.response, profile_address=self.destination.onion_address, source_address=PROFILE_ACCOUNT))

        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._received_migration_responses, {})
        self.assertEqual(self.relay._deferred_migration_responses, {})

    def test_destination_response_waits_for_profile_catalog_before_unknown_source_is_discarded(self) -> None:
        """Defer the reply until its receiving profile arrives and confirms the source is absent."""
        destination = self.destination.onion_address
        response    = replace(self.response, profile_address=destination, source_address=PROFILE_ACCOUNT)
        self.relay.queues.relay_gui_migration_responses.put(response)

        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: response})
        self.assertEqual(self.relay._deferred_migration_responses, {})

        self.relay.profiles = (RelayProfile(destination, '', True),)
        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._received_migration_responses, {})
        self.assertEqual(self.relay._deferred_migration_responses, {})

    def test_destination_mismatch_discards_deferred_and_new_responses(self) -> None:
        """Reject mismatched destinations and receiving profiles before attaching a local code."""
        responses = (replace(self.response, new_address=BOB_ACCOUNT,
                             profile_address=self.destination.onion_address, source_address=PROFILE_ACCOUNT),
                     replace(self.response, profile_address=BOB_ACCOUNT, source_address=PROFILE_ACCOUNT))
        for response in responses:
            with self.subTest(response=response):
                relay = program()
                relay.profiles = (RelayProfile(PROFILE_ACCOUNT, '', True),)
                relay.queues.relay_gui_migration_responses.put(response)
                self.assertEqual(relay.drain_migration_responses(), [])
                self.assertEqual(relay._received_migration_responses, {self.identity: response})

                relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
                self.assertEqual(relay.drain_migration_responses(), [])
                self.assertEqual(relay._received_migration_responses, {})

                relay.queues.relay_gui_migration_responses.put(response)
                self.assertEqual(relay.drain_migration_responses(), [])
                self.assertEqual(relay._received_migration_responses, {})
                self.assertEqual(relay._deferred_migration_responses, {})

    def test_local_code_only_attaches_to_matching_profile_contact_and_destination(self) -> None:
        """Keep other profiles, contacts, and migration destinations free of this code."""
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.assertEqual(self.relay.drain_migration_responses(), [])
        other_profile = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address,
                                               self.destination.onion_address)
        other_contact = RelayMigrationResponse(NOW, BOB_ACCOUNT, self.destination.onion_address, PROFILE_ACCOUNT)
        wrong_destination = RelayMigrationResponse(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, PROFILE_ACCOUNT, self.code)
        for response in (other_profile, other_contact, wrong_destination):
            self.relay.queues.relay_gui_migration_responses.put(response)

        responses = self.relay.drain_migration_responses()
        self.assertEqual(responses[:2], [other_profile, other_contact])
        self.assertEqual(responses[2], RelayMigrationResponse(NOW, ALICE_ACCOUNT, BOB_ACCOUNT, PROFILE_ACCOUNT))

    def test_hidden_response_code_stays_in_memory_and_on_disk_and_returns_after_restart(self) -> None:
        """Hide only the session projection and restore the same response code on restart."""
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.relay.queues.relay_gui_migration_responses.put(self.response)
        confirmed = self.relay.drain_migration_responses()[0]
        self.assertEqual(confirmed.confirmation_code, self.code)
        self.relay.queues.relay_gui_hide_migration_ccodes.put(DatagramHideMigrationCCode(self.profile, self.contact, NOW))

        self.assertEqual(self.relay.drain_migration_responses(), [self.response])
        self.assertEqual(self.relay._received_migration_responses[self.identity], confirmed)
        self.assertEqual(self.relay._migration_response_caches[PROFILE_ACCOUNT].get_list_of_migration_responses(), [confirmed])

        restarted = program()
        restarted.launch_arguments = self.relay.launch_arguments
        restarted._load_migration_response_cache(self.buffer_key, self.profile)
        self.assertEqual(restarted.drain_migration_responses(), [confirmed])
        self.assertEqual(restarted.drain_migration_responses(), [])

    def test_hide_before_response_arrives_affects_only_that_profile(self) -> None:
        """Remember an early hide command and leave another profile's code visible."""
        self.relay.queues.relay_gui_hide_migration_ccodes.put(DatagramHideMigrationCCode(self.profile, self.contact))
        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        other = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address,
                                        self.destination.onion_address, self.code)
        self.relay.queues.relay_gui_migration_responses.put(self.response)
        self.relay.queues.relay_gui_migration_responses.put(other)
        self.assertEqual(self.relay.drain_migration_responses(), [self.response, other])

    def test_code_received_before_restart_attaches_to_a_later_response(self) -> None:
        """Persist the local code even when the contact has not responded yet."""
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.assertEqual(self.relay.drain_migration_responses(), [])

        restarted = program()
        restarted.launch_arguments = self.relay.launch_arguments
        restarted._load_migration_response_cache(self.buffer_key, self.profile)
        restarted.queues.relay_gui_migration_responses.put(self.response)
        confirmed = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address, PROFILE_ACCOUNT, self.code)
        self.assertEqual(restarted.drain_migration_responses(), [confirmed])

    def test_migration_inbox_replays_after_failed_retirement_and_clears_after_restart(self) -> None:
        """Keep a delivery recoverable if inbox removal fails after saving the matched reply."""
        destination = self.destination.onion_address
        delivery    = replace(self.response, profile_address=destination, source_address=PROFILE_ACCOUNT)
        confirmed   = replace(self.response, confirmation_code=self.code, source_address=PROFILE_ACCOUNT)

        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, '', True), RelayProfile(destination, '', True))
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.relay._load_migration_response_cache(self.buffer_key, self.destination)

        inbox = self.relay._migration_response_caches[destination].inbox
        self.relay.queues.relay_gui_migration_responses.put(inbox.store(delivery))
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        with mock.patch.object(RelayMigrationInbox, 'discard', side_effect=OSError('inbox write failed')):
            self.assertEqual(self.relay.drain_migration_responses(), [confirmed])

        self.assertEqual(self.relay.drain_log_events()[0].message,
                         'Could not retire migration delivery: inbox write failed')
        self.assertEqual(inbox.responses(), [delivery])
        saved = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(saved.get_list_of_migration_responses(),
                         [replace(self.response, confirmation_code=self.code)])

        restarted = program()
        restarted.launch_arguments = self.relay.launch_arguments
        restarted.profiles = self.relay.profiles
        restarted._load_migration_response_cache(self.buffer_key, self.profile)
        restarted._load_migration_response_cache(self.buffer_key, self.destination)
        self.assertEqual(restarted.drain_migration_responses(), [confirmed])
        self.assertEqual(inbox.responses(), [])
        self.assertEqual(restarted.drain_migration_responses(), [])

    def test_migration_inbox_load_failure_still_restores_saved_responses(self) -> None:
        """Log an unreadable inbox while restoring responses already saved in the profile cache."""
        cache = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        cache.add_migration_response(self.response)
        with mock.patch.object(RelayMigrationInbox, 'responses', side_effect=OSError('inbox read failed')):
            self.relay._load_migration_response_cache(self.buffer_key, self.profile)

        self.assertEqual(self.relay.drain_log_events()[0].message, 'Could not load migration inbox: inbox read failed')
        self.assertEqual(self.relay.drain_migration_responses(), [self.response])

    def test_saved_dismissal_retires_waiting_and_redelivered_replies_from_the_inbox(self) -> None:
        """Apply the original profile's saved dismissal to replies on the destination."""
        destination = self.destination.onion_address
        delivery    = replace(self.response, profile_address=destination, source_address=PROFILE_ACCOUNT)
        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, '', True), RelayProfile(destination, '', True))
        self.relay._load_migration_response_cache(self.buffer_key, self.destination)
        inbox = self.relay._migration_response_caches[destination].inbox
        self.relay.queues.relay_gui_migration_responses.put(inbox.store(delivery))

        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: delivery})
        self.assertEqual(inbox.responses(), [delivery])

        cache = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        cache.add_migration_response(self.response)
        self.assertTrue(cache.remove_migration_response(ALICE_ACCOUNT))
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)

        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._received_migration_responses, {})
        self.assertEqual(inbox.responses(), [])

        self.relay.queues.relay_gui_migration_responses.put(inbox.store(delivery))
        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(inbox.responses(), [])

    def test_loading_a_saved_dismissal_drops_the_reply_deferred_before_the_key_arrived(self) -> None:
        """Prevent a deferred reply from being restored over its saved dismissal."""
        delivery = replace(self.response, source_address=PROFILE_ACCOUNT)
        self.relay.queues.relay_gui_migration_responses.put(delivery)
        self.assertEqual(self.relay.drain_migration_responses(), [delivery])
        self.assertEqual(self.relay._deferred_migration_responses, {self.identity: delivery})

        cache = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        cache.add_migration_response(self.response)
        self.assertTrue(cache.remove_migration_response(ALICE_ACCOUNT))
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)

        self.assertEqual(self.relay.drain_migration_responses(), [])
        self.assertEqual(self.relay._deferred_migration_responses, {})
        self.assertEqual(self.relay._received_migration_responses, {})
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [])
        self.assertTrue(restored.is_migration_response_dismissed(delivery))

    def test_response_cache_load_flushes_deferred_events_and_prefers_new_live_code(self) -> None:
        """Flush only this profile and keep a newer IPC code over the saved disk code."""
        cache = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        cache.add_confirmation_code(ALICE_ACCOUNT, self.destination.onion_address, ConfirmationCodeMigration.from_hex('0cd'))
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.relay.queues.relay_gui_migration_responses.put(self.response)
        self.relay.drain_migration_responses()
        other = RelayMigrationResponse(NOW, BOB_ACCOUNT, self.destination.onion_address, self.destination.onion_address)
        self.relay._cache_migration_response(other)

        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        confirmed = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address, PROFILE_ACCOUNT, self.code)
        self.assertEqual(self.relay.drain_migration_responses(), [confirmed])
        self.assertEqual(self.relay._deferred_migration_responses,
                         {(self.destination.onion_address, BOB_ACCOUNT): other})
        self.assertEqual(self.relay._migration_response_caches[PROFILE_ACCOUNT].get_confirmation_codes(),
                         [(ALICE_ACCOUNT, self.destination.onion_address, self.code)])

    def test_code_cache_skips_missing_code_and_logs_failed_storage(self) -> None:
        """Ignore a code-free request and retain local codes after a failed cache write."""
        cache = mock.Mock(spec=RelayMigrationResponses)
        self.relay._migration_response_caches[PROFILE_ACCOUNT] = cache
        request = DatagramMigrationRequest(self.sent.migration_request, self.contact)
        self.relay._cache_migration_confirmation_code(request)
        cache.add_confirmation_code.assert_not_called()

        cache.add_confirmation_code.side_effect = OSError('code write failed')
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.relay.drain_migration_responses()
        cache.add_confirmation_code.assert_called_once_with(ALICE_ACCOUNT, self.destination.onion_address, self.code)
        self.assertEqual(self.relay._migration_requests_sent[self.identity], self.sent)
        self.assertEqual(self.relay.drain_log_events()[0].message,
                         'Could not save migration confirmation code: code write failed')

    def test_response_cache_load_and_write_failures_preserve_live_reply_for_replay(self) -> None:
        """Keep deferred responses visible when a database load or retry write fails."""
        cache = mock.Mock(spec=RelayMigrationResponses)
        self.relay._migration_response_caches[PROFILE_ACCOUNT] = cache
        with mock.patch('src.backend.relay.relay_program.RelayMigrationResponses', side_effect=ValueError('load failed')):
            self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.assertNotIn(PROFILE_ACCOUNT, self.relay._migration_response_caches)
        self.assertEqual(self.relay.drain_log_events()[0].message, 'Could not load migration responses: load failed')

        self.relay._cache_migration_response(self.response)
        cache.get_confirmation_codes.return_value = []
        cache.get_list_of_migration_responses.return_value = []
        cache.inbox = mock.Mock()
        cache.inbox.responses.return_value = []
        cache.add_migration_response.side_effect = OSError('response write failed')
        with mock.patch('src.backend.relay.relay_program.RelayMigrationResponses', return_value=cache):
            self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.assertEqual(self.relay._cached_migration_responses, [self.response])
        self.assertEqual(self.relay._deferred_migration_responses, {self.identity: self.response})
        self.assertEqual(self.relay.drain_log_events()[0].message,
                         'Could not save migration response: response write failed')

        self.assertEqual(self.relay.drain_migration_responses(), [self.response])
        cache.add_migration_response.side_effect = None
        self.relay._cache_migration_response(self.response)
        self.assertEqual(self.relay._deferred_migration_responses, {})

    def test_response_removal_requires_persistence_before_clearing_retained_and_hidden_state(self) -> None:
        """Keep failed dismissals recoverable and remove only the confirmed profile's reply."""
        other = RelayMigrationResponse(NOW, ALICE_ACCOUNT, self.destination.onion_address,
                                        self.destination.onion_address)
        self.relay._cached_migration_responses = [self.response, other]
        self.relay._received_migration_responses = {self.identity: self.response}
        self.relay._deferred_migration_responses = {self.identity: self.response}
        self.relay._hidden_migration_ccodes = {self.identity}
        with self.assertRaisesRegex(ValidationError, 'cache is not available yet'):
            self.relay.remove_cached_migration_response(ALICE_ACCOUNT, PROFILE_ACCOUNT)

        cache = mock.Mock(spec=RelayMigrationResponses)
        cache.remove_migration_response.side_effect = OSError('remove failed')
        self.relay._migration_response_caches[PROFILE_ACCOUNT] = cache
        with self.assertRaisesRegex(OSError, 'remove failed'):
            self.relay.remove_cached_migration_response(ALICE_ACCOUNT, PROFILE_ACCOUNT)
        self.assertEqual(self.relay._cached_migration_responses, [self.response, other])
        self.assertEqual(self.relay._received_migration_responses, {self.identity: self.response})
        self.assertEqual(self.relay._deferred_migration_responses, {self.identity: self.response})
        self.assertEqual(self.relay._hidden_migration_ccodes, {self.identity})

        cache.remove_migration_response.side_effect = None
        self.relay.remove_cached_migration_response(ALICE_ACCOUNT, PROFILE_ACCOUNT)
        self.assertEqual(self.relay._cached_migration_responses, [other])
        self.assertEqual(self.relay._received_migration_responses, {})
        self.assertEqual(self.relay._deferred_migration_responses, {})
        self.assertEqual(self.relay._hidden_migration_ccodes, set())
        self.assertEqual(cache.remove_migration_response.call_args_list,
                         [mock.call(ALICE_ACCOUNT, completed=False), mock.call(ALICE_ACCOUNT, completed=False)])

    def test_dismissal_persists_a_peer_reply_deferred_after_a_write_failure(self) -> None:
        """Record the dismissal even when the peer reply was previously kept only in memory."""
        delivery = replace(self.response, source_address=PROFILE_ACCOUNT)
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.relay.queues.relay_gui_migration_responses.put(delivery)
        with mock.patch.object(RelayMigrationResponses, 'add_migration_response', side_effect=OSError('write failed')):
            self.assertEqual(self.relay.drain_migration_responses(), [delivery])
        self.assertEqual(self.relay._deferred_migration_responses, {self.identity: delivery})

        self.relay.remove_cached_migration_response(ALICE_ACCOUNT, PROFILE_ACCOUNT)

        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [])
        self.assertTrue(restored.is_migration_response_dismissed(delivery))
        self.assertEqual(self.relay._deferred_migration_responses, {})
        self.assertEqual(self.relay._received_migration_responses, {})

    def test_completed_migration_clears_saved_and_in_memory_confirmation_code(self) -> None:
        """Release the local code after confirmed completion so a repeated reply cannot display it."""
        self.relay._load_migration_response_cache(self.buffer_key, self.profile)
        self.relay.queues.relay_gui_migration_confirmation_codes.put(self.sent)
        self.relay.queues.relay_gui_migration_responses.put(self.response)
        self.assertEqual(self.relay.drain_migration_responses(), [replace(self.response, confirmation_code=self.code)])

        self.relay.remove_cached_migration_response(ALICE_ACCOUNT, PROFILE_ACCOUNT, completed=True)

        saved = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(saved.get_confirmation_codes(), [])
        self.assertEqual(saved.get_list_of_migration_responses(), [])
        self.relay.queues.relay_gui_migration_responses.put(self.response)
        self.assertEqual(self.relay.drain_migration_responses(), [self.response])


class TestRelayProgramClassifyFile(unittest.TestCase):
    """Test Source-authorized file prompts and their one-time responses."""

    def test_latest_prompt_supersedes_earlier_tokens(self) -> None:
        """Drain old prompts and retain the current token when no new prompt arrives."""
        relay = program()
        self.assertIsNone(relay.next_classify_prompt())
        self.assertIsNone(relay.classify_file_token)

        relay.queues.relay_gui_classify_tokens.put(b'A' * 32)
        relay.queues.relay_gui_classify_tokens.put(b'B' * 32)
        self.assertEqual(relay.next_classify_prompt(), b'B' * 32)
        self.assertTrue(relay.queues.relay_gui_classify_tokens.empty())
        self.assertIsNone(relay.next_classify_prompt())
        self.assertEqual(relay.classify_file_token, b'B' * 32)

    def test_stale_prompt_cannot_upload_or_cancel_the_current_prompt(self) -> None:
        """Ignore superseded selections without reading a file or consuming authorization."""
        relay = program()
        relay.classify_file_token = b'B' * 32
        with mock.patch('src.backend.relay.relay_program.read_classified_file') as read_file:
            relay.classify_file(b'A' * 32, Path('report.txt'))
            relay.classify_file(b'A' * 32, None)
        read_file.assert_not_called()
        self.assertTrue(relay.queues.classify_uploads.empty())
        self.assertEqual(relay.classify_file_token, b'B' * 32)

    def test_cancel_current_prompt_queues_one_timestamped_cancellation(self) -> None:
        """Cancel the current authorization once without allowing a duplicate response."""
        relay = program()
        relay.classify_file_token = b'T' * 32
        with mock.patch('src.backend.relay.relay_program.datetime') as clock:
            clock.now.return_value = NOW
            relay.classify_file(b'T' * 32, None)
        cancellation = relay.queues.classify_uploads.get_nowait()
        if not isinstance(cancellation, DatagramClassifyFileCancel):
            self.fail('Expected a cancellation for the current classify prompt.')
        self.assertEqual(cancellation.classify_file_token, b'T' * 32)
        self.assertEqual(cancellation.ts, NOW)
        self.assertIsNone(relay.classify_file_token)
        relay.classify_file(b'T' * 32, None)
        self.assertTrue(relay.queues.classify_uploads.empty())

    def test_selected_file_is_snapshotted_and_consumes_the_prompt(self) -> None:
        """Queue exact selected bytes and filename under the current authorization."""
        relay = program()
        relay.classify_file_token = b'T' * 32
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'report.txt'
            path.write_bytes(b'file contents\x00')
            relay.classify_file(b'T' * 32, path)
            path.write_bytes(b'changed after selection')
        self.assertEqual(relay.queues.classify_uploads.get_nowait(),
                         ClassifyFileUpload(b'T' * 32, 'report.txt', b'file contents\x00'))
        self.assertTrue(relay.queues.classify_uploads.empty())
        self.assertIsNone(relay.classify_file_token)

    def test_file_read_failure_preserves_the_prompt_for_retry(self) -> None:
        """Keep authorization available if the selected file cannot be read."""
        relay = program()
        relay.classify_file_token = b'T' * 32
        with mock.patch('src.backend.relay.relay_program.read_classified_file',
                        side_effect=OSError('read failed')):
            with self.assertRaisesRegex(OSError, 'read failed'):
                relay.classify_file(b'T' * 32, Path('report.txt'))
        self.assertEqual(relay.classify_file_token, b'T' * 32)
        self.assertTrue(relay.queues.classify_uploads.empty())


class TestRelayProgramProfilesAndCircuits(unittest.TestCase):
    """Test profile presentation, Tor state, and circuit snapshots."""

    def setUp(self) -> None:
        """Create a fresh Relay runtime."""
        self.relay = program()

    def test_address_profile_selection_and_status_updates(self) -> None:
        """Apply atomic catalogs, preserve known status, and select valid accounts."""
        self.relay.queues.relay_gui_profile_statuses.put((NOW, PROFILE_ACCOUNT, False, 'Waiting'))
        self.assertTrue(self.relay.drain_profile_statuses())
        self.relay.queues.relay_gui_profiles.put(((PROFILE_ACCOUNT, 'code', True),
                                                  (ALICE_ACCOUNT, 'other', True)))

        self.assertTrue(self.relay.drain_profiles())
        self.assertEqual(self.relay.active_profile_address, PROFILE_ACCOUNT)
        self.assertFalse(self.relay.profiles[0].online)
        self.assertFalse(self.relay.select_profile('unknown'))
        self.assertTrue(self.relay.select_profile(''))
        self.assertEqual(self.relay.address, '')

        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, 'code', False),
                               RelayProfile(ALICE_ACCOUNT, 'code', False))

        self.relay.active_profile_address = PROFILE_ACCOUNT
        self.relay.queues.relay_gui_profile_statuses.put((NOW, PROFILE_ACCOUNT, True, 'Online now'))
        self.relay.queues.relay_gui_profile_statuses.put((NOW, ALICE_ACCOUNT, True, 'Alice online'))

        self.assertTrue(self.relay.drain_profile_statuses())
        self.assertTrue(self.relay.profiles[0].online)
        self.assertTrue(self.relay.profiles[1].online)
        self.assertEqual(self.relay.tor_status, 'Online now')
        self.assertFalse(self.relay.drain_profiles())
        self.assertFalse(self.relay.drain_profile_statuses())

    def test_empty_catalog_and_address_confirmation_visibility(self) -> None:
        """Clear selection for an empty snapshot and gate singleton confirmation display."""
        self.relay.queues.relay_gui_profiles.put(())
        self.assertTrue(self.relay.drain_profiles())
        self.assertEqual(self.relay.active_profile_address, '')

        self.relay.queues.relay_gui_address.put((PROFILE_ACCOUNT, 'code'))
        self.assertTrue(self.relay.drain_address())
        self.assertEqual(self.relay.confirmation_code, '')
        self.relay.setup_confirmation_required = True
        self.relay.queues.relay_gui_address.put((PROFILE_ACCOUNT, 'code'))
        self.relay.drain_address()
        self.assertEqual(self.relay.confirmation_code, 'code')
        self.assertFalse(self.relay.drain_address())

    def test_setup_completion_waits_for_profile_catalog(self) -> None:
        """Retain an early setup marker and reveal its code once profiles arrive."""
        self.relay.queues.relay_gui_setup_completed.put(NOW)

        self.assertFalse(self.relay.drain_relay_setup_completed())
        self.assertFalse(self.relay.drain_relay_setup_completed())
        self.assertEqual(self.relay.queues.relay_gui_setup_completed.qsize(), 1)
        self.assertFalse(self.relay.setup_confirmation_required)
        self.assertEqual(self.relay.confirmation_code, '')

        self.relay.queues.relay_gui_profiles.put(((PROFILE_ACCOUNT, 'code', True),))
        self.assertTrue(self.relay.drain_profiles())
        self.assertEqual(self.relay.confirmation_code, '')
        self.relay.tor_status = 'Shared setup complete'

        self.assertTrue(self.relay.drain_relay_setup_completed())
        self.assertTrue(self.relay.setup_confirmation_required)
        self.assertEqual(self.relay.confirmation_code, 'code')
        self.assertEqual(self.relay.tor_status, 'Shared setup complete')
        self.assertTrue(self.relay.queues.relay_gui_setup_completed.empty())
        self.assertFalse(self.relay.drain_relay_setup_completed())

    def test_setup_completion_reveals_then_consumption_clears_all_codes(self) -> None:
        """Preserve shared Tor text while revealing codes, then clear every profile code."""
        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, 'code', True),)
        self.relay.active_profile_address = PROFILE_ACCOUNT
        self.relay.tor_status = 'Shared setup complete'
        self.relay.queues.relay_gui_setup_completed.put(NOW)
        self.assertTrue(self.relay.drain_relay_setup_completed())
        self.assertEqual(self.relay.confirmation_code, 'code')
        self.assertEqual(self.relay.tor_status, 'Shared setup complete')
        self.assertFalse(self.relay.drain_relay_setup_completed())

        self.relay.queues.relay_gui_confirmation_code_consumed.put(NOW)
        self.assertTrue(self.relay.drain_confirmation_code_consumed())
        self.assertFalse(self.relay.setup_confirmation_required)
        self.assertEqual(self.relay.profiles[0].confirmation_code, '')

        self.relay.queues.relay_gui_profiles.put(((PROFILE_ACCOUNT, 'new-code', True),
                                                  (ALICE_ACCOUNT,   'other',    True)))
        self.assertTrue(self.relay.drain_profiles())
        self.assertFalse(self.relay.setup_confirmation_required)
        self.assertEqual(self.relay.confirmation_code, '')
        self.assertFalse(self.relay.drain_confirmation_code_consumed())

    def test_tor_status_and_reconnect_clear_circuits_and_mark_every_profile(self) -> None:
        """Drain Tor text and reset all circuit state before reconnecting."""
        self.relay.queues.relay_gui_tor_status.put((NOW, 'Running'))
        self.assertEqual(self.relay.drain_tor_status()[0].message, 'Running')
        self.assertEqual(self.relay.tor_status, 'Running')
        self.relay.profiles = (RelayProfile(PROFILE_ACCOUNT, '', True),
                               RelayProfile(ALICE_ACCOUNT,  '', False))
        self.relay.contact_circuits[('a', 'b')] = mock.Mock()

        self.relay.reconnect_onion_service()

        self.assertEqual(self.relay.tor_status, 'Setup   0% - Restarting Tor...')
        self.assertEqual(self.relay.contact_circuits, {})
        self.assertEqual(set(self.relay.profile_tor_status), {PROFILE_ACCOUNT, ALICE_ACCOUNT})
        self.assertIs(self.relay.queues.close_onion_service_signal.get_nowait(), MonitorQueueSignal.RECONNECT)

    def test_circuit_drain_applies_contact_and_empty_snapshots(self) -> None:
        """Apply the newest per-contact circuit snapshot."""
        outgoing = RelayOnionCircuit(ALICE_ACCOUNT,   '1', 'HS_CLIENT_REND', ())
        incoming = RelayOnionCircuit(PROFILE_ACCOUNT, '2', 'HS_SERVICE_REND', ())
        contact  = RelayContactCircuits(PROFILE_ACCOUNT, ALICE_ACCOUNT, outgoing, incoming)

        self.relay.queues.relay_gui_onion_circuits.put((contact,))
        self.assertTrue(self.relay.drain_onion_circuits())
        self.assertEqual(self.relay.contact_circuits, {(PROFILE_ACCOUNT, ALICE_ACCOUNT): contact})

        self.relay.queues.relay_gui_onion_circuits.put((outgoing,))
        self.assertFalse(self.relay.drain_onion_circuits())
        self.assertEqual(self.relay.contact_circuits, {(PROFILE_ACCOUNT, ALICE_ACCOUNT): contact})

        self.relay.queues.relay_gui_onion_circuits.put(())
        self.assertTrue(self.relay.drain_onion_circuits())
        self.assertEqual(self.relay.contact_circuits, {})
        self.assertFalse(self.relay.drain_onion_circuits())


class TestRelayProgramSettingsAndFailures(unittest.TestCase):
    """Test runtime setting projection and worker health reporting."""

    def setUp(self) -> None:
        """Create a fresh Relay runtime."""
        self.relay = program()

    def test_every_recognized_status_message_updates_only_its_setting(self) -> None:
        """Parse established worker feedback including current-state wording."""
        messages = ['Resend tracking has been disabled.',
                    'Contact requests have been enabled.',
                    'Contact requests are currently disabled.',
                    'Relay autoreplay count set to 7.',
                    'Error correction ratio will change on restart.',
                    'Baud rate will change on restart.']
        for message in messages:
            self.relay._apply_status_message(message)

        settings = cast(mock.Mock, cast(object, self.relay.relay_settings))
        self.assertFalse(self.relay.gateway.settings.require_resends)
        self.assertEqual(settings.set_allow_contact_requests.call_args_list,
                         [mock.call(True), mock.call(False)])
        settings.set_autoreplay_times.assert_called_once_with(7)
        self.assertEqual(self.relay.gateway.settings.load_settings.call_count, 2)
        self.assertTrue(self.relay._relay_settings_received)

    def test_invalid_autoreplay_and_unknown_status_leave_state_unconfirmed(self) -> None:
        """Ignore malformed values and unrelated log text."""
        self.relay.relay_settings.set_autoreplay_times.side_effect = ValueError
        self.relay._apply_status_message('Relay autoreplay count set to invalid.')
        self.relay._apply_status_message('unrelated')
        self.assertFalse(self.relay._relay_settings_received)
        self.relay.relay_settings.set_autoreplay_times.side_effect = ValueError
        self.relay._apply_status_message('Relay autoreplay count set to 4.')
        self.assertFalse(self.relay._relay_settings_received)

    def test_setting_lines_render_current_values(self) -> None:
        """Expose stable labels and human-readable booleans/counts."""
        self.assertEqual(self.relay.relay_setting_lines(),
                         [('Resend tracking',        'Enabled'),
                          ('Contact requests',       'Disabled'),
                          ('Relay autoreplay count', '3')])
        self.relay.gateway.settings.require_resends = False
        self.relay.relay_settings.allow_contact_requests = True
        self.assertEqual([value for _, value in self.relay.relay_setting_lines()],
                         ['Disabled', 'Enabled', '3'])

    def test_process_failures_report_each_dead_started_worker_once(self) -> None:
        """Ignore new/live workers and emit bounded status for stopped or exited workers."""
        new = mock.Mock(pid=None)
        new.name = 'new'

        live = mock.Mock(pid=1)
        live.name = 'live'
        live.is_alive.return_value = True

        stopped = mock.Mock(pid=2, exitcode=None)
        stopped.name = 'stopped'
        stopped.is_alive.return_value = False

        failed = mock.Mock(pid=3, exitcode=5)
        failed.name = 'failed'
        failed.is_alive.return_value = False

        self.relay.process_list = [new, live, stopped, failed]
        with mock.patch('src.backend.relay.relay_program.datetime') as dt:
            dt.now.return_value = NOW
            events   = self.relay.drain_process_failures()
            repeated = self.relay.drain_process_failures()

        self.assertEqual([item.message for item in events],
                         ['Relay worker stopped stopped.', 'Relay worker failed exited with code 5.'])
        self.assertTrue(all(item.timestamp == NOW for item in events))
        self.assertEqual(repeated, [])


class TestPendingPublicKeyFormatting(unittest.TestCase):
    """Test cached hybrid-key reconstruction for Relay GUI display."""

    def test_formats_unbound_or_profile_bound_key_material(self) -> None:
        """Insert X448 bytes into ML-KEM material before selecting the display encoding."""
        pending                     = mock.Mock(spec=PendingKey)
        pending.x448_public_key     = 'x448'
        pending.ml_kem_key_material = b'ab'
        pending.address             = ALICE_ACCOUNT

        with mock.patch('src.backend.relay.relay_program.b58decode', return_value=b'X') as decode, \
             mock.patch('src.backend.relay.relay_program.b58encode', return_value='unbound') as encode, \
             mock.patch('src.backend.relay.relay_program.encode_bound_public_key',
                        return_value='bound') as bind:
            self.assertEqual(RelayProgram._pending_public_key_text(pending), 'unbound')
            self.assertEqual(RelayProgram._pending_public_key_text(pending, PROFILE_ACCOUNT), 'bound')

        decode.assert_has_calls([mock.call('x448', public_key=True), mock.call('x448', public_key=True)])
        encode.assert_called_once_with(b'aXb', public_key=True)
        bind.assert_called_once_with(b'aXb', PublicKeyEncoding.BASE58, ALICE_ACCOUNT, PROFILE_ACCOUNT)
