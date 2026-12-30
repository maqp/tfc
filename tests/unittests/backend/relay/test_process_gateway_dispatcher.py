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

import base64
import queue
import unittest

from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast, Optional as O
from unittest import mock

from src.backend.relay import process_gateway_dispatcher as gateway_dispatcher
from src.backend.relay.entities import RelayMigrationRequest, RelaySetupState
from src.backend.relay.process_gateway_dispatcher import (
    dispatch_relay_source_packet,
    drain_unblocked_relay_source_packets,
    first_blocking_packet_number,
    next_unblocked_packet_number,
    process_gateway_dispatcher,
    queue_local_group_structure,
    reconcile_unknown_relay_source_corrupt_packets,
    track_corrupt_relay_source_packet,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.gateway.serial_receive import SerialPacketDelivery
from src.common.queues import RelayQueue
from src.common.statics import CompoundFieldLength, DatagramHeader, ReplayLimits, TFCSettingKey
from src.common.types_compound import DispatcherSettingUpdate
from src.common.types_custom import BoolAllowContactRequests, BoolRequireResends, BoolUnitTesting
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.io_replay import make_numbered_packet
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.classify_file_token import DatagramClassifyFileToken
from src.datagrams.tx_rp.command.change_setting import DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


TIMESTAMP = datetime(2026, 9, 20, 12, tzinfo=timezone.utc)


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestPacketSequenceHelpers(unittest.TestCase):
    """Test missing, corrupt, blocked, and released packet bookkeeping."""

    def setUp(self) -> None:
        """Create deterministic Relay queues for packet-sequence assertions."""
        self.queues = relay_queues()

    def test_tracks_corrupt_packet_positions_and_ignores_old_duplicates(self) -> None:
        """Track gaps around corrupt packets without reopening an old resolved ID."""
        missing : set[int] = set()
        tracking: set[int] = set()
        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed') as missed:
            expected  = track_corrupt_relay_source_packet(self.queues, TIMESTAMP, 3, None,     missing, tracking)
            expected  = track_corrupt_relay_source_packet(self.queues, TIMESTAMP, 6, expected, missing, tracking)
            expected  = track_corrupt_relay_source_packet(self.queues, TIMESTAMP, 7, expected, missing, tracking)
            unchanged = track_corrupt_relay_source_packet(self.queues, TIMESTAMP, 1, expected, missing, tracking)
            track_corrupt_relay_source_packet(self.queues, TIMESTAMP, 3, expected, missing, tracking)

        self.assertEqual(expected, 8)
        self.assertEqual(unchanged, 8)
        self.assertEqual(missing, {3, 4, 5, 6, 7})
        self.assertEqual(tracking, missing)
        self.assertEqual([call.args[2] for call in missed.call_args_list], [4, 5])

    def test_reconciles_unknown_corruption_before_first_and_later_packets(self) -> None:
        """Assign pending corrupt correlations only to packet IDs exposed by a gap."""
        pending = deque([(TIMESTAMP, b'a'), (TIMESTAMP + timedelta(seconds=1), b'b')])
        missing  : set[int] = set()
        tracking : set[int] = set()
        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt_packet_id') as emit:
            expected = reconcile_unknown_relay_source_corrupt_packets(
                self.queues, pending, 3, None, missing, tracking, True)

        self.assertIsNone(expected)
        self.assertFalse(pending)
        self.assertEqual(missing, {1, 2})
        self.assertEqual(tracking, {1, 2})
        self.assertEqual([call.args[2] for call in emit.call_args_list], [1, 2])

        pending.extend(((TIMESTAMP, b'c'), (TIMESTAMP, b'd')))
        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt_packet_id') as emit:
            expected = reconcile_unknown_relay_source_corrupt_packets(
                self.queues, pending, 8, 5, missing, tracking, False)
        self.assertEqual(expected, 7)
        self.assertEqual(len(pending), 0)
        self.assertEqual([call.args[2] for call in emit.call_args_list], [5, 6])

    def test_rejects_excessive_corrupt_packet_gap_without_changing_tracking(self) -> None:
        """Preserve recovery state when a corrupt counter exceeds the allowed gap."""
        packet_number = 5 + ReplayLimits.SOURCE_PACKET_GAP_MAX + 1
        missing       = {3}
        tracking      = {3}
        with mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed') as missed:
            expected = track_corrupt_relay_source_packet(
                self.queues, TIMESTAMP, packet_number, 5, missing, tracking)

        self.assertEqual(expected, 5)
        self.assertEqual(missing, {3})
        self.assertEqual(tracking, {3})
        missed.assert_not_called()
        log.assert_called_once_with(
            self.queues,
            f'Warning! Rejected corrupt Source packet {packet_number}: '
            f'expected 5; forward gap exceeds {ReplayLimits.SOURCE_PACKET_GAP_MAX}.', TIMESTAMP)

    def test_unknown_corruption_without_an_exposed_gap_is_retained(self) -> None:
        """Retain unknown corruption until a later packet proves its exact position."""
        pending = deque([(TIMESTAMP, b'id')])
        for packet_number, expected in ((1, None), (4, 4), (3, 4)):
            with self.subTest(packet_number=packet_number, expected=expected):
                result = reconcile_unknown_relay_source_corrupt_packets(
                    self.queues, pending, packet_number, expected, set(), set(), True)
                self.assertEqual(result, expected)
                self.assertEqual(len(pending), 1)

    def test_selects_only_packets_before_the_first_gap_unless_forced(self) -> None:
        """Release cached packets only when no earlier missing ID still blocks them."""
        blocked = {5: (TIMESTAMP, b'five'), 3: (TIMESTAMP, b'three')}
        self.assertEqual(first_blocking_packet_number(5, {2, 4}), 2)
        self.assertIsNone(first_blocking_packet_number(2, {2, 4}))
        self.assertIsNone(first_blocking_packet_number(2, set()))
        self.assertEqual(next_unblocked_packet_number(blocked, set()), 3)
        self.assertEqual(next_unblocked_packet_number(blocked, {4}), 3)
        self.assertIsNone(next_unblocked_packet_number(blocked, {3}))
        self.assertEqual(next_unblocked_packet_number(blocked, {3}, force=True), 3)

    def test_drains_in_order_with_monotonic_timestamps_and_emits_receipts(self) -> None:
        """Release cached packets in ID order and advance equal or stale timestamps."""
        blocked = {3: (TIMESTAMP - timedelta(minutes=1), b'three'),
                   2: (TIMESTAMP - timedelta(minutes=2), b'two')}
        dispatched: list[tuple[datetime, bytes]] = []

        def dispatch(_queues        : object,
                     _gateway       : object,
                     ts             : datetime,
                     packet         : bytes,
                     _keys          : object,
                     _setup         : object,
                     _packet_number : int,
                     ) -> O[tuple[bytes, bytes]]:
            """Record the effective release order and suppress one receipt."""
            dispatched.append((ts, packet))
            return None if packet == b'two' else (b'h', b'p')

        gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(program_id='relay'))))
        with mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet',
                        side_effect=dispatch) as routed, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received:
            drain_unblocked_relay_source_packets(self.queues, gateway, blocked, set(),
                                                 released_after=TIMESTAMP)

        self.assertEqual([packet for _ts, packet in dispatched], [b'two', b'three'])
        self.assertLess(TIMESTAMP, dispatched[0][0])
        self.assertLess(dispatched[0][0], dispatched[1][0])
        received.assert_called_once_with(self.queues.packet_tracking_events,
                                         dispatched[1][0], 3, b'h', b'p')
        self.assertEqual([call.args[6] for call in routed.call_args_list], [2, 3])
        self.assertFalse(blocked)

    def test_drain_stops_while_every_cached_packet_is_blocked(self) -> None:
        """Leave cached data untouched when an earlier missing packet blocks it."""
        blocked = {4: (TIMESTAMP, b'four')}
        with mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet') as dispatch:
            drain_unblocked_relay_source_packets(self.queues, mock.sentinel.gateway, blocked, {2})
        dispatch.assert_not_called()
        self.assertIn(4, blocked)

    def test_drain_preserves_a_timestamp_already_after_the_release_boundary(self) -> None:
        """Preserve a cached timestamp that is already newer than its predecessor."""
        later   = TIMESTAMP + timedelta(seconds=1)
        blocked = {2: (later, b'two')}
        with mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet',
                        return_value=None) as dispatch:
            drain_unblocked_relay_source_packets(self.queues, mock.sentinel.gateway, blocked, set(),
                                                 released_after=TIMESTAMP)
        self.assertEqual(dispatch.call_args.args[2], later)


class TestPacketDispatch(unittest.TestCase):
    """Test every accepted datagram header and validation failure."""

    def setUp(self) -> None:
        """Create queues and an opaque gateway collaborator."""
        self.queues  = relay_queues()
        self.gateway = mock.sentinel.gateway

    def test_dispatches_simple_datagrams_to_their_owned_queues(self) -> None:
        """Parse each single-output datagram and route its exact object by header."""
        cases = (
            (DatagramHeader.LOCAL_KEY,         'DatagramReceiverLocalKey', 'from_txp_to_rxp_datagram_local_key'),
            (DatagramHeader.COMMAND,           'DatagramReceiverCommand',  'from_txp_to_rxp_datagram_command'),
            (DatagramHeader.HYBRID_PUBLIC_KEY, 'DatagramHybridPublicKey',  'from_txp_to_sxy_outgoing_x448_public_keys'),
            (DatagramHeader.MESSAGE,           'DatagramOutgoingMessage',  'from_txp_to_sxy_datagram_messages'),
            (DatagramHeader.FILE,              'DatagramFileMulticast',    'from_txp_to_sxy_datagram_file_mcast'),
        )
        for header, parser_name, queue_name in cases:
            with self.subTest(header=header):
                parsed = object()
                with mock.patch.object(gateway_dispatcher, parser_name) as parser:
                    parser.from_txp_rep_bytes.return_value = parsed
                    self.assertEqual(dispatch_relay_source_packet(
                        self.queues, self.gateway, TIMESTAMP, bytes(header) + b'payload'),
                        (bytes(header), b'payload'))
                parser.from_txp_rep_bytes.assert_called_once_with(TIMESTAMP, b'payload')
                self.assertIs(getattr(self.queues, queue_name).get_nowait(), parsed)

    def test_forwards_passthrough_file_to_receiver_command_queue(self) -> None:
        """Add the Relay timestamp and forward the original Passthrough ciphertext."""
        header_ct = b'h' * CompoundFieldLength.CT_HEADER
        file_ct   = b'f' * (DatagramFilePassthrough.CT_OVERHEAD + 3)
        payload   = header_ct + file_ct
        packet    = DatagramHeader.PASSTHROUGH_FILE + payload

        result    = dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet)
        forwarded = self.queues.from_txp_to_rxp_datagram_command.get_nowait()

        self.assertEqual(result, (DatagramHeader.PASSTHROUGH_FILE, payload))
        self.assertIsInstance(forwarded, DatagramFilePassthrough)
        self.assertEqual(forwarded.to_rep_rxp_bytes(),
                         DatagramHeader.PASSTHROUGH_FILE + ts_to_bytes(TIMESTAMP) + payload)

    def test_classify_token_is_validated_before_opening_a_prompt(self) -> None:
        """Queue an authorized token and reject malformed prompt payloads."""
        token  = b'T' * 32
        packet = DatagramClassifyFileToken(token).to_txp_rep_bytes()
        self.assertEqual(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet),
                         (bytes(DatagramHeader.CLASSIFY_FILE_TOKEN), token))
        self.assertEqual(self.queues.relay_gui_classify_tokens.get_nowait(), token)

        for payload in (token[:-1], token + b'T'):
            with self.subTest(length=len(payload)):
                self.assertIsNone(dispatch_relay_source_packet(
                    self.queues, self.gateway, TIMESTAMP, bytes(DatagramHeader.CLASSIFY_FILE_TOKEN) + payload))
                self.assertTrue(self.queues.relay_gui_classify_tokens.empty())
                timestamp, message = self.queues.relay_gui_log_messages.get_nowait()
                self.assertEqual(timestamp, TIMESTAMP)
                self.assertIn('payload failed validation', message)

    def test_declassified_files_are_saved_locally_without_overwriting(self) -> None:
        """Export exact plaintext bytes and preserve earlier files with the same name."""
        packet = DatagramDeclassifyFile('report.txt', b'plaintext\x00contents').to_txp_rep_bytes()
        with TemporaryDirectory() as home, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.Path.home', return_value=Path(home)):
            directory = Path(home) / 'Downloads' / 'tfc' / 'declassified'
            for index in range(2):
                self.assertEqual(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet),
                                 (DatagramHeader.DECLASSIFY_FILE, packet[1:]))
                ts, message = self.queues.relay_gui_log_messages.get_nowait()
                self.assertEqual(ts, TIMESTAMP)
                self.assertEqual(message, f'Declassified file saved to {directory / f"report.txt.{index}"}')
            files = list(directory.iterdir())
            self.assertEqual(len(files), 2)
            self.assertTrue(all(path.read_bytes() == b'plaintext\x00contents' for path in files))
            self.assertEqual({path.name for path in files}, {'report.txt.0', 'report.txt.1'})

        self.assertTrue(self.queues.from_txp_to_sxy_datagram_file_mcast.empty())

    def test_declassified_file_write_failure_is_logged_without_forwarding(self) -> None:
        """Translate a local storage error into the dispatcher's validation log."""
        packet = DatagramDeclassifyFile('report.txt', b'plaintext').to_txp_rep_bytes()
        with mock.patch('src.backend.relay.process_gateway_dispatcher.store_unique',
                        side_effect=OSError('disk full')):
            self.assertIsNone(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet))

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (TIMESTAMP, 'Error: Received packet payload failed validation. '
                          'Unable to store declassified file: disk full'))
        self.assertTrue(self.queues.from_txp_to_sxy_datagram_file_mcast.empty())

    def test_buffer_key_requires_setup_and_resets_snapshot_receipt(self) -> None:
        """Store bootstrap keys only when their setup owner is available."""
        key     = BufferKey(b'k' * 32)
        packet  = DatagramRelayBufferKey(key).to_txp_rep_bytes()
        gateway = cast(Gateway, cast(object, SimpleNamespace(buffer_key=None)))
        setup   = RelaySetupState(snapshot_received=True)
        with mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log:
            self.assertIsNone(dispatch_relay_source_packet(self.queues, gateway, TIMESTAMP, packet))
        self.assertIn('storage is unavailable', log.call_args.args[1])
        self.assertIsNone(gateway.buffer_key)
        self.assertTrue(self.queues.from_gwd_to_dst_buffer_key.empty())

        self.assertEqual(dispatch_relay_source_packet(self.queues, gateway, TIMESTAMP, packet, setup=setup),
                         (DatagramHeader.RELAY_BUFFER_KEY, key.raw_bytes))
        self.assertEqual(cast(BufferKey, setup.buffer_key).raw_bytes, key.raw_bytes)
        self.assertIsNone(gateway.buffer_key)
        self.assertFalse(setup.snapshot_received)
        self.assertTrue(self.queues.from_gwd_to_dst_buffer_key.empty())
        self.assertTrue(self.queues.relay_gui_buffer_key.empty())

    def test_dispatches_relay_commands_with_profile_keys(self) -> None:
        """Forward Relay commands with profile keys without consuming confirmation state."""
        keys = {mock.sentinel.profile: mock.sentinel.key}
        with mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_command') as dispatch:
            result = dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP,
                                                  bytes(DatagramHeader.RELAY_COMMAND) + b'command', keys,
                                                  packet_number=42)
        self.assertEqual(result, (DatagramHeader.RELAY_COMMAND, b'command'))
        log.assert_called_once_with(self.queues, 'Command from Transmitter Program', TIMESTAMP)
        dispatch.assert_called_once_with(self.queues, self.gateway, TIMESTAMP, b'command', keys, None, 42)
        self.assertTrue(self.queues.relay_gui_confirmation_code_consumed.empty())

    def test_dispatches_group_operations_and_queues_complete_local_state(self) -> None:
        """Route every group operation and project its resulting complete membership."""
        group_id = GroupID(b'grp1')
        profile  = nick_to_profile_pub_key('Work')
        alice    = nick_to_contact_pub_key('Alice')
        bob      = nick_to_contact_pub_key('Bob')

        cases = (
            (DatagramHeader.GROUP_INVITE,     'DatagramGroupInvite',    'bytes_to_group_and_members', (profile, group_id, [alice]), [alice],             'from_txp_to_srv_datagram_group_mgmt_invite'),
            (DatagramHeader.GROUP_JOIN,       'DatagramGroupJoin',      'bytes_to_group_and_members', (profile, group_id, [alice]), [alice],             'from_txp_to_srv_datagram_group_mgmt_join'),
            (DatagramHeader.GROUP_ADD_MEMBER, 'DatagramGroupAddMember', 'bytes_to_members_and_delta', (profile, group_id, [alice], [bob]), [alice, bob], 'from_txp_to_srv_datagram_group_mgmt_add'),
            (DatagramHeader.GROUP_REM_MEMBER, 'DatagramGroupRemMember', 'bytes_to_members_and_delta', (profile, group_id, [alice, bob], [alice]), [bob], 'from_txp_to_srv_datagram_group_mgmt_rem'),
            (DatagramHeader.GROUP_EXIT_GROUP, 'DatagramGroupExit',      'bytes_to_group_and_members', (profile, group_id, [alice]), [],                  'from_txp_to_srv_datagram_group_mgmt_exit'),
        )

        for header, parser_name, splitter, split_result, local_members, queue_name in cases:
            with self.subTest(header=header):
                datagrams = [object(), object()]
                with mock.patch.object(gateway_dispatcher, parser_name) as parser, \
                     mock.patch('src.backend.relay.process_gateway_dispatcher.queue_local_group_structure') as local:
                    getattr(parser, splitter).return_value = split_result
                    parser.from_txp_rep_bytes.return_value = datagrams
                    result = dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP,
                                                          bytes(header) + b'payload')
                self.assertEqual(result, (header, b'payload'))
                output = getattr(self.queues, queue_name)
                self.assertEqual([output.get_nowait(), output.get_nowait()], datagrams)
                expected_header = {'header': header} if header == DatagramHeader.GROUP_EXIT_GROUP else {}
                local.assert_called_once_with(self.queues, TIMESTAMP, profile, group_id,
                                              local_members, **expected_header)

    def test_dispatches_each_contact_card(self) -> None:
        """Queue every parsed contact card while accepting an empty card collection."""
        cards = [object(), object()]
        with mock.patch('src.backend.relay.process_gateway_dispatcher.DatagramRelayContactCard') as parser:
            parser.from_txp_rep_bytes.return_value = cards
            result = dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP,
                                                  bytes(DatagramHeader.CONTACT_CARD) + b'payload')
        self.assertEqual(result, (DatagramHeader.CONTACT_CARD, b'payload'))
        output = self.queues.from_txp_to_srv_datagram_contact_cards
        self.assertEqual([output.get_nowait(), output.get_nowait()], cards)

        with mock.patch('src.backend.relay.process_gateway_dispatcher.DatagramRelayContactCard') as parser:
            parser.from_txp_rep_bytes.return_value = []
            self.assertEqual(dispatch_relay_source_packet(
                self.queues, self.gateway, TIMESTAMP,
                bytes(DatagramHeader.CONTACT_CARD) + b'empty'),
                (DatagramHeader.CONTACT_CARD, b'empty'))

    def test_rejects_unknown_headers_and_payload_parser_failures(self) -> None:
        """Log invalid headers and parser failures without queuing rejected payloads."""
        with mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log:
            self.assertIsNone(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, b'?payload'))
            log.assert_called_once_with(self.queues, "Error: Received packet had unknown header b'?'.", TIMESTAMP)

        errors = (SoftError('soft'), ValidationError('invalid'), ValueError('value'), TypeError('type'))
        for error in errors:
            with self.subTest(error=type(error).__name__), \
                 mock.patch('src.backend.relay.process_gateway_dispatcher.DatagramOutgoingMessage') as parser, \
                 mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log:
                parser.from_txp_rep_bytes.side_effect = error
                self.assertIsNone(dispatch_relay_source_packet(
                    self.queues, self.gateway, TIMESTAMP,
                    bytes(DatagramHeader.MESSAGE) + b'bad'))
                log.assert_called_once_with(
                    self.queues, f'Error: Received packet payload failed validation. {error.args[0]}', TIMESTAMP)

    def test_queues_local_group_structure_with_profile_and_exit_header(self) -> None:
        """Keep the owning profile, member order, and exit header in the snapshot."""
        profile  = nick_to_profile_pub_key('Work')
        group_id = GroupID(b'grp1')
        members  = [nick_to_contact_pub_key('Alice'), nick_to_contact_pub_key('Bob')]
        queue_local_group_structure(self.queues, TIMESTAMP, profile, group_id, members,
                                    header=DatagramHeader.GROUP_EXIT_GROUP)
        self.assertEqual(self.queues.from_any_to_gmm_group_structures.get_nowait(),
                         (TIMESTAMP, profile, group_id.hr_value, '',
                          tuple(member.onion_address for member in members),
                          DatagramHeader.GROUP_EXIT_GROUP))

    def test_migration_requests_queue_each_recipient_and_keep_confirmation_local(self) -> None:
        """Forward multicast requests and expose locally supplied codes for every recipient."""
        profile     = nick_to_profile_pub_key('Work')
        destination = nick_to_profile_pub_key('Home')
        recipients  = (nick_to_contact_pub_key('Alice'), nick_to_contact_pub_key('Bob'))

        for code in (None, ConfirmationCodeMigration.from_hex('0ab')):
            with self.subTest(code=code):
                addressed = recipients if code is None else recipients[:1]
                record    = MigrationRequestRecord(profile, destination, addressed)
                packet    = DatagramMigrationRequest(record, confirmation_code=code).to_txp_rep_bytes()
                self.assertEqual(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet),
                                 (DatagramHeader.MIGRATION_REQUEST, packet[1:]))

                for recipient in addressed:
                    request = self.queues.from_txp_to_srv_datagram_migration_requests.get_nowait()
                    self.assertEqual(request.migration_request, record)
                    self.assertEqual(request.pub_key_contact, recipient)
                    self.assertEqual(request.ts, TIMESTAMP)
                    self.assertEqual(request.confirmation_code, code)
                    if code is not None:
                        self.assertIs(self.queues.relay_gui_migration_confirmation_codes.get_nowait(), request)

                self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_requests.empty())
                self.assertTrue(self.queues.relay_gui_migration_confirmation_codes.empty())

    def test_migration_responses_forward_both_addresses_and_acknowledge_same_account_retries(self) -> None:
        """Leave remote confirmations to the server buffer writer."""
        profile = nick_to_profile_pub_key('Work')
        old     = nick_to_contact_pub_key('Alice')
        new     = nick_to_contact_pub_key('New Alice')
        cases   = ((new, None), (new, ConfirmationCode.from_hex('ab')), (old, ConfirmationCode.from_hex('cd')))

        for destination, code in cases:
            with self.subTest(destination=destination.onion_address, code=code):
                packet = DatagramMigrationResponse(profile, old, destination, confirmation_code=code).to_txp_rep_bytes()
                self.assertEqual(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet),
                                 (DatagramHeader.MIGRATION_RESPONSE, packet[1:]))

                if destination != old:
                    for recipient in (old, destination):
                        response = self.queues.from_txp_to_srv_datagram_migration_responses.get_nowait()
                        self.assertEqual((response.profile_pub_key, response.existing_address, response.new_address,
                                          response.pub_key_contact, response.confirmation_code, response.ts),
                                         (profile, old, destination, recipient, code, TIMESTAMP))
                self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_responses.empty())

                if destination == old and code is not None:
                    self.assertEqual(self.queues.relay_gui_migration_requests.get_nowait(),
                                     RelayMigrationRequest(TIMESTAMP, old.onion_address, destination.onion_address,
                                                           profile.onion_address, code))
                self.assertTrue(self.queues.relay_gui_migration_requests.empty())
                self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_same_account_migration_response_without_code_is_not_acknowledged(self) -> None:
        """Withhold the local acknowledgement if parsing ever supplies a codeless retry."""
        profile = nick_to_profile_pub_key('Work')
        account = nick_to_contact_pub_key('Alice')
        packet  = DatagramMigrationResponse(profile, account, account,
                                            confirmation_code=ConfirmationCode.from_hex('ab')).to_txp_rep_bytes()

        # The real parser requires a code on this route. Exercise the dispatcher's guard directly.
        response = mock.Mock(spec=DatagramMigrationResponse, existing_address=account,
                             new_address=account, confirmation_code=None)
        with mock.patch.object(DatagramMigrationResponse, 'from_txp_rep_bytes', return_value=[response]):
            self.assertEqual(dispatch_relay_source_packet(self.queues, self.gateway, TIMESTAMP, packet),
                             (DatagramHeader.MIGRATION_RESPONSE, packet[1:]))

        self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_responses.empty())
        self.assertTrue(self.queues.relay_gui_migration_requests.empty())
        self.assertTrue(self.queues.relay_gui_log_messages.empty())


class TestGatewayDispatcherProcess(unittest.TestCase):
    """Test the long-running dispatcher loop through bounded iterations."""

    def setUp(self) -> None:
        """Create deterministic process queues and a lightweight typed gateway."""
        self.queues  = relay_queues()
        self.gateway = cast(Gateway, cast(object, SimpleNamespace(
            settings=SimpleNamespace(program_id='relay', qubes=False,
                                     require_resends=BoolRequireResends(False), set_require_resends=mock.Mock()),
            buffer_key=mock.sentinel.buffer_key, detect_errors=mock.Mock())))
        self.setup = RelaySetupState(buffer_key=mock.sentinel.buffer_key)

        setup_factory = mock.patch.object(gateway_dispatcher, RelaySetupState.__name__, return_value=self.setup)
        setup_factory.start()
        self.addCleanup(setup_factory.stop)

    def test_validated_serial_delivery_dispatches_without_decoding_again(self) -> None:
        """Preserve validated serial bytes through numbered command delivery."""
        command  = bytes(DatagramHeader.COMMAND) + b'c' * CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD
        numbered = make_numbered_packet(1, command)
        delivery = SerialPacketDelivery(numbered, 100, 200)
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, delivery))

        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received:
            process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        cast(mock.Mock, self.gateway.detect_errors).assert_not_called()
        forwarded = self.queues.from_txp_to_rxp_datagram_command.get_nowait()
        self.assertEqual(forwarded.to_txp_rep_bytes(), command)
        self.assertEqual(forwarded.ts, TIMESTAMP)
        self.assertTrue(self.queues.from_txp_to_rxp_datagram_command.empty())
        received.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 1,
                                         bytes(DatagramHeader.COMMAND), command[1:])

    def test_discards_traffic_until_bootstrap_then_starts_numbered_delivery(self) -> None:
        """Ignore pre-key packets and let a setup retry start a fresh sequence without writing caches."""
        self.setup.buffer_key   = None
        self.gateway.buffer_key = None

        key       = BufferKey(b'k' * 32)
        bootstrap = DatagramRelayBufferKey(key).to_txp_rep_bytes()
        command   = bytes(DatagramHeader.COMMAND) + b'c' * CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD

        self.queues.from_gwr_to_rpe_relay_runtime_settings.put((TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))
        packets = (b'corrupt', make_numbered_packet(900, command), bootstrap,
                   make_numbered_packet(1, command), make_numbered_packet(3, command),
                   bootstrap, make_numbered_packet(4, command))
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'stop'))
        cast(mock.Mock, self.gateway.detect_errors).side_effect = (SoftError('damaged'), *packets[1:], RuntimeError('stop'))
        with (mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt') as corrupt,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received,
              mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet') as cache,
              mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_gateway_dispatcher(self.queues, self.gateway)
        corrupt.assert_not_called()
        cache.assert_not_called()
        self.assertEqual(log.call_args_list,
                         [mock.call(self.queues, 'damaged', TIMESTAMP),
                          mock.call(self.queues, 'Warning! Missing packets from Transmitter: 2.', TIMESTAMP)])
        self.assertEqual(cast(BufferKey, self.setup.buffer_key).raw_bytes, key.raw_bytes)
        self.assertIsNone(self.gateway.buffer_key)
        self.assertEqual(self.queues.from_txp_to_rxp_datagram_command.qsize(), 2)
        self.assertEqual(received.call_args_list,
                         [mock.call(self.queues.packet_tracking_events, TIMESTAMP, number,
                                    bytes(DatagramHeader.COMMAND), command[1:]) for number in (1, 4)])

    def test_unit_testing_stops_after_bootstrap_or_discarded_unkeyed_packet(self) -> None:
        """Bound both bootstrap outcomes without waiting for further packets."""
        key = BufferKey(b'k' * 32)
        self.gateway.buffer_key = None
        for packet in (make_numbered_packet(1, b'ignored'), DatagramRelayBufferKey(key).to_txp_rep_bytes()):
            with self.subTest(packet=packet):
                self.setup.buffer_key = None
                self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
                cast(mock.Mock, self.gateway.detect_errors).return_value = packet
                with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received:
                    process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))
                received.assert_not_called()
        self.assertEqual(cast(BufferKey, self.setup.buffer_key).raw_bytes, key.raw_bytes)
        self.assertIsNone(self.gateway.buffer_key)

    def test_setup_retry_reveals_confirmation_across_an_older_gap(self) -> None:
        """Require a complete setup batch while leaving ordinary packets behind their gap."""
        key        = BufferKey(b'k' * 32)
        profile    = RelayProfileSetupRecord(onion_private_key = OnionServicePrivateKey(nick_to_key('Work')),
                                             buffer_key        = key,
                                             confirmation_code = ConfirmationCode(b'C'),
                                             desired_online    = True)
        bootstrap  = DatagramRelayBufferKey(key).to_txp_rep_bytes()
        settings   = DatagramRelayRuntimeSettings(True, True, 1).to_txp_rep_bytes()
        accent     = DatagramSetAccentColor('#123456').to_txp_rep_bytes()
        snapshot   = DatagramRelaySetupProfiles(profiles               = (profile,),
                                                allow_contact_requests = BoolAllowContactRequests(True)).to_txp_rep_bytes()
        completion = DatagramRelaySetupComplete().to_txp_rep_bytes()
        command    = bytes(DatagramHeader.COMMAND) + b'c' * CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD

        self.gateway.settings.require_resends = BoolRequireResends(True)
        # Delay an earlier setup marker and lose packet 5 within the first attempt.
        packets = (make_numbered_packet(1, command), bootstrap,
                   make_numbered_packet(3, settings), make_numbered_packet(4, snapshot),
                   make_numbered_packet(6, accent), make_numbered_packet(7, completion), make_numbered_packet(8, command),
                   bootstrap, make_numbered_packet(9, settings), make_numbered_packet(10, command),
                   make_numbered_packet(11, accent), make_numbered_packet(12, snapshot),
                   make_numbered_packet(2, completion), make_numbered_packet(13, completion),
                   make_numbered_packet(14, accent))
        for index, packet in enumerate(packets):
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP + timedelta(seconds=index), packet))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'stop'))
        cast(mock.Mock, self.gateway.detect_errors).side_effect = (*packets, RuntimeError('stop'))

        with (mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet'),
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_blocked') as blocked,
              self.assertRaisesRegex(RuntimeError, 'stop')):
            process_gateway_dispatcher(self.queues, self.gateway)

        self.assertEqual(self.queues.relay_gui_setup_completed.get_nowait(), TIMESTAMP + timedelta(seconds=13))
        self.assertTrue(self.queues.relay_gui_setup_completed.empty())
        self.assertEqual(self.queues.relay_gui_profiles.get_nowait(), ((profile.onion_address, '43', False),))
        self.assertEqual(self.queues.relay_gui_accent_colors.get_nowait(), '#123456')
        self.assertTrue(self.queues.relay_gui_accent_colors.empty())
        self.assertEqual(self.queues.from_txp_to_rxp_datagram_command.qsize(), 1)
        self.assertEqual([call.args[2:] for call in blocked.call_args_list], [(8, 2), (10, 2), (14, 5)])

    def test_profile_refresh_does_not_require_a_full_setup_batch(self) -> None:
        """Apply a normal profile snapshot following its key without marking setup complete."""
        bootstrap = DatagramRelayBufferKey(BufferKey(b'k' * 32)).to_txp_rep_bytes()
        snapshot  = DatagramRelaySetupProfiles(profiles               = (),
                                               allow_contact_requests = BoolAllowContactRequests(True)).to_txp_rep_bytes()
        packets   = (bootstrap, make_numbered_packet(1, snapshot))
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'stop'))
        cast(mock.Mock, self.gateway.detect_errors).side_effect = (*packets, RuntimeError('stop'))

        with self.assertRaisesRegex(RuntimeError, 'stop'):
            process_gateway_dispatcher(self.queues, self.gateway)

        self.assertEqual(self.queues.relay_gui_profiles.get_nowait(), ())
        self.assertTrue(self.queues.relay_gui_setup_completed.empty())

    def test_local_key_bypasses_counters_and_packet_log(self) -> None:
        """Forward unnumbered bootstrap material without tracking or replay state."""
        ciphertext = LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT)
        datagram   = DatagramReceiverLocalKey(ciphertext)
        packet     = datagram.to_txp_rep_bytes()
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.return_value = packet

        with (mock.patch('src.backend.relay.process_gateway_dispatcher.split_numbered_packet') as split,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received,
              mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet') as cache):
            process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        forwarded = self.queues.from_txp_to_rxp_datagram_local_key.get_nowait()
        self.assertEqual(forwarded.to_rep_rxp_bytes(), packet)
        self.assertTrue(self.queues.packet_tracking_events.empty())
        split.assert_not_called()
        received.assert_not_called()
        cache.assert_not_called()

    def test_corrupt_local_key_does_not_enter_numbered_packet_tracking(self) -> None:
        """Discard damaged bootstrap framing without inventing a Source packet ID."""
        for qubes in (False, True):
            with self.subTest(qubes=qubes):
                self.gateway.settings.qubes = qubes

                corrupt  = bytes(DatagramHeader.LOCAL_KEY) + b'invalid checksum'
                wire     = base64.b85encode(corrupt) if qubes else corrupt
                numbered = make_numbered_packet(1, b'packet')
                self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, wire))
                self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
                self.gateway.detect_errors.side_effect = (SoftError('Invalid local key frame.'), numbered)

                with (mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt',
                                 return_value=(None, None)) as tracked,
                      mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received,
                      mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log'),
                      mock.patch.object(gateway_dispatcher, 'dispatch_relay_source_packet',
                                        return_value=(b'h', b'p'))):
                    process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

                tracked.assert_not_called()
                received.assert_called_once()
                self.assertEqual(received.call_args.args[2], 1)
                self.assertTrue(self.queues.packet_tracking_events.empty())

    def test_local_key_passes_a_numbered_gap_without_changing_recovery(self) -> None:
        """Forward the bootstrap key while command three waits for missing command two."""
        self.queues.from_gwr_to_rpe_relay_runtime_settings.put((TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))
        command   = bytes(DatagramHeader.COMMAND) + b'c' * CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD
        local_key = DatagramReceiverLocalKey(LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT))

        packets = (make_numbered_packet(1, command), make_numbered_packet(3, command),
                   local_key.to_txp_rep_bytes(), make_numbered_packet(2, command))
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'stop'))
        self.gateway.detect_errors.side_effect = (*packets, RuntimeError('stop'))

        with (mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed') as missed,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_blocked') as blocked,
              mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet') as cache):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_gateway_dispatcher(self.queues, self.gateway)

        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 2, 3])
        self.assertEqual(missed.call_args.args[2], 2)
        self.assertEqual(blocked.call_args.args[2], 3)
        self.assertEqual(cache.call_count, 1)
        self.assertEqual(self.queues.from_txp_to_rxp_datagram_command.qsize(), 3)
        forwarded = self.queues.from_txp_to_rxp_datagram_local_key.get_nowait()
        self.assertEqual(forwarded.to_rep_rxp_bytes(), local_key.to_txp_rep_bytes())

    def test_applies_updates_clears_replay_state_and_dispatches_first_packet(self) -> None:
        """Apply the newest profile keys and settings before dispatching input."""
        profile = nick_to_profile_pub_key('Work')
        self.queues.from_onion_to_gwd_profile_buffer_keys.put({profile: mock.sentinel.old})
        self.queues.from_onion_to_gwd_profile_buffer_keys.put({profile: mock.sentinel.key})
        self.queues.replay_cache_clear.put(True)
        self.queues.from_gwr_to_rpe_relay_runtime_settings.put(cast(DispatcherSettingUpdate, cast(object, ('unknown', False))))
        self.queues.from_gwr_to_rpe_relay_runtime_settings.put((TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(False)))

        numbered = make_numbered_packet(1, b'packet')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
        self.gateway.detect_errors.return_value = numbered

        with mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet', return_value=(b'h', b'p')) as dispatch, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received:
            process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        dispatch.assert_called_once_with(self.queues, self.gateway, TIMESTAMP, b'packet',
                                         {profile: mock.sentinel.key}, self.setup, 1)
        received.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 1,
                                         b'h', b'p')

    def test_tracks_known_corruption_and_blocks_a_later_packet(self) -> None:
        """Report a known corrupt ID and block later data behind all missing IDs."""
        self.queues.from_gwr_to_rpe_relay_runtime_settings.put((TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'corrupt'))
        numbered = make_numbered_packet(4, b'packet')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
        self.gateway.detect_errors.side_effect = (SoftError('damaged'), numbered)

        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt', return_value=(2, None)), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed') as missed, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet') as cache, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_blocked') as blocked:
            process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        self.assertEqual(log.call_args_list[0], mock.call(self.queues, 'damaged', TIMESTAMP))
        self.assertEqual(log.call_args_list[1], mock.call(
            self.queues, 'Warning! Missing packets from Transmitter: 2, 3.', TIMESTAMP))
        missed.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 3)
        cache.assert_called_once_with('relay', 4, numbered, self.gateway.buffer_key)
        blocked.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 4, 2)

    def test_reconciles_unknown_corruption_and_dispatches_when_resends_are_optional(self) -> None:
        """Resolve an unknown corrupt ID while optional resends allow later dispatch."""
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'corrupt'))

        numbered = make_numbered_packet(3, b'packet')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
        self.gateway.detect_errors.side_effect = (SoftError('unknown'), numbered)

        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt', return_value=(None, b'correlation')), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt_packet_id') as assigned, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet'), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log'), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet', return_value=(b'h', b'p')) as dispatch, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received'):
            process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        assigned.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 2,
                                         b'correlation')
        dispatch.assert_called_once_with(self.queues, self.gateway, TIMESTAMP, b'packet', {}, self.setup, 3)

    def test_recovered_packet_is_delivered_before_a_remaining_gap(self) -> None:
        """Release a late resend while keeping packets behind the next gap blocked."""
        self.queues.from_gwr_to_rpe_relay_runtime_settings.put(
            (TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))
        packets = [make_numbered_packet(number, payload) for number, payload in
                   ((1, b'one'), (4, b'four'), (2, b'two'))]
        gateway_queue = mock.Mock()
        gateway_queue.qsize.return_value = 1
        gateway_queue.get.side_effect = [(TIMESTAMP, packet) for packet in packets] + [RuntimeError('stop')]
        self.queues.from_gwr_to_dispatcher_datagrams = gateway_queue
        self.gateway.detect_errors.side_effect = packets

        with (mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet',
                         return_value=(b'h', b'p')) as routed,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed') as missed,
              mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_blocked') as blocked,
              mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet') as cache,
              mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log'),
              self.assertRaisesRegex(RuntimeError, 'stop')):
            process_gateway_dispatcher(self.queues, self.gateway)

        self.assertEqual([call.args[3] for call in routed.call_args_list], [b'one', b'two'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 2])
        self.assertEqual([call.args[2] for call in missed.call_args_list], [2, 3])
        blocked.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 4, 2)
        self.assertEqual([call.args[1] for call in cache.call_args_list], [4, 2])

    def test_runs_ordering_transitions_across_multiple_production_iterations(self) -> None:
        """Release blocked data, discard repeats, and advance through ordered and skipped IDs."""
        self.queues.from_gwr_to_rpe_relay_runtime_settings.put(
            (TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))

        packets = [make_numbered_packet(number, payload) for number, payload in (
            (1, b'one'), (3, b'three'), (2, b'two'), (2, b'two'),
            (1, b'late'), (4, b'four'), (6, b'six'))]

        gateway_queue = mock.Mock()

        gateway_queue.qsize.side_effect = [1, 1, 1, 1, 1, 1, 1, 0]
        gateway_queue.get.side_effect   = [(TIMESTAMP + timedelta(seconds=index), packet)
                                           for index, packet in enumerate(packets)] + [RuntimeError('stop')]

        self.queues.from_gwr_to_dispatcher_datagrams = gateway_queue
        self.gateway.detect_errors.side_effect       = packets

        def disable_resends(*_args, **_kwargs) -> None:
            """Queue the runtime transition after the simulated blocked event."""
            self.queues.from_gwr_to_rpe_relay_runtime_settings.put(
                (TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(False)))

        def dispatch(_queues        : object,
                     _gateway       : object,
                     _ts            : datetime,
                     packet         : bytes,
                     _keys          : object,
                     _setup         : object,
                     _packet_number : int,
                     ) -> O[tuple[bytes, bytes]]:
            """Expose routing order and suppress metadata for the last packet."""
            return None if packet == b'six' else (b'h', packet)

        with mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet', side_effect=dispatch) as routed, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received'), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed'), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_blocked', side_effect=disable_resends), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.cache_incoming_packet'), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log'), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.time.sleep') as sleep:
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(False))

        sleep.assert_called_once_with(0.01)
        self.assertEqual([call.args[3] for call in routed.call_args_list],
                         [b'one', b'three', b'two', b'four', b'six'])
        self.assertEqual([call.args[6] for call in routed.call_args_list], [1, 3, 2, 4, 6])

    def test_logs_corruption_without_recoverable_packet_identity(self) -> None:
        """Log corruption that exposes neither an ID nor a deferred correlation."""
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'corrupt'))
        numbered = make_numbered_packet(1, b'packet')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
        self.gateway.detect_errors.side_effect = (SoftError('unidentified'), numbered)
        with mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_corrupt', return_value=(None, None)), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet', return_value=(b'h', b'p')), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received'):
            process_gateway_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))
        log.assert_called_once_with(self.queues, 'unidentified', TIMESTAMP)

    def test_rejects_excessive_packet_gap_then_accepts_the_expected_packet(self) -> None:
        """Reject an implausible counter without dispatching it or advancing the sequence."""
        rejected = 2 + ReplayLimits.SOURCE_PACKET_GAP_MAX + 1
        packets  = [make_numbered_packet(number, payload) for number, payload in
                    ((1, b'one'), (rejected, b'rejected'), (2, b'two'))]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'stop'))

        with mock.patch.object(self.gateway, 'detect_errors', side_effect=(*packets, RuntimeError('stop'))), \
             mock.patch('src.backend.relay.process_gateway_dispatcher.dispatch_relay_source_packet',
                        return_value=(b'h', b'p')) as dispatch, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_received') as received, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.emit_relay_source_missed') as missed, \
             mock.patch('src.backend.relay.process_gateway_dispatcher.queue_relay_gui_log') as log:
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_gateway_dispatcher(self.queues, self.gateway)

        self.assertEqual([call.args[3] for call in dispatch.call_args_list], [b'one', b'two'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 2])
        missed.assert_not_called()
        log.assert_called_once_with(
            self.queues,
            f'Warning! Rejected Source packet {rejected}: '
            f'expected 2; forward gap exceeds {ReplayLimits.SOURCE_PACKET_GAP_MAX}.', TIMESTAMP)


if __name__ == '__main__':
    unittest.main()
