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
from datetime import datetime, timedelta
from importlib import import_module
from io import StringIO
from types import SimpleNamespace
from typing import Any, cast
from unittest import mock

from src.backend.receiver.packet_tracking import emit_receiver_received
from src.backend.receiver.process_gateway_dispatcher_rx import (
    cache_file_fragment,
    dispatch_receiver_packet,
    file_fragment_cache_key,
    process_dispatcher,
    queue_system_message,
    reconcile_unknown_receiver_corrupt_packets,
    track_corrupt_receiver_packet,
)
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.gateway.serial_receive import SerialPacketDelivery
from src.common.queues import RxQueue
from src.common.gateway.reed_solomon import RSCodec
from src.common.statics import CompoundFieldLength, DatagramHeader, ProgramID, ReplayLimits
from src.common.types_compound import MulticastFileFragmentDict
from src.common.types_custom import BoolUnitTesting
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.io_replay import make_numbered_packet
from src.database.db_settings_gateway import GatewaySettings
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.group_notification import (
    DatagramReceiverNotifyGroupAddMember,
    DatagramReceiverNotifyGroupExit,
    DatagramReceiverNotifyGroupJoin,
    DatagramReceiverNotifyGroupRemMember,
)
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key

TIMESTAMP = datetime(2026, 9, 22, 10)
dispatcher = import_module('src.backend.receiver.process_gateway_dispatcher_rx')


def receiver_queues() -> RxQueue:
    """Return Receiver queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RxQueue()


def wire_packet(header: bytes, payload: bytes = b'payload') -> bytes:
    """Build Receiver dispatcher framing with an independently encoded timestamp."""
    return header + ts_to_bytes(TIMESTAMP) + payload


def file_fragments() -> list[DatagramFileMulticastFragment]:
    """Build a complete, checksummed three-fragment multicast file."""
    contact = nick_to_contact_pub_key('Alice')
    profile_key = nick_to_profile_pub_key('Work')
    ciphertext = b'C' * 96
    checksum = blake2b(contact.serialize() + ciphertext)

    return [
        DatagramFileMulticastFragment(contact, 1, 3, ciphertext[:32], timestamp=TIMESTAMP, profile_pub_key=profile_key),
        DatagramFileMulticastFragment(contact, 2, 3, ciphertext[32:64], timestamp=TIMESTAMP,
                                      profile_pub_key=profile_key),
        DatagramFileMulticastFragment(contact, 3, 3, ciphertext[64:], checksum, TIMESTAMP, profile_key),
    ]


class TestFileFragmentCache(unittest.TestCase):
    """Test sender-scoped multicast reassembly."""

    def test_profile_scoped_transfer_uses_composite_cache_key(self) -> None:
        """Include the local profile identity in the fragment cache key."""
        fragment = file_fragments()[0]
        self.assertNotEqual(file_fragment_cache_key(fragment), fragment.pub_key_contact)

    def test_out_of_order_fragments_reassemble_and_clear_cache(self) -> None:
        """Return a complete datagram only after every unique fragment arrives."""
        first, second, final = file_fragments()

        fragment_cache: dict[Any, list[DatagramFileMulticastFragment]] = {}

        self.assertIsNone(cache_file_fragment(fragment_cache, first))
        self.assertIsNone(cache_file_fragment(fragment_cache, final))
        complete = cache_file_fragment(fragment_cache, second)

        self.assertIsNotNone(complete)
        complete = cast(DatagramFileMulticast, cast(object, complete))
        self.assertEqual(complete.pub_key_contact, first.pub_key_contact)
        self.assertEqual(complete.file_ct.ct_bytes, b'C' * 96)
        self.assertEqual(fragment_cache, {})

    def test_duplicate_replaces_fragment_without_advancing_completion(self) -> None:
        """Count packet numbers once while retaining the latest duplicate object."""
        first, second, _final = file_fragments()
        replacement = DatagramFileMulticastFragment(first.pub_key_contact, 2, 3, b'R' * 32,
                                                    timestamp=TIMESTAMP,
                                                    profile_pub_key=first.profile_pub_key)

        fragment_cache: dict[Any, list[DatagramFileMulticastFragment]] = {}

        cache_file_fragment(fragment_cache, first)
        cache_file_fragment(fragment_cache, second)
        self.assertIsNone(cache_file_fragment(fragment_cache, replacement))

        cached = fragment_cache[file_fragment_cache_key(first)]
        self.assertEqual(len(cached), 2)
        self.assertIs(cached[-1], replacement)

    def test_new_first_fragment_supersedes_incomplete_transfer(self) -> None:
        """Discard stale fragments when another first packet starts for the sender."""
        first, second, _final = file_fragments()

        replacement = DatagramFileMulticastFragment(first.pub_key_contact, 1, 2, b'N' * 48,
                                                    timestamp=TIMESTAMP,
                                                    profile_pub_key=first.profile_pub_key)

        fragment_cache: dict[Any, list[DatagramFileMulticastFragment]] = {}
        cache_file_fragment(fragment_cache, first)
        cache_file_fragment(fragment_cache, second)

        self.assertIsNone(cache_file_fragment(fragment_cache, replacement))
        self.assertEqual(fragment_cache[file_fragment_cache_key(first)], [replacement])

    def test_failed_reassembly_drops_poisoned_cache(self) -> None:
        """Clear a complete but inconsistent fragment set after validation fails."""
        first, _second, _final = file_fragments()
        inconsistent_final = DatagramFileMulticastFragment(first.pub_key_contact,
                                                           2,
                                                           2,
                                                           b'Z' * 48,
                                                           blake2b(first.pub_key_contact.serialize() + b'Z' * 96),
                                                           TIMESTAMP,
                                                           first.profile_pub_key)

        fragment_cache: dict[Any, list[DatagramFileMulticastFragment]] = {}
        cache_file_fragment(fragment_cache, first)

        with self.assertRaises(ValidationError):
            cache_file_fragment(fragment_cache, inconsistent_final)

        self.assertEqual(fragment_cache, {})

    def test_aggregate_limits_allow_exact_budget_and_duplicate_replacement(self) -> None:
        """Count other profiles while charging a replacement only once."""
        first, second, _final = file_fragments()
        other_profile = DatagramFileMulticastFragment(first.pub_key_contact, 1, 3, b'O' * 32,
                                                      timestamp=TIMESTAMP,
                                                      profile_pub_key=nick_to_profile_pub_key('Family'))

        fragment_cache: MulticastFileFragmentDict = {}

        limits = SimpleNamespace(FILE_FRAGMENT_CACHE_COUNT=3, FILE_FRAGMENT_CACHE_BYTES=96)
        with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.ReceiverLimits', limits):
            self.assertIsNone(cache_file_fragment(fragment_cache, other_profile))
            self.assertIsNone(cache_file_fragment(fragment_cache, first))
            self.assertIsNone(cache_file_fragment(fragment_cache, second))
            self.assertIsNone(cache_file_fragment(fragment_cache, first))

        self.assertEqual(fragment_cache, {file_fragment_cache_key(other_profile): [other_profile],
                                         file_fragment_cache_key(first): [second, first]})

    def test_aggregate_limits_reject_fragments_without_changing_cache(self) -> None:
        """Preserve accepted transfers when a new or existing profile exceeds a limit."""
        first, second, _final = file_fragments()
        other_profile = DatagramFileMulticastFragment(first.pub_key_contact, 1, 3, b'O' * 32,
                                                      timestamp=TIMESTAMP,
                                                      profile_pub_key=nick_to_profile_pub_key('Family'))
        limits = ((1, 64), (2, 63))
        for fragment in (second, other_profile):
            for count_limit, byte_limit in limits:
                with self.subTest(fragment=fragment, count=count_limit, size=byte_limit):
                    fragment_cache: MulticastFileFragmentDict = {}
                    cache_file_fragment(fragment_cache, first)

                    cache_limits = SimpleNamespace(FILE_FRAGMENT_CACHE_COUNT=count_limit,
                                                   FILE_FRAGMENT_CACHE_BYTES=byte_limit)
                    with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.ReceiverLimits', cache_limits), \
                            self.assertRaisesRegex(ValidationError, 'File fragment cache limit exceeded'):
                        cache_file_fragment(fragment_cache, fragment)

                    self.assertEqual(fragment_cache, {file_fragment_cache_key(first): [first]})


class TestPacketSequenceHelpers(unittest.TestCase):
    """Test missing and corrupt packet bookkeeping."""

    def setUp(self) -> None:
        """Create deterministic Receiver queues."""
        self.queues = receiver_queues()

    def test_tracks_corrupt_positions_and_ignores_old_duplicates(self) -> None:
        """Track gaps around corruption without reopening an old resolved ID."""
        missing: set[int] = set()
        tracking: set[int] = set()
        with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed:
            expected = track_corrupt_receiver_packet(self.queues, TIMESTAMP, 3, None, missing, tracking, 'rx')
            expected = track_corrupt_receiver_packet(self.queues, TIMESTAMP, 6, expected, missing, tracking, 'rx')
            expected = track_corrupt_receiver_packet(self.queues, TIMESTAMP, 7, expected, missing, tracking, 'rx')
            unchanged = track_corrupt_receiver_packet(self.queues, TIMESTAMP, 1, expected, missing, tracking, 'rx')
            track_corrupt_receiver_packet(self.queues, TIMESTAMP, 3, expected, missing, tracking, 'rx')

        self.assertEqual(expected, 8)
        self.assertEqual(unchanged, 8)
        self.assertEqual(missing, {3, 4, 5, 6, 7})
        self.assertEqual(tracking, missing)
        self.assertEqual([item.args[2] for item in missed.call_args_list], [4, 5])

    def test_reconciles_unknown_corruption_before_first_and_later_packets(self) -> None:
        """Assign pending correlations only to packet IDs exposed by a gap."""
        pending = deque([(TIMESTAMP, b'a'),
                         (TIMESTAMP + timedelta(seconds=1), b'b')])

        missing: set[int] = set()
        tracking: set[int] = set()

        with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt_packet_id') as emit:
            expected = reconcile_unknown_receiver_corrupt_packets(self.queues, pending, 3, None,
                                                                  missing, tracking, 'rx')

        self.assertIsNone(expected)
        self.assertFalse(pending)
        self.assertEqual(missing, {1, 2})
        self.assertEqual(tracking, {1, 2})
        self.assertEqual([item.args[2] for item in emit.call_args_list], [1, 2])

        pending.extend(((TIMESTAMP, b'c'), (TIMESTAMP, b'd')))
        with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt_packet_id') as emit:
            expected = reconcile_unknown_receiver_corrupt_packets(self.queues, pending, 8, 5,
                                                                  missing, tracking, 'rx')
        self.assertEqual(expected, 7)
        self.assertFalse(pending)
        self.assertEqual([item.args[2] for item in emit.call_args_list], [5, 6])

    def test_corrupt_packet_jump_cannot_exceed_missing_id_budget(self) -> None:
        """Reject excess missing IDs without moving the expected counter or sets."""
        missing  = {1}
        tracking = {1}

        limits = SimpleNamespace(RECEIVER_MISSING_PACKET_MAX=2)
        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.ReplayLimits', limits),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            expected = track_corrupt_receiver_packet(
                self.queues, TIMESTAMP, 3, 2, missing, tracking, ProgramID.RX)

            self.assertEqual(expected, 2)
            self.assertEqual(missing, {1})
            self.assertEqual(tracking, {1})
            missed.assert_not_called()

            expected = track_corrupt_receiver_packet(
                self.queues, TIMESTAMP, 2, expected, missing, tracking, ProgramID.RX)

        self.assertEqual(expected, 3)
        self.assertEqual(missing, {1, 2})
        self.assertEqual(tracking, missing)
        _timestamp, message = self.queues.receiver_system_messages.get_nowait()
        self.assertEqual(message, 'Warning! Ignored corrupt Relay packet number 3: '
                                  'missing-packet tracking limit exceeded. '
                                  'Resend missing packets or restart Receiver to reset tracking.')
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_unknown_corruption_without_exposed_gap_is_retained(self) -> None:
        """Keep unknown corruption until a later packet proves its position."""
        for packet_number, expected in ((1, None), (4, 4), (3, 4)):
            with self.subTest(packet_number=packet_number, expected=expected):
                pending = deque([(TIMESTAMP, b'id')])
                result = reconcile_unknown_receiver_corrupt_packets(self.queues, pending, packet_number, expected,
                                                                    set(), set(), 'rx')
                self.assertEqual(result, expected)
                self.assertEqual(len(pending), 1)

class TestPacketDispatch(unittest.TestCase):
    """Test every accepted datagram header and validation failure."""

    def setUp(self) -> None:
        """Create synchronous Receiver queues."""
        self.queues = receiver_queues()

    def test_accepts_local_key_datagram_directly_from_transmitter(self) -> None:
        """Accept the unchanged Source datagram when hardware bypasses Relay."""
        ciphertext = LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT)
        datagram   = DatagramReceiverLocalKey(ciphertext)

        with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.datetime') as clock:
            clock.now.return_value = TIMESTAMP
            result = dispatch_receiver_packet(self.queues, {}, datagram.to_txp_rep_bytes())

        self.assertIsNotNone(result)
        received = self.queues.datagram_local_keys.get_nowait()
        self.assertEqual(received.local_key_ct.ct_bytes, ciphertext.ct_bytes)
        self.assertEqual(result, (TIMESTAMP, bytes(DatagramHeader.LOCAL_KEY), ciphertext.ct_bytes, received))
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_dispatches_simple_datagrams_to_owned_queues(self) -> None:
        """Parse each single-output datagram and route its exact object by header."""
        cases = (
            (DatagramHeader.COMMAND, 'DatagramReceiverCommand', 'datagram_commands'),
            (DatagramHeader.MESSAGE, 'DatagramIncomingMessage', 'datagram_messages'),
            (DatagramHeader.CONTACT_STATUS, 'DatagramContactOnlineStatus', 'datagram_contact_online_statuses'),
            (DatagramHeader.PROFILE_STATUS, 'DatagramProfileOnlineStatus', 'datagram_profile_online_statuses'),
            (DatagramHeader.WHOIS_GROUP_MEMBER, 'DatagramWhoisGroupMember', 'datagram_whois_group_members'),
        )
        for header, parser_name, queue_name in cases:
            with self.subTest(header=header):
                parsed = object()
                with mock.patch.object(dispatcher, parser_name) as parser:
                    parser.from_rep_rxp_bytes.return_value = parsed
                    result = dispatch_receiver_packet(self.queues, {}, wire_packet(header))

                self.assertEqual(result, (TIMESTAMP, bytes(header), b'payload', parsed))
                parser.from_rep_rxp_bytes.assert_called_once_with(TIMESTAMP, b'payload')
                self.assertIs(getattr(self.queues, queue_name).get_nowait(), parsed)

    def test_routes_passthrough_file_to_command_queue(self) -> None:
        """Keep the timestamp and ciphertext when dispatching a Passthrough file."""
        header_ct = b'h' * CompoundFieldLength.CT_HEADER
        file_ct   = b'f' * (DatagramFilePassthrough.CT_OVERHEAD + 3)
        payload   = header_ct + file_ct
        packet    = wire_packet(DatagramHeader.PASSTHROUGH_FILE, payload)

        result   = dispatch_receiver_packet(self.queues, {}, packet)
        received = self.queues.datagram_commands.get_nowait()

        self.assertIsInstance(received, DatagramFilePassthrough)
        self.assertEqual(received.to_rep_rxp_bytes(), packet)
        self.assertEqual(result, (TIMESTAMP, DatagramHeader.PASSTHROUGH_FILE, payload, received))

    def test_group_notifications_reach_the_receiver_group_queue(self) -> None:
        """Route each membership notification with its profile, actor, and affected members."""
        group   = GroupID(b'abcd')
        profile = nick_to_profile_pub_key('Work')
        actor   = nick_to_contact_pub_key('Alice')
        members = (nick_to_contact_pub_key('Bob'),)

        notifications = (DatagramReceiverNotifyGroupJoin(group, profile, actor, TIMESTAMP),
                         DatagramReceiverNotifyGroupExit(group, profile, actor, TIMESTAMP),
                         DatagramReceiverNotifyGroupAddMember(group, profile, actor, TIMESTAMP, members),
                         DatagramReceiverNotifyGroupRemMember(group, profile, actor, TIMESTAMP, members))
        for notification in notifications:
            with self.subTest(header=notification.HEADER):
                packet = notification.to_rep_rxp_bytes()
                result = dispatch_receiver_packet(self.queues, {}, packet)

                received = self.queues.datagram_group_notifications.get_nowait()
                self.assertEqual(received, notification)
                self.assertEqual(result, (TIMESTAMP, bytes(notification.HEADER),
                                          packet[1 + len(ts_to_bytes(TIMESTAMP)):], received))

        self.assertTrue(self.queues.datagram_group_notifications.empty())
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_classified_file_datagrams_reach_import_queue(self) -> None:
        """Parse all import headers and preserve their fields in the dedicated queue."""
        token = b't' * 32

        datagrams = (DatagramClassifyCommit(token, blake2b(b'data'), TIMESTAMP),
                     DatagramClassifyFileCancel(token, TIMESTAMP),
                     DatagramClassifyFileFragment(token, 1, 1, b'file\x00data', blake2b(b'file\x00data'), TIMESTAMP))
        for datagram in datagrams:
            with self.subTest(datagram=type(datagram).__name__):
                packet   = datagram.to_rep_rxp_bytes()
                result   = dispatch_receiver_packet(self.queues, {}, packet)
                received = self.queues.datagram_classify_files.get_nowait()
                self.assertIsInstance(received, type(datagram))
                self.assertEqual(received.to_rep_rxp_bytes(), packet)
                self.assertEqual(result, (TIMESTAMP, packet[:1], packet[9:], received))
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_group_id_whois_routes_validated_profile_owned_requests(self) -> None:
        """Preserve the group ID, profile, and timestamp in the dedicated WHOIS queue."""
        group_id = GroupID(b'abcd')

        for profile_name in ('Work', 'Family'):
            with self.subTest(profile=profile_name):
                profile  = nick_to_profile_pub_key(profile_name)
                datagram = DatagramWhoisGroupID(group_id, TIMESTAMP, profile)
                packet   = datagram.to_rep_rxp_bytes()

                result = dispatch_receiver_packet(self.queues, {}, packet)
                routed = self.queues.datagram_whois_group_ids.get_nowait()

                self.assertEqual(result, (TIMESTAMP, bytes(DatagramHeader.WHOIS_GROUP_ID),
                                          packet[1 + len(ts_to_bytes(TIMESTAMP)):], routed))
                self.assertIsInstance(routed, DatagramWhoisGroupID)
                self.assertEqual(routed.group_id, group_id)
                self.assertEqual(routed.profile_pub_key, profile)
                self.assertEqual(routed.to_rep_rxp_bytes(), packet)
                self.assertTrue(self.queues.datagram_whois_group_members.empty())
                self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_invalid_group_id_whois_is_reported_without_queueing_request(self) -> None:
        """Reject malformed lookup payloads before exposing them to Receiver GUI."""
        profile  = nick_to_profile_pub_key('Work')
        datagram = DatagramWhoisGroupID(GroupID(b'abcd'), TIMESTAMP, profile)
        payload  = datagram.to_rep_rxp_bytes()[1 + len(ts_to_bytes(TIMESTAMP)):]

        cases = (
            (payload[:-1],                            'invalid length'),
            (b'\x02' + payload,                        'invalid length'),
            (bytes(32) + payload[32:],                 'all zeroes'),
        )
        for malformed_payload, message in cases:
            with self.subTest(message=message):
                result = dispatch_receiver_packet(self.queues, {},
                                                   wire_packet(DatagramHeader.WHOIS_GROUP_ID, malformed_payload))

                self.assertIsNone(result)
                self.assertTrue(self.queues.datagram_whois_group_ids.empty())
                self.assertIn(message, self.queues.receiver_system_messages.get_nowait()[1])

    def test_file_fragments_report_unique_progress_and_complete_datagram(self) -> None:
        """Report cached fragment count and queue a file only after reassembly."""
        fragments = file_fragments()
        fragment_cache: dict[Any, list[DatagramFileMulticastFragment]] = {}

        for fragment in (fragments[0], fragments[2], fragments[1]):
            result = dispatch_receiver_packet(self.queues, fragment_cache, fragment.to_rep_rxp_bytes())
            self.assertIsNotNone(result)
            result_ts, result_header, result_payload, parsed_fragment = cast(tuple[Any, ...], result)
            self.assertEqual((result_ts, result_header, result_payload),
                             (TIMESTAMP, bytes(DatagramHeader.FILE),
                              fragment.to_rep_rxp_bytes()[1 + len(ts_to_bytes(TIMESTAMP)):]))
            self.assertEqual(
                [parsed_fragment.pub_key_contact,
                 parsed_fragment.packet_number,
                 parsed_fragment.packet_total,
                 parsed_fragment.payload_fragment],
                [fragment.pub_key_contact,
                 fragment.packet_number,
                 fragment.packet_total,
                 fragment.payload_fragment])

        updates = [
            self.queues.receiver_file_reception_progress.get_nowait()
            for _ in range(3)]
        self.assertEqual([current for _fragment, current in updates], [1, 2, 3])
        complete = self.queues.datagram_mc_files.get_nowait()
        self.assertEqual(complete.file_ct.ct_bytes, b'C' * 96)

    def test_full_progress_queue_does_not_interrupt_file_reassembly(self) -> None:
        """Complete a transfer even when the GUI cannot consume progress updates."""
        fragments = file_fragments()
        fragment_cache : MulticastFileFragmentDict = {}

        with mock.patch.object(self.queues.receiver_file_reception_progress, 'put_nowait',
                               side_effect=queue.Full) as progress:
            for fragment in fragments:
                result = dispatch_receiver_packet(self.queues, fragment_cache, fragment.to_rep_rxp_bytes())
                self.assertIsNotNone(result)

        self.assertEqual(progress.call_count, len(fragments))
        self.assertEqual(fragment_cache, {})
        complete = self.queues.datagram_mc_files.get_nowait()
        self.assertEqual(complete.file_ct.ct_bytes, b'C' * 96)
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_full_datagram_queue_discards_packet_with_resend_notice(self) -> None:
        """Report dropped command data without exposing its contents or a receipt."""
        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.DatagramReceiverCommand.from_rep_rxp_bytes',
                         return_value=object()),
              mock.patch.object(self.queues.datagram_commands, 'put_nowait', side_effect=queue.Full)):
            result = dispatch_receiver_packet(self.queues, {}, wire_packet(DatagramHeader.COMMAND, b'secret'))

        self.assertIsNone(result)
        self.assertTrue(self.queues.datagram_commands.empty())
        _timestamp, message = self.queues.receiver_system_messages.get_nowait()
        self.assertEqual(message, 'Warning: Receiver datagram queue is full; packet discarded. '
                                  'Resend missing packets from Source.')
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_full_system_message_queue_discards_diagnostic_without_printing(self) -> None:
        """Drop diagnostics silently when the system-message queue is full."""
        output = StringIO()
        with (mock.patch.object(self.queues.receiver_system_messages, 'put_nowait', side_effect=queue.Full),
              mock.patch('sys.stdout', output)):
            queue_system_message(self.queues, 'private diagnostic', TIMESTAMP)

        self.assertEqual(output.getvalue(), '')
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_file_trace_reports_fragments_and_completed_transfer(self) -> None:
        """Trace each received fragment and the completed Receiver queue handoff."""
        fragments = file_fragments()
        cache: dict[Any, list[DatagramFileMulticastFragment]] = {}

        with mock.patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}):
            for fragment in fragments:
                self.assertIsNotNone(dispatch_receiver_packet(
                    self.queues, cache, fragment.to_rep_rxp_bytes()))

        messages = [self.queues.receiver_system_messages.get_nowait()[1] for _ in range(4)]
        self.assertEqual(messages, [
            'E2E Receiver parsed file fragment 1/3',
            'E2E Receiver parsed file fragment 2/3',
            'E2E Receiver parsed file fragment 3/3',
            'E2E Receiver queued complete file',
        ])
        self.assertEqual(self.queues.datagram_mc_files.get_nowait().file_ct.ct_bytes, b'C' * 96)

    def test_rejects_bad_framing_unknown_header_and_timestamp(self) -> None:
        """Queue precise validation feedback without routing malformed input."""
        cases = (
            (wire_packet(b'?'), "Error: Received packet had unknown header b'?'."),
            (bytes(DatagramHeader.MESSAGE) + b'\xff' * len(ts_to_bytes(TIMESTAMP)) + b'x',
             'Error: Failed to decode timestamp in the received packet.'),
        )

        for packet, expected in cases:
            with self.subTest(expected=expected):
                with mock.patch(
                        'src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message') as system_message:
                    self.assertIsNone(dispatch_receiver_packet(self.queues, {}, packet))
                system_message.assert_called_once_with(self.queues, expected)

    def test_header_split_failure_is_reported(self) -> None:
        """Translate malformed field framing into a precise system message."""
        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.separate_headers', side_effect=ValueError),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message') as system_message):
            self.assertIsNone(dispatch_receiver_packet(self.queues, {}, b'malformed'))

        system_message.assert_called_once_with(self.queues, 'Error: Received packet incorrect number of headers.')

    def test_parser_failures_are_reported_without_queueing_payload(self) -> None:
        """Translate supported parser failures into Receiver system messages."""
        for error in (SoftError('soft'), ValidationError('invalid'), ValueError('value')):
            with (self.subTest(error=type(error).__name__),
                  mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.DatagramIncomingMessage') as parser,
                  mock.patch(
                      'src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message') as system_message):
                parser.from_rep_rxp_bytes.side_effect = error
                self.assertIsNone(dispatch_receiver_packet(self.queues, {}, wire_packet(DatagramHeader.MESSAGE)))
                system_message.assert_called_once_with(self.queues,
                                                       f'Error: Received packet payload failed validation. {error.args[0]}')
                self.assertTrue(self.queues.datagram_messages.empty())

    def test_defensive_dispatch_fallback_reports_validation_failure(self) -> None:
        """Report an accepted header that no longer matches a dispatch branch."""
        accepted_header = mock.MagicMock()
        accepted_header.__eq__.return_value = True
        branch_miss = mock.MagicMock()
        branch_miss.__eq__.return_value = False
        other_header = object()
        headers = SimpleNamespace(
            LOCAL_KEY=other_header,
            COMMAND=accepted_header,
            PASSTHROUGH_FILE=other_header,
            MESSAGE=other_header,
            CONTACT_STATUS=other_header,
            PROFILE_STATUS=other_header,
            WHOIS_GROUP_MEMBER=other_header,
            WHOIS_GROUP_ID=other_header,
            CLASSIFY_COMMIT=other_header,
            CLASSIFY_FILE_CANCEL=other_header,
            CLASSIFY_FILE_FRAGMENT=other_header,
            FILE=other_header)

        with mock.patch(
                'src.backend.receiver.process_gateway_dispatcher_rx.DatagramHeader',
                headers), \
                mock.patch(
                    'src.backend.receiver.process_gateway_dispatcher_rx.separate_headers',
                    return_value=(branch_miss, ts_to_bytes(TIMESTAMP), b'payload')), \
                mock.patch(
                    'src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message') as system_message:
            self.assertIsNone(
                dispatch_receiver_packet(self.queues, {}, b'packet'))

        system_message.assert_called_once_with(
            self.queues,
            'Error: Received packet payload failed validation. '
            f'Unknown header {branch_miss!r}.')
        self.assertTrue(self.queues.datagram_local_keys.empty())
        self.assertTrue(self.queues.datagram_commands.empty())
        self.assertTrue(self.queues.datagram_messages.empty())
        self.assertTrue(self.queues.datagram_contact_online_statuses.empty())
        self.assertTrue(self.queues.datagram_profile_online_statuses.empty())
        self.assertTrue(self.queues.datagram_whois_group_members.empty())
        self.assertTrue(self.queues.datagram_mc_files.empty())

    def test_system_message_preserves_timestamp_or_uses_current_time(self) -> None:
        """Queue explicit time and generate time only when the caller omits it."""
        queue_system_message(self.queues, 'explicit', TIMESTAMP)
        with mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.datetime') as current:
            current.now.return_value = TIMESTAMP + timedelta(seconds=1)
            queue_system_message(self.queues, 'implicit')

        self.assertEqual(
            [self.queues.receiver_system_messages.get_nowait() for _ in range(2)],
            [(TIMESTAMP, 'explicit'),
             (TIMESTAMP + timedelta(seconds=1), 'implicit')])


class TestGatewayDispatcherProcess(unittest.TestCase):
    """Test the long-running dispatcher through bounded iterations."""

    def setUp(self) -> None:
        """Create deterministic queues and a lightweight gateway."""
        self.queues = receiver_queues()
        self.gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(program_id=ProgramID.RX,
                                                                                           qubes=False,
                                                                                           session_serial_error_correction=False),
                                                                  detect_errors=mock.Mock())))

    def run_queued_packets(self) -> None:
        """Run production iterations through prepared input, then stop at exhaustion."""
        gateway_queue = self.queues.from_gwr_to_dispatcher_datagrams

        packets : list[tuple[datetime, bytes | SerialPacketDelivery]] = []
        for _ in range(gateway_queue.qsize()):
            packets.append(gateway_queue.get_nowait())

        with (mock.patch.object(gateway_queue, 'qsize', return_value=1),
              mock.patch.object(gateway_queue, 'get', side_effect=[*packets, RuntimeError('input exhausted')]),
              self.assertRaisesRegex(RuntimeError, 'input exhausted')):
            process_dispatcher(self.queues, self.gateway, BoolUnitTesting(False))

    def test_local_key_bypasses_counters_tracking_and_missing_packet_blockers(self) -> None:
        """Receive an unnumbered Local Key without altering the numbered stream."""
        ciphertext = LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT)
        datagram   = DatagramReceiverLocalKey(ciphertext)
        packet     = datagram.to_txp_rep_bytes()
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.return_value = packet

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.split_numbered_packet') as split,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received):
            process_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        self.assertEqual(self.queues.datagram_local_keys.get_nowait().local_key_ct.ct_bytes, ciphertext.ct_bytes)
        self.assertTrue(self.queues.packet_tracking_events.empty())
        split.assert_not_called()
        received.assert_not_called()

    def test_validated_serial_delivery_dispatches_without_repeating_error_detection(self) -> None:
        """Route the collector's validated command bytes and retain packet tracking."""
        payload = b'c' * CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD
        packet  = wire_packet(DatagramHeader.COMMAND, payload)

        delivery = SerialPacketDelivery(make_numbered_packet(1, packet), 100, 200)
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, delivery))

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              mock.patch.object(self.gateway, 'detect_errors') as detect_errors):
            process_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        detect_errors.assert_not_called()
        datagram = self.queues.datagram_commands.get_nowait()
        self.assertEqual(datagram.to_rep_rxp_bytes(), packet)
        self.assertTrue(self.queues.datagram_commands.empty())
        received.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 1,
                                         DatagramHeader.COMMAND, payload, datagram, ProgramID.RX)

    def test_corrupt_local_key_does_not_enter_numbered_packet_tracking(self) -> None:
        """Discard damaged bootstrap framing without inventing a packet ID or log row."""
        for qubes in (False, True):
            with self.subTest(qubes=qubes):
                self.gateway.settings.qubes = qubes
                corrupt = bytes(DatagramHeader.LOCAL_KEY) + b'invalid checksum'
                wire    = base64.b85encode(corrupt) if qubes else corrupt
                numbered = make_numbered_packet(1, b'packet')
                self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, wire))
                self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
                self.gateway.detect_errors.side_effect = (SoftError('Invalid local key frame.'), numbered)

                with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt',
                                 return_value=(None, None)) as tracked,
                      mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
                      mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message'),
                      mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                                 return_value=(TIMESTAMP, b'h', b'p', object()))):
                    process_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

                tracked.assert_not_called()
                received.assert_called_once()
                self.assertEqual(received.call_args.args[2], 1)
                self.assertTrue(self.queues.packet_tracking_events.empty())

    def test_local_key_passes_a_numbered_gap_without_changing_recovery(self) -> None:
        """Receive the bootstrap key and command three before missing command two."""
        command = wire_packet(DatagramHeader.COMMAND, b'c' * CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD)
        local_key = DatagramReceiverLocalKey(LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT))
        packets = (make_numbered_packet(1, command), make_numbered_packet(3, command),
                   local_key.to_txp_rep_bytes(), make_numbered_packet(2, command))
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'stop'))
        self.gateway.detect_errors.side_effect = (*packets, RuntimeError('stop'))

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_dispatcher(self.queues, self.gateway)

        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 3, 2])
        self.assertEqual(missed.call_args.args[2], 2)
        self.assertEqual(self.queues.datagram_commands.qsize(), 3)
        received_key = self.queues.datagram_local_keys.get_nowait()
        self.assertEqual(received_key.local_key_ct.ct_bytes, local_key.local_key_ct.ct_bytes)

    def test_clears_fragment_state_without_resetting_packet_order(self) -> None:
        """Discard stale file fragments without resetting packet order."""
        self.queues.replay_cache_clear.put(True)
        packets = (make_numbered_packet(1, b'packet'), make_numbered_packet(2, b'next'))
        for numbered_packet in (*packets, b'stop'):
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered_packet))
        self.gateway.detect_errors.side_effect = (*packets, RuntimeError('stop'))
        datagram = object()

        def dispatch_packet(_queues        : RxQueue,
                            fragment_cache : dict[Any, Any],
                            packet         : bytes,
                            ) -> tuple[datetime, bytes, bytes, object]:
            """Leave one incomplete file, then verify the clear releases it."""
            self.assertEqual(fragment_cache, {})
            if packet == b'packet':
                cache_file_fragment(fragment_cache, file_fragments()[0])
                self.assertTrue(fragment_cache)
                self.queues.replay_cache_clear.put(True)
            return TIMESTAMP, b'h', b'p', datagram

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         side_effect=dispatch_packet) as dispatch,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              self.assertRaisesRegex(RuntimeError, 'stop')):
            process_dispatcher(self.queues, self.gateway)

        self.assertEqual(dispatch.call_args_list,
                         [mock.call(self.queues, {}, b'packet'), mock.call(self.queues, {}, b'next')])
        self.assertEqual(received.call_args_list,
                         [mock.call(self.queues.packet_tracking_events, TIMESTAMP, number, b'h', b'p', datagram,
                                    ProgramID.RX) for number in (1, 2)])

    def test_real_error_correction_and_parser_recover_after_a_malformed_datagram(self) -> None:
        """Skip invalid framing, repair serial damage, and route the real local-key datagram."""
        gateway = Gateway.__new__(Gateway)
        gateway.settings = cast(GatewaySettings, cast(object, SimpleNamespace(program_id=ProgramID.RX, qubes=False,
                                                                             session_serial_error_correction=2)))
        gateway.rs = RSCodec(4)
        local_key = b'k' * CompoundFieldLength.LOCAL_KEY_CT
        packet  = bytes(DatagramHeader.LOCAL_KEY) + local_key
        damaged = bytearray(gateway.add_error_correction(packet))
        damaged[0] ^= 0xff
        damaged[-1] ^= 0xff
        malformed = make_numbered_packet(1, b'invalid datagram')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, gateway.add_error_correction(malformed)))
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, bytes(damaged)))

        received_at = datetime.now()
        with mock.patch.object(dispatcher, emit_receiver_received.__name__) as received:
            process_dispatcher(self.queues, gateway, BoolUnitTesting(True))

        parsed = self.queues.datagram_local_keys.get_nowait()
        self.assertIsInstance(parsed, DatagramReceiverLocalKey)
        self.assertEqual(parsed.local_key_ct.ct_bytes, local_key)
        self.assertGreaterEqual(parsed.ts, received_at)
        self.assertLessEqual(parsed.ts, datetime.now())
        self.assertTrue(self.queues.datagram_local_keys.empty())
        self.assertTrue(self.queues.datagram_commands.empty())
        self.assertTrue(self.queues.datagram_messages.empty())
        self.assertTrue(self.queues.from_gwr_to_dispatcher_datagrams.empty())
        received.assert_not_called()

    def test_known_corruption_tracks_gap_and_delivers_later_packet(self) -> None:
        """Report corrupt and missing IDs while delivering later traffic immediately."""
        packets = [b'corrupt', make_numbered_packet(4, b'packet'), make_numbered_packet(2, b'recovered')]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.side_effect = (SoftError('damaged'), *packets[1:])

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt',
                         return_value=(2, None)),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message') as message,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received):
            self.run_queued_packets()

        message.assert_called_once_with(self.queues, 'damaged')
        missed.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 3, ProgramID.RX)
        self.assertEqual([call.args[2] for call in routed.call_args_list], [b'packet', b'recovered'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [4, 2])

    def test_unknown_corruption_is_reconciled_without_blocking(self) -> None:
        """Resolve an unknown corrupt ID while delivering later packets immediately."""
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'corrupt'))

        numbered = make_numbered_packet(3, b'packet')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
        self.gateway.detect_errors.side_effect = (SoftError('unknown'), numbered)

        datagram = object()

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt',
                         return_value=(None, b'correlation')),
              mock.patch(
                  'src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt_packet_id') as assigned,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message'),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', datagram)) as dispatch,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received')):
            process_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        assigned.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 2, b'correlation', ProgramID.RX)
        dispatch.assert_called_once_with(self.queues, {}, b'packet')

    def test_late_copy_dispatches_while_another_gap_remains(self) -> None:
        """Deliver later traffic and a recovered packet before the remaining gap."""
        packets = [make_numbered_packet(number, payload) for number, payload in
                   ((1, b'one'), (4, b'four'), (2, b'two'))]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.side_effect = packets

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            self.run_queued_packets()

        self.assertEqual([call.args[2] for call in routed.call_args_list], [b'one', b'four', b'two'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 4, 2])
        self.assertEqual([call.args[2] for call in missed.call_args_list], [2, 3])

    def test_production_iterations_cover_ordering_and_duplicates(self) -> None:
        """Deliver late copies, discard repeats, and advance ordered/skipped IDs."""
        packets = [make_numbered_packet(number, payload) for number, payload in ((1, b'one'),
                                                                                 (3, b'three'),
                                                                                 (2, b'two'),
                                                                                 (2, b'two'),
                                                                                 (1, b'late'),
                                                                                 (4, b'four'),
                                                                                 (6, b'six'))]
        gateway_queue = mock.Mock()
        gateway_queue.qsize.side_effect = [1, 1, 1, 1, 1, 1, 1, 0]
        gateway_queue.get.side_effect = [(TIMESTAMP + timedelta(seconds=index), packet)
                                         for index, packet in enumerate(packets)] + [RuntimeError('stop')]

        self.queues.from_gwr_to_dispatcher_datagrams = gateway_queue
        self.gateway.detect_errors.side_effect = packets
        datagram = object()

        def dispatch(_queues: Any, _cache: Any, packet: bytes) -> Any:
            """Expose routing order and suppress metadata for the final packet."""
            if packet == b'six':
                return None
            return TIMESTAMP, b'h', packet, datagram

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         side_effect=dispatch) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received'),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed'),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message'),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.time.sleep') as sleep):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_dispatcher(
                    self.queues, self.gateway, BoolUnitTesting(False))

        sleep.assert_called_once_with(0.01)
        self.assertEqual([item.args[2] for item in routed.call_args_list],
                         [b'one', b'three', b'two', b'four', b'six'])

    def test_missing_id_budget_rejects_jump_until_prior_gaps_are_filled(self) -> None:
        """Keep discarded packets replayable and free missing-ID capacity on resend."""
        packets = [make_numbered_packet(number, payload) for number, payload in
                   ((1, b'one'), (4, b'four'), (6, b'six'), (2, b'two'), (3, b'three'), (6, b'six'))]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        cast(mock.Mock, self.gateway.detect_errors).side_effect = packets

        limits = SimpleNamespace(HASH_WINDOW_SIZE            = ReplayLimits.HASH_WINDOW_SIZE,
                                 RECEIVER_MISSING_PACKET_MAX = 2)
        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.ReplayLimits', limits),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received'),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            self.run_queued_packets()

        self.assertEqual([call.args[2] for call in routed.call_args_list],
                         [b'one', b'four', b'two', b'three', b'six'])
        self.assertEqual([call.args[2] for call in missed.call_args_list], [2, 3, 5])
        _timestamp, message = self.queues.receiver_system_messages.get_nowait()
        self.assertEqual(message, 'Warning! Discarded Relay packet 6: '
                                  'missing-packet tracking limit exceeded. '
                                  'Resend missing packets or restart Receiver to reset tracking.')
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_later_packets_are_delivered_once_before_gap_recovery(self) -> None:
        """Deliver through a gap and suppress the later duplicate after recovery."""
        packets = [make_numbered_packet(number, payload) for number, payload in
                   ((1, b'one'), (3, b'three'), (4, b'four'), (2, b'two'), (4, b'four'))]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.side_effect = packets

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            self.run_queued_packets()

        self.assertEqual([call.args[2] for call in routed.call_args_list], [b'one', b'three', b'four', b'two'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 3, 4, 2])
        missed.assert_called_once_with(self.queues.packet_tracking_events, TIMESTAMP, 2, ProgramID.RX)
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_file_and_message_packets_are_delivered_through_gaps_without_caching(self) -> None:
        """Deliver both traffic kinds immediately and suppress repeated wire packets."""
        file_packet    = bytes(DatagramHeader.FILE) + b'file'
        message_packet = bytes(DatagramHeader.MESSAGE) + b'text'

        numbered_payloads = ((1, b'one'), (3, file_packet), (4, message_packet), (5, file_packet),
                             (6, message_packet), (2, b'two'), (5, file_packet), (6, message_packet),
                             (8, file_packet), (9, message_packet), (7, b'seven'))
        packets = [make_numbered_packet(number, payload) for number, payload in numbered_payloads]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.side_effect = packets

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            self.run_queued_packets()

        self.assertEqual([call.args[2] for call in routed.call_args_list],
                         [b'one', file_packet, message_packet, file_packet, message_packet, b'two',
                          file_packet, message_packet, b'seven'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 3, 4, 5, 6, 2, 8, 9, 7])
        self.assertEqual([call.args[2] for call in missed.call_args_list], [2, 7])
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_large_gap_emits_missing_rows_without_blocking_delivery(self) -> None:
        """Report each missing packet and deliver the later packet immediately."""
        packets = [make_numbered_packet(1, b'one'), make_numbered_packet(13, b'thirteen')]
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        self.gateway.detect_errors.side_effect = packets

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received') as received,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed') as missed):
            self.run_queued_packets()

        self.assertEqual([call.args[2] for call in routed.call_args_list], [b'one', b'thirteen'])
        self.assertEqual([call.args[2] for call in received.call_args_list], [1, 13])
        self.assertEqual([call.args[2] for call in missed.call_args_list], list(range(2, 13)))
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_unknown_corruption_limit_warns_once_until_observations_are_matched(self) -> None:
        """Evict oldest correlations at capacity and rearm the warning after recovery."""
        packets = [b'corrupt'] * 4 + [make_numbered_packet(1, b'one'), make_numbered_packet(4, b'four')]
        packets += [b'corrupt'] * 3
        for packet in packets:
            self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, packet))
        cast(mock.Mock, self.gateway.detect_errors).side_effect = (
            [SoftError('damaged', output=False) for _ in range(4)]
            + packets[4:6]
            + [SoftError('damaged', output=False) for _ in range(3)])

        correlations = [bytes([number]) * 16 for number in range(7)]
        limits = SimpleNamespace(HASH_WINDOW_SIZE            = ReplayLimits.HASH_WINDOW_SIZE,
                                 RECEIVER_MISSING_PACKET_MAX = 2)
        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.ReplayLimits', limits),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt',
                         side_effect=[(None, value) for value in correlations]),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt_packet_id') as assigned,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())) as routed,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received'),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_missed')):
            self.run_queued_packets()

        self.assertEqual([call.args[2] for call in routed.call_args_list], [b'one', b'four'])
        self.assertEqual([call.args[2:4] for call in assigned.call_args_list],
                         [(2, correlations[2]), (3, correlations[3])])
        messages = []
        while not self.queues.receiver_system_messages.empty():
            messages.append(self.queues.receiver_system_messages.get_nowait()[1])
        warning = ('Warning! Unknown corrupt-packet tracking limit exceeded. '
                   'Oldest corrupt observations will no longer be matched to '
                   'packet numbers as newer observations replace them.')
        self.assertEqual(messages.count(warning), 2)
        self.assertEqual(messages.count('damaged'), 7)
        self.assertTrue(self.queues.receiver_system_messages.empty())

    def test_corruption_without_identity_is_only_reported(self) -> None:
        """Report corruption that exposes neither an ID nor a deferred correlation."""
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, b'corrupt'))
        numbered = make_numbered_packet(1, b'packet')
        self.queues.from_gwr_to_dispatcher_datagrams.put((TIMESTAMP, numbered))
        self.gateway.detect_errors.side_effect = (SoftError('unidentified'), numbered)

        with (mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_corrupt',
                         return_value=(None, None)),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.queue_system_message') as message,
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.dispatch_receiver_packet',
                         return_value=(TIMESTAMP, b'h', b'p', object())),
              mock.patch('src.backend.receiver.process_gateway_dispatcher_rx.emit_receiver_received')):
            process_dispatcher(self.queues, self.gateway, BoolUnitTesting(True))

        message.assert_called_once_with(self.queues, 'unidentified')


if __name__ == '__main__':
    unittest.main()
