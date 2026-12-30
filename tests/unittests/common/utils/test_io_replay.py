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

import tempfile
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import SoftError
from src.common.statics import CompoundFieldLength, DatagramHeader, FieldLength, ProgramID, ReplayLimits
from src.common.types_custom import BoolRequireResends, IntAutoreplayTimes
from src.common.utils import io_replay
from src.common.utils.io import get_working_dir
from tests.utils import TFCTestCase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NAMESPACE = 'tx'


class ReplayCacheTestCase(TFCTestCase):
    """Provide an isolated application working directory for every test."""

    def setUp(self) -> None:
        """Redirect cache paths to a unique temporary directory."""
        self.runtime_directory = tempfile.TemporaryDirectory(prefix='tfc-replay-test-')
        self.working_dir       = Path(self.runtime_directory.name)
        working_dir            = mock.patch.object(io_replay, get_working_dir.__name__, return_value=str(self.working_dir))
        working_dir.start()
        self.addCleanup(working_dir.stop)
        self.addCleanup(self.runtime_directory.cleanup)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Paths and Packets                              │
# └───────────────────────────────────────────────────────────────────────────┘

class TestReplayCachePaths(ReplayCacheTestCase):
    """Test cache names, namespaces, and numbered packet framing."""

    def test_packet_file_names_round_trip_only_valid_packet_numbers(self) -> None:
        """Use zero-padded packet names and ignore unrelated cache entries."""
        self.assertEqual(io_replay._packet_file_name(7), '00000000000000000007.pkt')

        for name, expected in (('00000000000000000007.pkt', 7),
                               ('7.pkt',                    7),
                               ('.pkt',                     None),
                               ('seven.pkt',                None),
                               ('7.msg',                    None)):
            with self.subTest(name=name):
                self.assertEqual(io_replay._packet_number_from_name(name), expected)

    def test_namespace_directories_create_separate_cache_roots(self) -> None:
        """Create each cache type below the configured working directory."""
        expected_paths = ((io_replay.outgoing_datagram_dir,   io_replay.OUTGOING_DIR_NAME),
                          (io_replay.incoming_datagram_dir,   io_replay.INCOMING_DIR_NAME),
                          (io_replay.received_file_cache_dir, io_replay.FILE_CACHE_DIR_NAME))

        for directory_function, directory_name in expected_paths:
            with self.subTest(directory=directory_name):
                cache_dir = directory_function(NAMESPACE)
                self.assertEqual(cache_dir, self.working_dir / directory_name / NAMESPACE)
                self.assertTrue(cache_dir.is_dir())

    def test_numbered_packets_preserve_the_integer_header_and_payload(self) -> None:
        """Round-trip packet numbers through the fixed-width wire header."""
        packet_number = 123
        payload       = b'ciphertext'

        packet = io_replay.make_numbered_packet(packet_number, payload)

        self.assertEqual(packet, packet_number.to_bytes(FieldLength.ENCODED_INTEGER) + payload)
        self.assertEqual(io_replay.split_numbered_packet(packet), (packet_number, payload))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Packet Storage                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestReplayPacketStorage(ReplayCacheTestCase):
    """Test durable packet counters, cache maintenance, and retrieval."""

    def test_first_packet_number_starts_at_one_in_an_empty_namespace(self) -> None:
        """Start a new namespace with the first positive packet number."""
        self.assertEqual(io_replay.allocate_packet_number('empty'), 1)

    def test_packet_number_allocation_recovers_from_cache_then_persists_counter(self) -> None:
        """Lock and sync a counter continued from the newest cached packet."""
        io_replay.cache_outgoing_packet(NAMESPACE, 4, b'cached')

        with mock.patch.object(io_replay.fcntl, 'flock') as flock, \
                mock.patch.object(io_replay.os, 'fsync') as fsync:
            self.assertEqual(io_replay.allocate_packet_number(NAMESPACE), 5)
            self.assertEqual(io_replay.allocate_packet_number(NAMESPACE), 6)

        counter_path = io_replay.outgoing_datagram_dir(NAMESPACE) / io_replay.COUNTER_FILE_NAME
        self.assertEqual(counter_path.read_bytes(), b'6')
        self.assertEqual(flock.call_args_list,
                         [mock.call(mock.ANY, io_replay.fcntl.LOCK_EX),
                          mock.call(mock.ANY, io_replay.fcntl.LOCK_UN),
                          mock.call(mock.ANY, io_replay.fcntl.LOCK_EX),
                          mock.call(mock.ANY, io_replay.fcntl.LOCK_UN)])
        self.assertEqual(fsync.call_count, 2)

    def test_packet_caches_write_payloads_and_trim_only_numbered_packets(self) -> None:
        """Retain newest packet files while leaving unrelated entries untouched."""
        with mock.patch.object(io_replay.os, 'fsync') as fsync, \
                mock.patch.object(io_replay, 'trim_packet_cache', wraps=io_replay.trim_packet_cache) as trim:
            io_replay.cache_outgoing_packet(NAMESPACE, 1, b'outgoing')
            io_replay.cache_incoming_packet(NAMESPACE, 2, b'incoming')

        outgoing_dir = io_replay.outgoing_datagram_dir(NAMESPACE)
        incoming_dir = io_replay.incoming_datagram_dir(NAMESPACE)
        self.assertEqual(trim.call_args_list,
                         [mock.call(outgoing_dir, ReplayLimits.OUTGOING_DATAGRAM_CACHE_SIZE),
                          mock.call(incoming_dir, ReplayLimits.OUTGOING_DATAGRAM_CACHE_SIZE)])
        self.assertEqual(fsync.call_count, 2)

        (outgoing_dir / 'note.txt').write_bytes(b'keep')
        (outgoing_dir / 'subdirectory').mkdir()
        (outgoing_dir / io_replay._packet_file_name(3)).write_bytes(b'newest')

        io_replay.trim_packet_cache(outgoing_dir, 1)

        self.assertFalse((outgoing_dir / io_replay._packet_file_name(1)).exists())
        self.assertTrue(( outgoing_dir / io_replay._packet_file_name(3)).is_file())
        self.assertTrue((outgoing_dir / 'note.txt').is_file())
        self.assertTrue((outgoing_dir / 'subdirectory').is_dir())
        self.assertEqual(incoming_dir.joinpath(io_replay._packet_file_name(2)).read_bytes(), b'incoming')

    def test_cached_packet_queries_sort_numbers_and_report_missing_packets(self) -> None:
        """Retrieve numbered cache entries in deterministic replay order."""
        cache_dir = io_replay.outgoing_datagram_dir(NAMESPACE)
        payload   = DatagramHeader.COMMAND + bytes(CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD)
        packets   = {number: io_replay.make_numbered_packet(number, payload) for number in (9, 2, 12)}
        for packet_number in (9, 2, 12):
            (cache_dir / io_replay._packet_file_name(packet_number)).write_bytes(packets[packet_number])
        (cache_dir / 'ignore.msg').write_bytes(b'ignore')

        self.assertEqual(io_replay.packet_numbers_from_cache(NAMESPACE), [2, 9, 12])
        self.assertEqual(io_replay.load_cached_outgoing_packet(NAMESPACE, 2), packets[2])

        with self.assertRaises(SoftError) as context:
            io_replay.load_cached_outgoing_packet(NAMESPACE, 7)
        self.assertEqual(context.exception.message, 'Error: Outgoing packet 7 was not cached.')
        self.assertTrue(context.exception.clear_before)

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Cache Retention Policy                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestReplayCacheRetention(ReplayCacheTestCase):
    """Test cache-policy decisions and clearing behavior."""

    def test_gateway_packets_are_cached_for_each_replay_requirement(self) -> None:
        """Cache packets for manual resends, required resends, or finite repeats."""
        cases = ((False, False, BoolRequireResends(False), IntAutoreplayTimes(1)),
                 (True,  False, BoolRequireResends(True),  IntAutoreplayTimes(1)),
                 (True,  False, BoolRequireResends(False), IntAutoreplayTimes(2)),
                 (True,  True,  BoolRequireResends(False), IntAutoreplayTimes(1)))

        for expected, manual_resends, require_resends, autoreplay_times in cases:
            with self.subTest(expected         = expected,
                              manual_resends   = manual_resends,
                              require_resends  = require_resends,
                              autoreplay_times = autoreplay_times):
                self.assertEqual(io_replay.should_cache_gateway_packets(
                    require_resends,
                    autoreplay_times,
                    manual_resends=manual_resends),
                    expected)

    def test_clear_operations_preserve_counters_and_optionally_received_files(self) -> None:
        """Clear replay ciphertext by direction without deleting protected counter state."""
        outgoing_dir = io_replay.outgoing_datagram_dir(NAMESPACE)
        incoming_dir = io_replay.incoming_datagram_dir(NAMESPACE)
        file_dir     = io_replay.received_file_cache_dir(NAMESPACE)

        (outgoing_dir / io_replay.COUNTER_FILE_NAME).write_bytes(b'4')
        (outgoing_dir / io_replay._packet_file_name(4)).write_bytes(b'outgoing')
        (outgoing_dir / 'preserved-directory').mkdir()
        (incoming_dir / io_replay._packet_file_name(5)).write_bytes(b'incoming')
        (file_dir     / 'a.msg').write_bytes(b'file')

        self.assertEqual(io_replay.clear_cached_send_data(NAMESPACE), 1)
        self.assertTrue((outgoing_dir / io_replay.COUNTER_FILE_NAME).is_file())
        self.assertTrue((outgoing_dir / 'preserved-directory').is_dir())
        self.assertEqual(io_replay.clear_cached_receive_data(NAMESPACE, clear_files=False), 1)
        self.assertTrue((file_dir / 'a.msg').is_file())
        self.assertEqual(io_replay.clear_cached_receive_data(NAMESPACE, clear_files=True), 1)
        self.assertFalse((file_dir / 'a.msg').exists())

        (outgoing_dir / 'old.pkt')     .write_bytes(b'outgoing')
        (outgoing_dir / 'old.pkt.meta').write_bytes(b'history')
        (incoming_dir / 'old.pkt')    .write_bytes(b'incoming')
        contact_dir = file_dir / 'contact'
        contact_dir.mkdir()
        (contact_dir / 'a.msg').write_bytes(b'file')

        self.assertEqual(io_replay.clear_packet_cache(NAMESPACE), 4)
        self.assertEqual((outgoing_dir / io_replay.COUNTER_FILE_NAME).read_bytes(), b'4')
        self.assertFalse((outgoing_dir / 'old.pkt').exists())
        self.assertFalse((outgoing_dir / 'old.pkt.meta').exists())
        self.assertFalse((incoming_dir / 'old.pkt').exists())
        self.assertFalse((contact_dir / 'a.msg').exists())

    def test_packet_history_clear_removes_only_display_metadata(self) -> None:
        """Delete packet-history rows while preserving replay ciphertext and directories."""
        outgoing_dir = io_replay.outgoing_datagram_dir(NAMESPACE)
        incoming_dir = io_replay.incoming_datagram_dir(NAMESPACE)
        (outgoing_dir / 'outgoing.pkt.meta').write_bytes(b'metadata')
        (outgoing_dir / 'outgoing.pkt').write_bytes(b'ciphertext')
        (outgoing_dir / 'directory.pkt.meta').mkdir()
        (incoming_dir / 'incoming.pkt.meta').write_bytes(b'metadata')

        self.assertEqual(io_replay.clear_packet_history(NAMESPACE), 2)
        self.assertTrue((outgoing_dir / 'outgoing.pkt').is_file())
        self.assertTrue((outgoing_dir / 'directory.pkt.meta').is_dir())

    def test_receive_cache_clear_does_not_follow_directory_symlinks(self) -> None:
        """Preserve files outside the cache when a contact directory is a symlink."""
        outside_dir = self.working_dir / 'outside'
        outside_dir.mkdir()
        protected_file = outside_dir / 'a.msg'
        protected_file.write_bytes(b'preserve')

        link = io_replay.received_file_cache_dir(NAMESPACE) / 'contact'
        link.symlink_to(outside_dir, target_is_directory=True)

        self.assertEqual(io_replay.clear_cached_receive_data(NAMESPACE, clear_files=True), 0)
        self.assertTrue(link.is_symlink())
        self.assertEqual(protected_file.read_bytes(), b'preserve')

    def test_packet_history_clear_tolerates_directory_and_unlink_errors(self) -> None:
        """Continue clearing when a cache cannot be listed or one row cannot be removed."""
        unavailable_dir = MagicMock()
        unavailable_dir.iterdir.side_effect = OSError
        failing_metadata = MagicMock()
        failing_metadata.is_file.return_value = True
        failing_metadata.name = 'failed.pkt.meta'
        failing_metadata.unlink.side_effect = OSError
        available_dir = MagicMock()
        available_dir.iterdir.return_value = [failing_metadata]
        with mock.patch.object(io_replay, 'outgoing_datagram_dir', return_value=unavailable_dir), \
                mock.patch.object(io_replay, 'incoming_datagram_dir', return_value=available_dir):
            self.assertEqual(io_replay.clear_packet_history(NAMESPACE), 0)
        failing_metadata.unlink.assert_called_once_with(missing_ok=True)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Presentation                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestReplayPresentation(unittest.TestCase):
    """Test replay-facing packet-number formatting."""

    def test_missing_packet_numbers_are_sorted_deduplicated_and_comma_separated(self) -> None:
        """Produce a stable warning string for empty and unordered inputs."""
        self.assertEqual(io_replay.format_missing_packet_numbers([9, 2, 9, 7]), '2, 7, 9')
        self.assertEqual(io_replay.format_missing_packet_numbers([]), '')


class TestRelayEncryptedCache(ReplayCacheTestCase):
    """Test authenticated Relay storage and rejection of corrupt cache records."""

    def test_encryption_requires_key_and_rejects_corruption(self) -> None:
        """Require the bootstrap key and authenticate every Relay cache read."""
        key = BufferKey()
        ciphertext = io_replay.encrypt_relay_cache(ProgramID.RP, b'packet', key)
        self.assertNotEqual(ciphertext, b'packet')
        self.assertEqual(io_replay.decrypt_relay_cache(ProgramID.RP, ciphertext, key), b'packet')
        for operation in (io_replay.encrypt_relay_cache, io_replay.decrypt_relay_cache):
            with self.assertRaises(SoftError):
                operation(ProgramID.RP, b'packet', None)
        with self.assertRaises(ValueError):
            io_replay.decrypt_relay_cache(ProgramID.RP, b'invalid', key)
        with self.assertRaises(SoftError):
            io_replay.allocate_packet_number(ProgramID.RP)

    def test_invalid_counters_are_preserved(self) -> None:
        """Reject malformed counters, leading zeros, exhaustion, and failed authentication."""
        for value in (b'invalid', b'01', str(2 ** 64 - 1).encode()):
            path = io_replay.outgoing_datagram_dir(NAMESPACE) / io_replay.COUNTER_FILE_NAME
            path.write_bytes(value)
            with self.assertRaises(SoftError):
                io_replay.allocate_packet_number(NAMESPACE)
            self.assertEqual(path.read_bytes(), value)
        path = io_replay.outgoing_datagram_dir(ProgramID.RP) / io_replay.COUNTER_FILE_NAME
        path.write_bytes(b'corrupt')
        with self.assertRaises(SoftError):
            io_replay.allocate_packet_number(ProgramID.RP, BufferKey())
        path.unlink()
        key = BufferKey()
        self.assertEqual(io_replay.allocate_packet_number(ProgramID.RP, key), 1)
        self.assertEqual(io_replay.allocate_packet_number(ProgramID.RP, key), 2)

    def test_incoming_relay_excludes_bootstrap_and_invalid_profile_setup(self) -> None:
        """Keep key delivery and malformed setup records off diagnostic storage."""
        for header in (DatagramHeader.LOCAL_KEY, DatagramHeader.RELAY_BUFFER_KEY,
                       io_replay.RELAY_SETUP_PACKET_HEADER):
            io_replay.cache_incoming_packet(ProgramID.RP, 1, io_replay.make_numbered_packet(1, header))
        self.assertEqual(list(io_replay.incoming_datagram_dir(ProgramID.RP).iterdir()), [])
        key = BufferKey()
        packet = io_replay.make_numbered_packet(2, DatagramHeader.COMMAND + b'opaque')
        io_replay.cache_incoming_packet(ProgramID.RP, 2, packet, key)
        path = io_replay.incoming_datagram_dir(ProgramID.RP) / io_replay._packet_file_name(2)
        self.assertEqual(key.auth_and_decrypt(path.read_bytes()), packet)

    def test_contact_file_caches_clear_nested_copies(self) -> None:
        """Clear legacy encrypted file copies under the namespace lock."""
        key = BufferKey()
        contact_dir = io_replay.received_file_cache_dir(ProgramID.RP) / 'contact'
        contact_dir.mkdir()
        path = contact_dir / 'a.msg'
        path.write_bytes(key.encrypt_and_sign(b'file'))
        self.assertEqual(key.auth_and_decrypt(path.read_bytes()), b'file')
        self.assertEqual(io_replay.clear_cached_receive_data(ProgramID.RP, clear_files=True), 1)
        self.assertFalse(path.exists())

    def test_relay_outgoing_round_trip_and_invalid_entry(self) -> None:
        """Validate decrypted Relay packets and reject corrupt cached entries."""
        key = BufferKey()
        timestamp = int('2026102912345612').to_bytes(FieldLength.TIMESTAMP_LONG)
        packet = io_replay.make_numbered_packet(1, DatagramHeader.COMMAND + timestamp
                                               + bytes(CompoundFieldLength.COMMAND_DATAGRAM_PAYLOAD))
        io_replay.cache_outgoing_packet(ProgramID.RP, 1, packet, key)
        self.assertEqual(io_replay.load_cached_outgoing_packet(ProgramID.RP, 1, key), packet)
        io_replay.cache_outgoing_packet(ProgramID.RP, 2, b'invalid', key)
        with self.assertRaises(SoftError):
            io_replay.load_cached_outgoing_packet(ProgramID.RP, 2, key)

    def test_cached_reads_reject_oversized_files_and_growth(self) -> None:
        """Bound reads before allocation and reject growth after checking file size."""
        for namespace in (ProgramID.TX, ProgramID.RP):
            path = io_replay.outgoing_datagram_dir(namespace) / io_replay._packet_file_name(1)
            path.write_bytes(io_replay.make_numbered_packet(1, DatagramHeader.COMMAND))
            with mock.patch.object(io_replay.os, 'fstat', return_value=SimpleNamespace(st_size=10 ** 12)), \
                    self.assertRaises(SoftError):
                io_replay.load_cached_outgoing_packet(namespace, 1, BufferKey())
            with mock.patch('src.common.utils.io_replay.cached_packet_size_limit', return_value=1), \
                    self.assertRaises(SoftError):
                io_replay.load_cached_outgoing_packet(namespace, 1, BufferKey())
            with mock.patch('builtins.open', mock.mock_open(read_data=b'x' * 100)), \
                    mock.patch.object(io_replay.os, 'fstat', return_value=SimpleNamespace(st_size=0)), \
                    mock.patch('src.common.utils.io_replay.QubesLimits', RECEIVER_RECORD_BYTES=1), \
                    mock.patch.object(io_replay, '_cached_packet_read_limit', return_value=1), \
                    self.assertRaises(SoftError):
                io_replay.load_cached_outgoing_packet(namespace, 1, BufferKey())
        key = BufferKey()
        io_replay.cache_outgoing_packet(ProgramID.RP, 1, b'oversized', key)
        with mock.patch('src.common.utils.io_replay.cached_packet_size_limit', return_value=1), self.assertRaises(SoftError):
            io_replay.load_cached_outgoing_packet(ProgramID.RP, 1, key)
