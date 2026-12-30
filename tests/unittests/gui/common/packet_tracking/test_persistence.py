"""Test display-safe packet sidecars and recovery from realistic storage failures.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import json
import os
import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.common.statics import ProgramID
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.common.utils.io_replay import incoming_datagram_dir, outgoing_datagram_dir
from src.gui.common.packet_tracking.persistence import (
    load_persisted_packet_tracking_rows,
    PACKET_TRACKING_METADATA_SUFFIX,
    persist_packet_tracking_event,
)

NOW = datetime(2026, 9, 22, 15, 30)


class TestPacketTrackingPersistence(unittest.TestCase):
    """Use isolated replay directories, mocking only filesystem failure boundaries."""

    def setUp(self) -> None:
        """Route all real cache directory operations into a temporary working directory."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        working_dir = patch('src.common.utils.io_replay.get_working_dir', return_value=str(self.root))
        working_dir.start()
        self.addCleanup(working_dir.stop)
        self.direction = PacketDirection.RECEIVER_FROM_RELAY
        self.metadata = PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.FROM,
                                                'Alice', 'alice', 'private-alice.onion')
        self.event = PacketTrackingEvent(self.direction, PacketStatus.RECEIVED, NOW, 41, self.metadata,
                                         1, 3, correlation_id=b'alice-correlation')

    @staticmethod
    def cache(namespace: str = 'alice') -> Path:
        """Return the real incoming cache used by ordinary test events."""
        return incoming_datagram_dir(namespace)

    @staticmethod
    def record(**changes: object) -> dict[str, object]:
        """Create an ordinary valid sidecar, with explicit malformed fields when requested."""
        record: dict[str, object] = {'direction': PacketDirection.RECEIVER_FROM_RELAY.value,
                                     'timestamp': NOW.isoformat(), 'packet_id': 41, 'packet_type': 'Message',
                                     'traffic_direction': 'From', 'nick': 'Alice', 'src_dst': 'alice',
                                     'status': 'Received', 'progress': '1/3'}
        record.update(changes)
        return record

    def write_record(self, name: str, record: object) -> Path:
        """Write an external sidecar through the filesystem rather than mocking its decoder."""
        path = self.cache() / f'{name}{PACKET_TRACKING_METADATA_SUFFIX}'
        path.write_text(json.dumps(record), encoding='utf-8')
        return path

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_round_trip_keeps_stream_namespace_and_display_identity_separate(self) -> None:
        """Restore each packet from its own program and direction without persisting full addresses."""
        for index, direction in enumerate(PacketDirection):
            with self.subTest(direction=direction):
                namespace = f'profile-{index}'
                metadata = replace(self.metadata, nick=f'Contact {index}', src_dst=f'short-{index}')
                event = replace(self.event, direction=direction, metadata=metadata, packet_id=41 + index)
                persist_packet_tracking_event(namespace, event)
                rows = load_persisted_packet_tracking_rows(namespace, direction)
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual((row.packet_id, row.timestamp, row.packet_type, row.direction,
                                  row.nick, row.src_dst, row.status, row.progress),
                                 (41 + index, NOW, 'Message', 'From', f'Contact {index}', f'short-{index}', 'Received', '1/3'))
                self.assertFalse(row.shadow_row)
                self.assertFalse(row.corrupt_row)
                cache = (outgoing_datagram_dir(namespace) if direction in
                         (PacketDirection.TX_TO_RELAY, PacketDirection.RELAY_TO_DESTINATION)
                         else incoming_datagram_dir(namespace))
                paths = list(cache.glob(f'*{PACKET_TRACKING_METADATA_SUFFIX}'))
                self.assertEqual(len(paths), 1)
                self.assertEqual(paths[0].name, f'{41 + index:020d}{PACKET_TRACKING_METADATA_SUFFIX}')
                text = paths[0].read_text(encoding='utf-8')
                self.assertNotIn('private-alice.onion', text)
                self.assertNotIn('version', json.loads(text))
                self.assertEqual(json.loads(text)['correlation_id'], b'alice-correlation'.hex())
                self.assertEqual(list(cache.glob('*.tmp')), [])
                self.assertEqual(load_persisted_packet_tracking_rows('different-profile', direction), [])
                other = PacketDirection.RELAY_FROM_SOURCE if direction is self.direction else self.direction
                self.assertEqual(load_persisted_packet_tracking_rows(namespace, other), [])

    def test_status_only_update_merges_prior_identity_and_progress(self) -> None:
        """A later status event must not discard the corresponding sidecar's display fields."""
        persist_packet_tracking_event('alice', self.event)
        update = replace(self.event, status=PacketStatus.SENT, timestamp=NOW + timedelta(seconds=1),
                          metadata=None, progress_current=None, progress_total=None, correlation_id=None)
        persist_packet_tracking_event('alice', update)
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].nick, rows[0].src_dst, rows[0].progress, rows[0].status, rows[0].timestamp),
                         ('Alice', 'alice', '1/3', 'Sent', update.timestamp))
        self.assertNotIn('correlation_id', json.loads(next(self.cache().glob('*.meta')).read_text()))

    def test_non_corrupt_event_without_id_creates_no_sidecar(self) -> None:
        """An unnumbered ordinary event must not invent a persistent packet identity."""
        persist_packet_tracking_event('alice', replace(self.event, packet_id=None))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_known_id_reconciles_only_matching_unknown_record(self) -> None:
        """Exact-ID recovery removes only the unknown sidecar with the same stream and correlation."""
        unknown = replace(self.event, packet_id=None, status=PacketStatus.CORRUPT)
        persist_packet_tracking_event('alice', unknown)
        persist_packet_tracking_event('alice', replace(unknown, timestamp=NOW + timedelta(seconds=1),
                                                       correlation_id=b'bob-correlation'))
        wrong_stream = self.write_record('unknown-wrong-stream', self.record(
            direction=PacketDirection.RELAY_FROM_SOURCE.value, packet_id=None,
            correlation_id=b'alice-correlation'.hex()))
        unrelated = self.cache() / 'unknown-ciphertext.pkt'
        unrelated.write_bytes(b'ciphertext')
        persist_packet_tracking_event('alice', replace(self.event, metadata=replace(self.metadata, nick='Recovered Alice')))
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual([(row.packet_id, row.nick, row.corrupt_row) for row in rows],
                         [(None, '', True), (41, 'Recovered Alice', False)])
        self.assertTrue(wrong_stream.exists())
        self.assertEqual(unrelated.read_bytes(), b'ciphertext')
        self.assertEqual(len(list(self.cache().glob('unknown-*.meta'))), 2)

    def test_corrupt_unknown_row_round_trips_without_claiming_metadata(self) -> None:
        """An unreadable packet can be restored with corruption status and no contact identity."""
        persist_packet_tracking_event('alice', replace(self.event, packet_id=None, status=PacketStatus.CORRUPT,
                                                       correlation_id=None))
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0].packet_id)
        self.assertTrue(rows[0].corrupt_row)
        self.assertEqual((rows[0].nick, rows[0].src_dst, rows[0].packet_type, rows[0].progress), ('', '', '', ''))
        self.assertEqual(rows[0].status, 'CORRUPT')
        self.assertTrue(next(self.cache().glob('*.meta')).name.startswith('unknown-receiver_from_relay-202609221530'))

    def test_invalid_json_encoding_shape_and_timestamp_are_skipped(self) -> None:
        """Malformed external sidecars must not prevent valid history from being restored."""
        invalid_records = ([1, 2], None, self.record(timestamp=123),
                           self.record(timestamp='not-a-time'))
        for index, record in enumerate(invalid_records):
            self.write_record(f'invalid-{index}', record)
        (self.cache() / f'broken{PACKET_TRACKING_METADATA_SUFFIX}').write_text('{broken', encoding='utf-8')
        (self.cache() / f'unicode{PACKET_TRACKING_METADATA_SUFFIX}').write_bytes(b'\xff\xfe')
        (self.cache() / f'directory{PACKET_TRACKING_METADATA_SUFFIX}').mkdir()
        self.write_record('other-stream', self.record(direction=PacketDirection.TX_TO_RELAY.value))
        (self.cache() / '41.pkt').write_bytes(b'ciphertext')
        self.write_record('valid', self.record())
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual([(row.packet_id, row.nick) for row in rows], [(41, 'Alice')])

    def test_untrusted_text_is_bounded_and_non_text_fields_use_defaults(self) -> None:
        """Restore bounded strings and safe defaults for invalid field types."""
        self.write_record('external', self.record(packet_id=None, packet_type='M' * 300, nick='A' * 300,
                                                 src_dst=123, traffic_direction=None, status=[], progress={},
                                                 shadow_row=True, corrupt_row=True))
        row = load_persisted_packet_tracking_rows('alice', self.direction)[0]
        self.assertIsNone(row.packet_id)
        self.assertEqual(row.packet_type, 'M' * 256)
        self.assertEqual(row.nick, 'A' * 256)
        self.assertEqual((row.src_dst, row.direction, row.status, row.progress), ('', '', 'Queued', ''))
        self.assertTrue(row.shadow_row)
        self.assertTrue(row.corrupt_row)

    def test_load_sorts_by_packet_id_and_unknown_timestamp_and_limits_results(self) -> None:
        """Restore newest numbered rows independently of directory iteration order."""
        for name, record in (('id-3', self.record(packet_id=3)), ('id-1', self.record(packet_id=1)),
                             ('id-2', self.record(packet_id=2)),
                             ('unknown-late', self.record(packet_id=None, timestamp=(NOW + timedelta(seconds=2)).isoformat())),
                             ('unknown-early', self.record(packet_id=None, timestamp=NOW.isoformat()))):
            self.write_record(name, record)
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual([row.packet_id for row in rows], [None, None, 1, 2, 3])
        self.assertLess(rows[0].timestamp, rows[1].timestamp)
        self.assertEqual([row.packet_id for row in load_persisted_packet_tracking_rows('alice', self.direction, max_rows=2)],
                         [2, 3])

    def test_trimming_removes_only_old_sidecars_and_preserves_packet_ciphertext(self) -> None:
        """History bounds must never delete replay packets or files with unrelated suffixes."""
        ciphertext = self.cache() / '00000000000000000001.pkt'
        ciphertext.write_bytes(b'original ciphertext')
        (self.cache() / '.packet_counter').write_text('43')
        malformed = self.write_record('malformed', {'timestamp': 'not-a-time'})
        unknown   = self.write_record('unknown-time', self.record(packet_id=None))
        for path in (malformed, unknown):
            os.utime(path, (1, 1))

        for packet_id in (41, 42, 43):
            persist_packet_tracking_event('alice', replace(self.event, packet_id=packet_id, correlation_id=None), max_rows=2)
        self.assertEqual([row.packet_id for row in load_persisted_packet_tracking_rows('alice', self.direction)], [42, 43])
        self.assertEqual(len(list(self.cache().glob('*.meta'))), 2)
        self.assertEqual(ciphertext.read_bytes(), b'original ciphertext')
        self.assertEqual((self.cache() / '.packet_counter').read_text(), '43')

    def test_trimming_keeps_just_written_sidecar_when_modification_times_tie(self) -> None:
        """Keep the latest write when the filesystem reports the same time for both sidecars."""
        unknown = self.write_record('unknown-time', self.record(packet_id=None))
        os.utime(unknown, (1, 1))
        replace_file = os.replace

        def replace_with_tied_mtime(source: Path, destination: Path) -> None:
            """Finish the write with the same modification time as the existing sidecar."""
            os.utime(source, (1, 1))
            replace_file(source, destination)

        with patch('src.gui.common.packet_tracking.persistence.os.replace', side_effect=replace_with_tied_mtime):
            persist_packet_tracking_event('alice', replace(self.event, correlation_id=None), max_rows=1)

        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual([row.packet_id for row in rows], [41])
        self.assertFalse(unknown.exists())

    def test_cache_creation_failure_is_nonfatal_for_load_and_persist(self) -> None:
        """Optional GUI metadata failures must not stop packet transmission."""
        with patch('src.gui.common.packet_tracking.persistence.incoming_datagram_dir', side_effect=PermissionError):
            persist_packet_tracking_event('alice', self.event)
            self.assertEqual(load_persisted_packet_tracking_rows('alice', self.direction), [])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_atomic_replace_keeps_previously_completed_sidecar(self) -> None:
        """A disk failure during replacement must leave readers with the last complete record."""
        persist_packet_tracking_event('alice', self.event)
        with patch('src.gui.common.packet_tracking.persistence.os.replace', side_effect=OSError('disk failure')):
            persist_packet_tracking_event('alice', replace(self.event, metadata=replace(self.metadata, nick='Bob'),
                                                           correlation_id=None))
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual([(row.packet_id, row.nick) for row in rows], [(41, 'Alice')])


    def test_relay_without_key_and_nonpositive_limits_restore_no_history(self) -> None:
        """Avoid writing unencrypted Relay metadata and honor empty history requests."""
        persist_packet_tracking_event(ProgramID.RP, self.event)
        self.assertEqual(load_persisted_packet_tracking_rows(ProgramID.RP, self.direction), [])
        self.assertEqual(list(self.root.iterdir()), [])
        for limit in (0, -1):
            self.assertEqual(load_persisted_packet_tracking_rows('alice', self.direction, max_rows=limit), [])

    def test_invalid_packet_ids_are_skipped(self) -> None:
        """Reject booleans, nonintegers, and IDs outside the encoded positive range."""
        for index, packet_id in enumerate((True, '41', 0, -1, 1 << 64)):
            self.write_record(f'invalid-id-{index}', self.record(packet_id=packet_id))
        self.write_record('valid', self.record())
        rows = load_persisted_packet_tracking_rows('alice', self.direction)
        self.assertEqual([row.packet_id for row in rows], [41])


if __name__ == '__main__':
    unittest.main()
