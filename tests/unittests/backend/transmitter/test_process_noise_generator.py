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

from queue import Queue
from typing import Any
from unittest.mock import patch

from src.backend.transmitter.process_noise_generator import process_noise_command_generator, process_noise_message_generator
from src.backend.transmitter.queue_packet.queue_packet import TM_NOISE_BATCH_ID
from src.common.entities.assembly_packet import CommandAssemblyPacket, MessageAssemblyPacket
from src.common.queues import TxQueue
from src.common.statics import AsmPacket, CryptoVarLength, TrafficMaskingLiterals
from src.common.types_custom import BoolUnitTesting


class NoiseQueues(TxQueue):
    """Expose synchronous traffic-masking noise queues."""

    # noinspection PyMissingConstructor
    def __init__(self) -> None:
        self.tm_noise_packet: Queue[Any] = Queue()
        self.tm_noise_command: Queue[Any] = Queue()


class TestProcessNoiseGenerator(unittest.TestCase):
    """Test deterministic construction and bounded filling of both noise queues."""

    def test_message_generator_fills_exact_buffer_with_typed_queue_records(self) -> None:
        """Create reusable message noise records with logging-placeholder metadata."""
        queues = NoiseQueues()

        with patch('src.backend.transmitter.process_noise_generator.time.sleep') as sleep:
            process_noise_message_generator(queues, BoolUnitTesting(True))

        self.assertEqual(queues.tm_noise_packet.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)
        packet, log_messages, log_as_ph, batch_id, packet_index, packet_count, contexts, timestamp, _delete_at = queues.tm_noise_packet.get_nowait()
        self.assertIs(type(packet), MessageAssemblyPacket)
        self.assertEqual(packet.header, AsmPacket.P_N_HEADER)
        self.assertEqual(packet.raw_bytes, AsmPacket.P_N_HEADER + bytes(CryptoVarLength.PADDING))
        self.assertTrue(log_messages)
        self.assertTrue(log_as_ph)
        self.assertEqual(batch_id, TM_NOISE_BATCH_ID)
        self.assertEqual((packet_index, packet_count), (0, 1))
        self.assertEqual(contexts, [])
        self.assertIsInstance(timestamp, bytes)
        self.assertEqual(len(timestamp), 4)
        sleep.assert_called_once_with(0.1)

    def test_command_generator_fills_exact_buffer_with_typed_noise_packets(self) -> None:
        """Create command noise packets with the noise header."""
        queues = NoiseQueues()

        with patch('src.backend.transmitter.process_noise_generator.time.sleep') as sleep:
            process_noise_command_generator(queues, BoolUnitTesting(True))

        self.assertEqual(queues.tm_noise_command.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)
        packet, metadata, correlation_id, timestamp = queues.tm_noise_command.get_nowait()
        self.assertIsNone(metadata)
        self.assertIsNone(correlation_id)
        self.assertIsInstance(timestamp, bytes)
        self.assertEqual(len(timestamp), 4)
        self.assertIs(type(packet), CommandAssemblyPacket)
        self.assertEqual(packet.header, AsmPacket.C_N_HEADER)
        self.assertEqual(packet.raw_bytes, AsmPacket.C_N_HEADER + bytes(CryptoVarLength.PADDING))
        sleep.assert_called_once_with(0.1)

    def test_full_queues_are_left_unchanged(self) -> None:
        """Avoid adding noise when each queue already meets its target."""
        queues = NoiseQueues()
        for index in range(TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value):
            queues.tm_noise_packet.put(('message', index))
            queues.tm_noise_command.put(('command', index))

        with patch('src.backend.transmitter.process_noise_generator.time.sleep'):
            process_noise_message_generator(queues, BoolUnitTesting(True))
            process_noise_command_generator(queues, BoolUnitTesting(True))

        self.assertEqual(queues.tm_noise_packet.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)
        self.assertEqual(queues.tm_noise_command.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)
        self.assertEqual(queues.tm_noise_packet.get_nowait(), ('message', 0))
        self.assertEqual(queues.tm_noise_command.get_nowait(), ('command', 0))

    def test_message_generator_ignores_one_interrupted_queue_read_then_recovers(self) -> None:
        """Resume the outer loop after an IPC read is interrupted."""
        queues         = NoiseQueues()
        original_qsize = queues.tm_noise_packet.qsize
        calls          = 0

        def interrupted_qsize() -> int:
            """Raise once, then delegate to the real synchronous queue."""
            nonlocal calls
            calls += 1
            if calls == 1:
                raise EOFError
            return original_qsize()

        with patch.object(queues.tm_noise_packet, 'qsize', side_effect=interrupted_qsize), \
                patch('src.backend.transmitter.process_noise_generator.time.sleep'):
            process_noise_message_generator(queues, BoolUnitTesting(True))

        self.assertEqual(queues.tm_noise_packet.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)

    def test_non_test_message_loop_repeats_after_sleep(self) -> None:
        """Continue production mode after one completed buffer-maintenance cycle."""
        queues = NoiseQueues()

        with patch('src.backend.transmitter.process_noise_generator.time.sleep',
                   side_effect=[None, RuntimeError('stop')]) as sleep:
            with self.assertRaisesRegex(RuntimeError, '^stop$'):
                process_noise_message_generator(queues, BoolUnitTesting(False))

        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(queues.tm_noise_packet.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)

    def test_non_test_command_loop_repeats_after_sleep(self) -> None:
        """Continue production mode after one completed buffer-maintenance cycle."""
        queues = NoiseQueues()

        with patch('src.backend.transmitter.process_noise_generator.time.sleep',
                   side_effect=[None, RuntimeError('stop')]) as sleep:
            with self.assertRaisesRegex(RuntimeError, '^stop$'):
                process_noise_command_generator(queues, BoolUnitTesting(False))

        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(queues.tm_noise_command.qsize(), TrafficMaskingLiterals.NOISE_PACKET_BUFFER.value)


if __name__ == '__main__':
    unittest.main()
