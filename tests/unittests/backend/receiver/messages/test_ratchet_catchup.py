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

import time
import unittest

from queue import Empty, Queue
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.receiver.messages.ratchet_catchup import RatchetCatchup, RatchetCatchupProgress, RatchetCatchupRequest
from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKey
from src.common.crypto.pt_ct import MessageAssemblyPacketContactCT, MessageHeaderContactCT
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.database.db_settings import Settings
from src.datagrams.tx_rx.message import DatagramIncomingMessage
from tests.factories import create_contact


class TestRatchetCatchup(unittest.TestCase):
    """Test approval, progress, and cancellation around the output worker."""

    def setUp(self) -> None:
        """Create synchronous IPC stand-ins and a legitimate contact packet."""
        self.settings = SimpleNamespace(hash_ratchet_max_limit=4096, auto_lock_timeout=0, last_user_activity=0.0)
        self.queues   = SimpleNamespace(receiver_ratchet_events    = Queue(),
                                        receiver_ratchet_decisions = Queue(),
                                        datagram_commands          = Queue(),
                                        receiver_output_mgmt       = Queue(),
                                        receiver_cache_clear       = Queue())
        self.contact  = create_contact()
        self.datagram = DatagramIncomingMessage(self.contact.onion_pub_key,
                                                MessageHeaderContactCT(b'header'),
                                                MessageAssemblyPacketContactCT(b'payload'),
                                                profile_pub_key=self.contact.profile_pub_key)
        self.process_command = Mock()
        self.catchup = RatchetCatchup(cast(RxQueue, cast(object, self.queues)),
                                      cast(Settings, cast(object, self.settings)))

    def request(self, offset: int) -> RatchetCatchupRequest:
        """Defer a packet and return the user prompt."""
        with self.assertRaisesRegex(SoftError, 'requires confirmation'):
            self.catchup.authorize(self.datagram, self.contact, offset)
        return cast(RatchetCatchupRequest, self.queues.receiver_ratchet_events.get_nowait())

    def test_offsets_through_the_configured_limit_need_no_approval(self) -> None:
        """Use the current configured threshold without benchmarking."""
        self.settings.hash_ratchet_max_limit = 10
        with patch.object(RatchetKey, 'benchmark_catchup') as benchmark:
            self.assertIsNone(self.catchup.authorize(self.datagram, self.contact, 10))
        benchmark.assert_not_called()

    def test_prompt_estimate_is_scaled_and_benchmarked_once(self) -> None:
        """Scale the 100,000-iteration benchmark and keep one pending prompt."""
        with patch.object(RatchetKey, 'benchmark_catchup', return_value=250_000_000) as benchmark:
            request = self.request(600_001)
            self.assertEqual(request.seconds, 2)
            self.assertEqual(request.offset, 600_001)
            self.assertEqual(request.window_uid, WindowUID.for_contact(self.contact).raw_bytes)
            with self.assertRaises(SoftError):
                self.catchup.authorize(self.datagram, self.contact, 600_002)
            with self.assertRaises(Empty):
                self.queues.receiver_ratchet_events.get_nowait()

            with self.catchup.approved_datagram(self.process_command) as datagram:
                self.assertIsNone(datagram)
            self.catchup.discard_pending()
            self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                             RatchetCatchupProgress(request.request_id, None))
            self.catchup.discard_pending()
            self.assertEqual(self.request(1_200_000).seconds, 3)
        benchmark.assert_called_once_with(100_000)

    def test_declined_request_drops_packet_and_ignores_stale_approval(self) -> None:
        """Only an approval for the pending datagram can resume hashing."""
        request = self.request(20_000)
        self.queues.receiver_ratchet_decisions.put((b'stale ID', True))
        self.queues.receiver_ratchet_decisions.put((request.request_id, False))

        with self.catchup.approved_datagram(self.process_command) as datagram:
            self.assertIsNone(datagram)
        self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                         RatchetCatchupProgress(request.request_id, None))

        with self.catchup.approved_datagram(self.process_command) as datagram:
            self.assertIsNone(datagram)

    def test_approval_is_revalidated_and_progress_stops_on_cancel(self) -> None:
        """Scope approval to the same packet and a gap within the approved size."""
        request = self.request(40_000)
        self.queues.receiver_ratchet_decisions.put((request.request_id, True))
        with self.catchup.approved_datagram(self.process_command) as datagram:
            self.assertIs(datagram, self.datagram)
            with self.assertRaisesRegex(SoftError, 'state changed'):
                self.catchup.authorize(self.datagram, self.contact, 40_001)
            progress = self.catchup.authorize(self.datagram, self.contact, 40_000)
            assert progress is not None
            progress(10_000)
            self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                             RatchetCatchupProgress(request.request_id, 25))
            self.queues.receiver_ratchet_decisions.put((request.request_id, False))
            with self.assertRaisesRegex(SoftError, 'cancelled'):
                progress(20_000)

        self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                         RatchetCatchupProgress(request.request_id, None))

    def test_catchup_continues_through_cover_commands_and_yields_to_user_commands(self) -> None:
        """Service the local command queue and stop if a command can have changed Receiver state."""
        request = self.request(40_000)
        self.queues.receiver_ratchet_decisions.put((request.request_id, True))
        with self.catchup.approved_datagram(self.process_command):
            progress = self.catchup.authorize(self.datagram, self.contact, 40_000)
            assert progress is not None
            self.queues.datagram_commands.put(object())
            self.process_command.side_effect = SoftError('Noise command.', output=False)
            progress(10_000)
            self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                             RatchetCatchupProgress(request.request_id, 25))

            def record_activity() -> None:
                """Model the worker receiving an authenticated user command."""
                self.settings.last_user_activity += 1
                raise SoftError('Command completed.', output=False)

            self.process_command.side_effect = record_activity
            with self.assertRaisesRegex(SoftError, 'cancelled'):
                progress(20_000)
        self.assertEqual(self.process_command.call_count, 2)

    def test_catchup_yields_to_rekeying_and_cache_clear(self) -> None:
        """Keep higher priority Receiver operations responsive during a large jump."""
        for queue in (self.queues.receiver_output_mgmt, self.queues.receiver_cache_clear):
            with self.subTest(queue=queue):
                request = self.request(20_000)
                self.queues.receiver_ratchet_decisions.put((request.request_id, True))
                with self.catchup.approved_datagram(self.process_command):
                    progress = self.catchup.authorize(self.datagram, self.contact, 20_000)
                    assert progress is not None
                    queue.put(object())
                    with self.assertRaisesRegex(SoftError, 'cancelled'):
                        progress(10_000)
                    queue.get_nowait()
                self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                                 RatchetCatchupProgress(request.request_id, None))

    def test_catchup_yields_to_auto_lock(self) -> None:
        """Drop the approved packet when the automatic lock deadline elapses."""
        request = self.request(20_000)
        self.queues.receiver_ratchet_decisions.put((request.request_id, True))
        with self.catchup.approved_datagram(self.process_command):
            progress = self.catchup.authorize(self.datagram, self.contact, 20_000)
            assert progress is not None
            self.settings.auto_lock_timeout   = 1
            self.settings.last_user_activity = time.monotonic() - 10
            with self.assertRaisesRegex(SoftError, 'cancelled'):
                progress(10_000)
        self.assertEqual(self.queues.receiver_ratchet_events.get_nowait(),
                         RatchetCatchupProgress(request.request_id, None))


if __name__ == '__main__':
    unittest.main()
