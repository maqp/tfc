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
import unittest

from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest import mock

from src.backend.receiver.commands.security.clear_packet_history import clear_packet_tracking_history
from src.backend.receiver.payload_buffer import PayloadBuffer
from src.backend.receiver.process_output import queue_file_transfer_snapshot
from src.common.entities.window_uid import WindowUID
from src.common.queues import RxQueue
from src.common.statics import ProgramID
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList


def receiver_queues() -> RxQueue:
    """Create Receiver queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RxQueue()


class TestClearPacketTrackingHistory(unittest.TestCase):
    """Test durable history deletion and GUI invalidation order."""

    def test_clears_receiver_history_before_notifying_gui(self) -> None:
        """Delete Receiver caches before resetting workers and GUI history."""
        queues       = receiver_queues()
        settings     = cast(Settings, cast(object, SimpleNamespace(program_id=ProgramID.RX)))
        contacts     = mock.Mock(spec=ContactList, get_list_of_win_uids=mock.Mock(return_value=[]))
        groups       = mock.Mock(spec=GroupList, get_list_of_win_uids=mock.Mock(return_value=[]))
        payload      = PayloadBuffer()
        windows      = WindowList(settings, contacts, groups, payload, gui_message_queue=queues.receiver_gui_messages)

        windows.pending_contact_files.add(datetime(2026, 12, 27), WindowUID.system_messages(), 'report.txt', b'contents')
        notice, = windows.pending_contact_files.notices()
        queues.receiver_file_decisions.put((notice.file_id, True))
        previous = queue_file_transfer_snapshot(queues, windows, queues.receiver_gui_messages, [])
        self.assertEqual(queues.receiver_file_transfers.get_nowait(), [notice])

        original_put = queues.packet_tracking_history_clear.put
        effects: list[str] = []

        def record_put(value: bool) -> None:
            """Record and enqueue the GUI reset event."""
            self.assertEqual(windows.pending_contact_files.notices(), [])
            self.assertTrue(queues.receiver_file_decisions.empty())
            effects.append('notify')
            original_put(value)

        with (mock.patch('src.backend.receiver.commands.security.clear_packet_history.clear_packet_cache',
                         side_effect=lambda program_id: effects.append(f'clear:{program_id}')) as clear_history,
              mock.patch.object(payload, 'clear', wraps=payload.clear) as clear_payload,
              mock.patch.object(queues.packet_tracking_history_clear, 'put', side_effect=record_put)):
            clear_packet_tracking_history(windows, settings, queues)

        clear_history.assert_called_once_with(ProgramID.RX)
        clear_payload.assert_called_once_with()
        self.assertEqual(effects, [f'clear:{ProgramID.RX}', 'notify'])
        self.assertIs(queues.replay_cache_clear.get_nowait(), True)
        self.assertIs(queues.receiver_cache_clear.get_nowait(), True)
        self.assertIs(queues.packet_tracking_history_clear.get_nowait(), True)
        self.assertTrue(queues.packet_tracking_history_clear.empty())

        self.assertEqual(queue_file_transfer_snapshot(queues, windows, queues.receiver_gui_messages, previous), [])
        self.assertEqual(queues.receiver_file_transfers.get_nowait(), [])

        # A decision already in transit can arrive after the queue was drained.
        queues.receiver_file_decisions.put((notice.file_id, True))
        with mock.patch('src.backend.receiver.files.contact_file_reception.store_contact_file') as store:
            windows.pending_contact_files.apply_decision(queues, windows)
        store.assert_not_called()


if __name__ == '__main__':
    unittest.main()
