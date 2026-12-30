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

from typing import cast
from unittest import mock

from src.backend.receiver.commands.security.clear_screens import clear_screen_command, reset_screen
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.queues import RxQueue
from src.common.statics import RxCommand
from src.gui.receiver.backend_and_state.window_state import WindowList


def receiver_queues() -> RxQueue:
    """Create Receiver queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RxQueue()


class WindowRecord:
    """Own a small ephemeral transcript and record when it is cleared."""

    def __init__(self, effects: list[str]) -> None:
        self.effects  = effects
        self.messages = ['sensitive plaintext']

    def clear_message_log(self) -> None:
        """Erase the transcript and record the effect."""
        self.messages.clear()
        self.effects.append('clear-log')


class WindowStore:
    """Resolve one expected window UID and record lookup order."""

    def __init__(self,
                 expected_uid : WindowUID,
                 window       : WindowRecord,
                 effects      : list[str]
                 ) -> None:
        self.expected_uid = expected_uid
        self.window       = window
        self.effects      = effects

    def get_or_create_window(self, uid: WindowUID) -> WindowRecord:
        """Return the selected window after checking its exact typed identity."""
        if uid != self.expected_uid:
            raise AssertionError(f'Unexpected window UID: {uid}')
        self.effects.append('lookup')
        return self.window


class TestClearScreenCommand(unittest.TestCase):
    """Test optional GUI notification for whole-screen clearing."""

    def test_without_gui_queue_has_no_local_side_effect(self) -> None:
        """Allow terminal-only callers to handle their own screen clearing."""
        clear_screen_command()

    def test_gui_receives_one_clear_signal(self) -> None:
        """Publish one exact screen-clear event for GUI mode."""
        queues = receiver_queues()

        clear_screen_command(queues)

        self.assertIs(queues.receiver_screen_clear.get_nowait(), True)
        self.assertTrue(queues.receiver_screen_clear.empty())


class TestResetScreen(unittest.TestCase):
    """Test selected-window transcript and presentation reset ordering."""

    def test_reset_clears_selected_plaintext_without_gui_queue(self) -> None:
        """Erase the selected transcript without a GUI notification queue."""
        effects: list[str] = []
        uid     = WindowUID(b'profile-contact-window')
        window  = WindowRecord(effects)
        windows = WindowStore(uid, window, effects)
        command = SerializedCommand(RxCommand.RESET_SCREEN, uid.raw_bytes)

        reset_screen(command, cast(WindowList, cast(object, windows)))

        self.assertEqual(effects, ['lookup', 'clear-log'])
        self.assertEqual(window.messages, [])

    def test_gui_reset_follows_local_clear(self) -> None:
        """Publish the exact selected UID only after clearing local presentation state."""
        effects: list[str] = []
        uid          = WindowUID(b'profile-group-window')
        window       = WindowRecord(effects)
        windows      = WindowStore(uid, window, effects)
        command      = SerializedCommand(RxCommand.RESET_SCREEN, uid.raw_bytes)
        queues       = receiver_queues()
        original_put = queues.receiver_screen_resets.put

        def record_put(value: bytes) -> None:
            """Record and enqueue the GUI reset event."""
            effects.append('notify-gui')
            original_put(value)

        with mock.patch.object(queues.receiver_screen_resets, 'put', side_effect=record_put):
            reset_screen(command, cast(WindowList, cast(object, windows)), queues)

        self.assertEqual(effects, ['lookup', 'clear-log', 'notify-gui'])
        self.assertEqual(window.messages, [])
        self.assertEqual(queues.receiver_screen_resets.get_nowait(), uid.raw_bytes)
        self.assertTrue(queues.receiver_screen_resets.empty())


if __name__ == '__main__':
    unittest.main()
