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

from datetime import datetime
from queue import Queue
from types import SimpleNamespace
from typing import cast, Optional as O
from unittest.mock import call, Mock, patch

from src.backend.receiver.key_exchanges.local_key import decrypt_local_key, local_key_rdy, process_local_key
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import CompoundFieldLength
from src.database.db_contacts import ContactList
from src.database.db_local_key import LocalKeyDB
from src.database.db_settings import Settings
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.gui.receiver.backend_and_state.window_state import WindowList


TS   = datetime(2026, 9, 21, 11, 30)
CODE = ConfirmationCode(b'C' * 2)


def local_key_datagram() -> DatagramReceiverLocalKey:
    """Build a real, exactly framed local-key datagram."""
    ciphertext = LocalKeySetCT(b'L' * CompoundFieldLength.LOCAL_KEY_CT)
    return DatagramReceiverLocalKey(ciphertext, TS)


def receiver_queues() -> RxQueue:
    """Construct Receiver queues with deterministic in-process channels."""
    with patch('src.common.queues.Queue', Queue):
        return RxQueue()


class TestDecryptLocalKey(unittest.TestCase):
    """Test the explicit GUI ownership boundary."""

    def test_backend_import_is_rejected_without_mutating_inputs(self) -> None:
        """Require local-key entry through the Receiver GUI workflow."""
        lkpk_hashes   : list[LKPKHash] = []
        packet_hashes : list[bytes]    = []

        with self.assertRaises(SoftError) as raised:
            decrypt_local_key(cast(LocalKeyDB, object()),
                              local_key_datagram(),
                              lkpk_hashes,
                              packet_hashes,
                              cast(Settings, object()),
                              receiver_queues())

        self.assertEqual(raised.exception.message, 'Local key import requires the Receiver GUI.')
        self.assertFalse(raised.exception.output)
        self.assertEqual(lkpk_hashes, [])
        self.assertEqual(packet_hashes, [])


class TestProcessLocalKey(unittest.TestCase):
    """Test replay checks, completion reporting, and abort recovery."""

    def setUp(self) -> None:
        """Create a real datagram and narrow Receiver collaborators."""
        self.datagram      = local_key_datagram()
        self.system_window = Mock()
        self.windows       = cast(WindowList, cast(object, SimpleNamespace(sys_msg_win=self.system_window,
                                                                           active_win=Mock())))
        self.local_db = SimpleNamespace(has_keyset=True)
        self.settings = cast(Settings, object())
        self.queues   = receiver_queues()

    def invoke(self, packet_hashes: O[list[bytes]] = None) -> None:
        """Process the fixture datagram with fresh transient caches."""
        process_local_key(self.datagram,
                          self.windows,
                          cast(LocalKeyDB, cast(object, self.local_db)),
                          self.settings,
                          [],
                          packet_hashes or [],
                          self.queues)

    def test_duplicate_datagram_is_rejected_before_gui_import(self) -> None:
        """Do not prompt for or reinstall an already processed local key."""
        with patch('src.backend.receiver.key_exchanges.local_key.decrypt_local_key') as decrypt:
            with self.assertRaises(SoftError) as raised:
                self.invoke([self.datagram.datagram_hash])

        self.assertEqual(raised.exception.message,
                         'Error: Received old local key packet.')
        self.assertFalse(raised.exception.output)
        decrypt.assert_not_called()
        self.system_window.add_new_system_message.assert_not_called()

    def test_success_reports_code_and_raises_completion_signal(self) -> None:
        """Report an imported key and surface the expected non-output control error."""
        active_window = self.windows.active_win
        with patch('src.backend.receiver.key_exchanges.local_key.decrypt_local_key', return_value=(TS, CODE)):
            with self.assertRaises(SoftError) as raised:
                self.invoke()

        self.assertEqual(raised.exception.message, 'Added new local key.')
        self.assertFalse(raised.exception.output)
        self.assertIs(self.windows.active_win, active_window)
        self.assertEqual(self.system_window.add_new_system_message.call_args_list, [
            call(TS, f'Local key successfully installed. Confirmation code: {CODE.hr_code}'),
            call(TS, 'Added new local key.'),
        ])

    def test_first_key_selects_system_window_before_completion_signal(self) -> None:
        """Display the bootstrap result in the system window for the first key."""
        self.local_db.has_keyset = False

        with patch('src.backend.receiver.key_exchanges.local_key.decrypt_local_key',
                   return_value=(TS, CODE)):
            with self.assertRaisesRegex(SoftError, 'Added new local key'):
                self.invoke()

        self.assertIs(self.windows.active_win, self.system_window)

    def test_abort_redraws_existing_chat_and_translates_both_interrupts(self) -> None:
        """Restore an established conversation after either user-abort signal."""
        for error in (EOFError(), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                active = Mock()
                self.windows.active_win = active
                with patch('src.backend.receiver.key_exchanges.local_key.decrypt_local_key',
                           side_effect=error), self.assertRaises(SoftError) as raised:
                    self.invoke()

                self.assertEqual(raised.exception.message, 'Local key setup aborted.')
                self.assertFalse(raised.exception.output)
                active.mark_read.assert_called_once_with()

    def test_abort_does_not_redraw_without_an_established_active_window(self) -> None:
        """Avoid redraw during first-key setup or when no window is active."""
        scenarios = ((False, Mock()), (True, None))
        for has_keyset, active in scenarios:
            with self.subTest(has_keyset=has_keyset):
                self.local_db.has_keyset = has_keyset
                self.windows.active_win  = active
                with patch('src.backend.receiver.key_exchanges.local_key.decrypt_local_key', side_effect=EOFError), \
                        self.assertRaisesRegex(SoftError, 'Local key setup aborted'):
                    self.invoke()

                if active is not None:
                    active.mark_read.assert_not_called()


class TestLocalKeyReady(unittest.TestCase):
    """Test final bootstrap notification and optional conversation redraw."""

    def test_completion_always_notifies_system_window_and_gui(self) -> None:
        """Publish one completion message and the key identity that authenticated it."""
        system_window = Mock()
        windows       = cast(WindowList, cast(object, SimpleNamespace(sys_msg_win=system_window, active_win=None)))
        contacts      = cast(ContactList, cast(object, SimpleNamespace(has_contacts=False)))
        queues        = receiver_queues()

        local_db = cast(LocalKeyDB, cast(object, SimpleNamespace(lkpk_hash=LKPKHash(b'L' * 32))))
        local_key_rdy(TS, windows, contacts, local_db, queues)

        system_window.add_new_system_message.assert_called_once_with(
            TS, 'Successfully completed the local key setup.')
        self.assertEqual(queues.receiver_local_key_setup_done.get_nowait(), local_db.lkpk_hash)
        self.assertTrue(queues.receiver_local_key_setup_done.empty())

    def test_completion_redraws_only_an_active_chat_window(self) -> None:
        """Refresh established chat content without redrawing unrelated windows."""
        for active in (None, Mock(is_chat_window=False), Mock(is_chat_window=True)):
            with self.subTest(active=active):
                windows  = cast(WindowList, cast(object, SimpleNamespace(sys_msg_win=Mock(), active_win=active)))
                contacts = cast(ContactList, cast(object, SimpleNamespace(has_contacts=True)))

                local_db = cast(LocalKeyDB, cast(object, SimpleNamespace(lkpk_hash=LKPKHash(b'L' * 32))))
                local_key_rdy(TS, windows, contacts, local_db, receiver_queues())

                if active is not None:
                    if active.is_chat_window:
                        active.mark_read.assert_called_once_with()
                    else:
                        active.mark_read.assert_not_called()


if __name__ == '__main__':
    unittest.main()
