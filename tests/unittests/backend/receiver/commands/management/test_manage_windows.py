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
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock

from src.backend.receiver.commands.management.manage_windows import clear_confirmation_code, win_select
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import RxQueue
from src.common.statics import RxCommand
from src.database.db_contacts import ContactList
from src.gui.receiver.backend_and_state.window_state import WindowList
from tests.factories import create_contact


class Windows:
    """Record active-window changes."""

    def __init__(self) -> None:
        """Create an empty selection history."""
        self.selections: list[tuple[WindowUID, bool]] = []

    def set_active_rx_window(self, uid: WindowUID, *, notify_gui: bool) -> None:
        """Record the selected UID and GUI notification policy."""
        self.selections.append((uid, notify_gui))


class TestWindowSelection(unittest.TestCase):
    """Test process-local and GUI-forwarded window selection."""

    def test_selection_without_gui_queue_notifies_in_process(self) -> None:
        """Select the exact UID and let the local window notify its GUI."""
        windows = Windows()
        uid     = WindowUID(b'conversation')
        command = SerializedCommand(RxCommand.WIN_SELECT, uid.raw_bytes)
        win_select(command, cast(WindowList, cast(object, windows)))
        self.assertEqual(windows.selections, [(uid, True)])

    def test_selection_with_gui_queue_forwards_exact_uid_once(self) -> None:
        """Suppress duplicate local notification and forward raw UID bytes."""
        windows = Windows()
        uid     = WindowUID(b'conversation')
        queues  = SimpleNamespace(receiver_window_selection=Queue())
        command = SerializedCommand(RxCommand.WIN_SELECT, uid.raw_bytes)
        win_select(command, cast(WindowList, cast(object, windows)), cast(RxQueue, cast(object, queues)))
        self.assertEqual(windows.selections, [(uid, False)])
        self.assertEqual(queues.receiver_window_selection.get_nowait(), uid.raw_bytes)
        self.assertTrue(queues.receiver_window_selection.empty())


class TestClearConfirmationCode(unittest.TestCase):
    """Test profile-scoped confirmation clearing and rejected window identities."""

    def setUp(self) -> None:
        """Create the same contact under two profiles with separate windows and codes."""
        self.contact   = create_contact()
        self.other     = create_contact(profile_name='Home')
        self.uid       = WindowUID.for_contact(self.contact)
        self.other_uid = WindowUID.for_contact(self.other)

        contacts      = {self.uid: self.contact, self.other_uid: self.other}
        self.contacts = Mock(spec=ContactList)
        self.contacts.get_contact_by_window_uid.side_effect = contacts.__getitem__
        self.window       = Mock()
        self.other_window = Mock()

        windows      = {self.uid: self.window, self.other_uid: self.other_window}
        self.windows = Mock(spec=WindowList)
        self.windows.contact_list = self.contacts
        self.windows.get_or_create_window.side_effect = windows.__getitem__

        self.clears: Queue[bytes] = Queue()
        self.queues = SimpleNamespace(receiver_confirmation_code_clears=self.clears)

    def test_clear_updates_only_confirmed_profile_window_and_forwards_exact_uid(self) -> None:
        """Clear the selected contact's code without clearing its other-profile copy."""
        command = SerializedCommand(RxCommand.KEY_EX_CONFIRM, self.uid.raw_bytes)

        clear_confirmation_code(command, cast(WindowList, self.windows), cast(RxQueue, cast(object, self.queues)))

        self.contacts.get_contact_by_window_uid.assert_called_once_with(self.uid)
        self.windows.get_or_create_window.assert_called_once_with(self.uid)
        self.window.clear_confirmation_code.assert_called_once_with()
        self.other_window.clear_confirmation_code.assert_not_called()
        self.assertEqual(self.clears.get_nowait(), self.uid.raw_bytes)
        self.assertTrue(self.clears.empty())
        self.windows.set_active_rx_window.assert_not_called()

    def test_malformed_uid_is_rejected_before_contact_lookup_or_code_clear(self) -> None:
        """Reject missing, truncated, and oversized window IDs without protected side effects."""
        for payload in (b'', self.uid.raw_bytes[:-1], self.uid.raw_bytes + b'\x00'):
            with self.subTest(length=len(payload)):
                command = SerializedCommand(RxCommand.KEY_EX_CONFIRM, payload)
                with self.assertRaisesRegex(SoftError, 'Invalid window ID for confirmation') as raised:
                    clear_confirmation_code(command, cast(WindowList, self.windows),
                                            cast(RxQueue, cast(object, self.queues)))
                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.assertFalse(raised.exception.output)
        self.contacts.get_contact_by_window_uid.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()
        self.window.clear_confirmation_code.assert_not_called()
        self.other_window.clear_confirmation_code.assert_not_called()
        self.assertTrue(self.clears.empty())

    def test_unknown_contact_uid_is_rejected_without_creating_window_or_clearing_codes(self) -> None:
        """Reject a correctly framed but unknown identity instead of inventing a contact window."""
        uid     = WindowUID.for_contact(create_contact('Unknown'))
        command = SerializedCommand(RxCommand.KEY_EX_CONFIRM, uid.raw_bytes)
        with self.assertRaisesRegex(SoftError, 'Unknown contact window for confirmation') as raised:
            clear_confirmation_code(command, cast(WindowList, self.windows), cast(RxQueue, cast(object, self.queues)))
        self.assertIsInstance(raised.exception.__cause__, KeyError)
        self.assertFalse(raised.exception.output)
        self.contacts.get_contact_by_window_uid.assert_called_once_with(uid)
        self.windows.get_or_create_window.assert_not_called()
        self.window.clear_confirmation_code.assert_not_called()
        self.other_window.clear_confirmation_code.assert_not_called()
        self.assertTrue(self.clears.empty())


if __name__ == '__main__':
    unittest.main()
