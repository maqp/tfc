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
from typing import cast

from src.backend.receiver.commands.management.manage_theme import (
    set_accent_color,
    set_contact_address_scope,
    set_group_id_scope,
    set_profile_address_scope,
)
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import RxQueue
from src.common.statics import RxCommand


class ThemeQueues:
    """Expose synchronous GUI update queues."""

    def __init__(self) -> None:
        self.receiver_gui_accent_colors          : Queue[str] = Queue()
        self.receiver_gui_contact_address_scopes : Queue[str] = Queue()
        self.receiver_gui_group_id_scopes        : Queue[str] = Queue()
        self.receiver_gui_profile_address_scopes : Queue[str] = Queue()


class TestAccentColor(unittest.TestCase):
    """Test hexadecimal accent-color input validation."""

    def test_valid_color_is_converted_to_lowercase(self) -> None:
        """Validate the exact framing and queue the accent color."""
        queues = ThemeQueues()
        set_accent_color(SerializedCommand(RxCommand.SET_ACCENT_COLOR, b'#Aa22Ff'),
                         cast(RxQueue, cast(object, queues)))
        self.assertEqual(queues.receiver_gui_accent_colors.get_nowait(), '#aa22ff')

    def test_invalid_length_unicode_prefix_and_digits_are_rejected(self) -> None:
        """Reject malformed colors without emitting a GUI update."""
        cases: list[tuple[bytes, type[Exception]]] = [
            (b'#12345',     ValidationError),
            (b'#1234567',   ValidationError),
            (b'#\xff23456', SoftError),
            (b'1234567',    SoftError),
            (b'#12345g',    SoftError)]
        for payload, exception in cases:
            queues = ThemeQueues()
            with self.subTest(payload=payload), self.assertRaises(exception):
                set_accent_color(SerializedCommand(RxCommand.SET_ACCENT_COLOR, payload),
                                 cast(RxQueue, cast(object, queues)))
            self.assertTrue(queues.receiver_gui_accent_colors.empty())


class TestIdentifierScopes(unittest.TestCase):
    """Test exact scope vocabularies and target queues."""

    def test_each_scope_handler_queues_a_valid_value(self) -> None:
        """Deliver contact, group, and profile display scopes independently."""
        queues = ThemeQueues()
        cases = [(set_contact_address_scope, RxCommand.SET_CONTACT_ACCOUNT_SCOPE, b'conversation_window', queues.receiver_gui_contact_address_scopes),
                 (set_group_id_scope,        RxCommand.SET_GROUP_ID_SCOPE,        b'both',                queues.receiver_gui_group_id_scopes),
                 (set_profile_address_scope, RxCommand.SET_PROFILE_ACCOUNT_SCOPE, b'profile_list',        queues.receiver_gui_profile_address_scopes)]
        for handler, header, payload, queue in cases:
            with self.subTest(handler=handler):
                handler(SerializedCommand(header, payload), cast(RxQueue, cast(object, queues)))
                self.assertEqual(queue.get_nowait(), payload.decode())

    def test_each_scope_rejects_empty_oversized_non_ascii_and_unknown_values(self) -> None:
        """Prevent invalid GUI state from crossing the encrypted command boundary."""
        cases = [(set_contact_address_scope, RxCommand.SET_CONTACT_ACCOUNT_SCOPE, 19, b'profiles'),
                 (set_group_id_scope,        RxCommand.SET_GROUP_ID_SCOPE,        19, b'profiles'),
                 (set_profile_address_scope, RxCommand.SET_PROFILE_ACCOUNT_SCOPE, 12, b'contact_list')]

        for handler, header, maximum, unknown in cases:
            for payload, exception in ((b'',                  ValidationError),
                                       (b'x' * (maximum + 1), ValidationError),
                                       (b'\xff',              SoftError),
                                       (unknown,              SoftError)):
                queues = ThemeQueues()

                with self.subTest(handler=handler, payload=payload), self.assertRaises(exception):
                    handler(SerializedCommand(header, payload), cast(RxQueue, cast(object, queues)))

                self.assertTrue(all(queue.empty() for queue in
                                    (queues.receiver_gui_contact_address_scopes,
                                     queues.receiver_gui_group_id_scopes,
                                     queues.receiver_gui_profile_address_scopes)))


if __name__ == '__main__':
    unittest.main()
