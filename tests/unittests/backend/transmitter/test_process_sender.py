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

from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.transmitter.process_sender import process_sender
from src.common.types_custom import BoolUnitTesting
from src.database.db_settings import Settings


class SenderLoopStopped(Exception):
    """Stop a deliberately non-unit-test sender loop after observing a mode transition."""


class TestProcessSender(unittest.TestCase):
    """Test selection and state transfer between the two sender modes."""

    def setUp(self) -> None:
        """Create opaque service boundaries shared by sender-loop calls."""
        self.queues       = Mock()
        self.gateway      = Mock()
        self.key_store    = Mock()
        self.local_key_db = Mock()

    def test_standard_mode_receives_fresh_buffer_and_returns_in_unit_test_mode(self) -> None:
        """Start normal sending with an empty buffer and retain its returned settings."""
        settings = SimpleNamespace(traffic_masking=False)
        returned = SimpleNamespace(traffic_masking=True)
        buffer   = {object(): []}

        with patch('src.backend.transmitter.process_sender.normal_sender',
                   return_value=(returned, buffer)) as normal, \
                patch('src.backend.transmitter.process_sender.traffic_masking_sender') as masked:
            process_sender(self.queues, cast(Settings, cast(object, settings)), self.gateway,
                           self.key_store, self.local_key_db, BoolUnitTesting(True))

        normal.assert_called_once()
        arguments = normal.call_args.args
        self.assertEqual(arguments[:5],
                         (self.queues, settings, self.gateway, self.key_store, self.local_key_db))
        self.assertEqual(arguments[5], {})
        masked.assert_not_called()

    def test_traffic_masking_mode_calls_only_masked_sender_in_unit_test_mode(self) -> None:
        """Select traffic masking directly when the incoming settings enable it."""
        settings = SimpleNamespace(traffic_masking=True)
        returned = SimpleNamespace(traffic_masking=False)

        with patch('src.backend.transmitter.process_sender.traffic_masking_sender',
                   return_value=returned) as masked, \
                patch('src.backend.transmitter.process_sender.normal_sender') as normal:
            process_sender(self.queues, cast(Settings, cast(object, settings)), self.gateway,
                           self.key_store, self.local_key_db, BoolUnitTesting(True))

        masked.assert_called_once_with(self.queues, settings, self.gateway, self.key_store, self.local_key_db)
        normal.assert_not_called()

    def test_non_test_loop_carries_settings_and_message_buffer_across_modes(self) -> None:
        """Feed normal-mode results into traffic masking on the following iteration."""
        initial  = SimpleNamespace(traffic_masking=False)
        switched = SimpleNamespace(traffic_masking=True)
        buffer   = {object(): []}

        with patch('src.backend.transmitter.process_sender.normal_sender',
                   return_value=(switched, buffer)) as normal, \
                patch('src.backend.transmitter.process_sender.traffic_masking_sender',
                      side_effect=SenderLoopStopped) as masked:
            with self.assertRaises(SenderLoopStopped):
                process_sender(self.queues, cast(Settings, cast(object, initial)), self.gateway,
                               self.key_store, self.local_key_db, BoolUnitTesting(False))

        self.assertEqual(normal.call_args.args[5], {})
        masked.assert_called_once_with(self.queues, switched, self.gateway, self.key_store, self.local_key_db)


if __name__ == '__main__':
    unittest.main()
