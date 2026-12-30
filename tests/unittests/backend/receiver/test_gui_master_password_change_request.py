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

from src.gui.receiver.backend_and_state.event_drain import ReceiverEventDrain


class TestMasterPasswordChangeRequestDrain(unittest.TestCase):
    """Test one-shot GUI consumption of a queued password-change request."""

    def test_queue_drains_to_one_request(self) -> None:
        """Consume one pending request and report an empty queue afterward."""
        requests: Queue[bool] = Queue()
        requests.put(True)
        drain = cast(ReceiverEventDrain, cast(object, SimpleNamespace(
            queues=SimpleNamespace(receiver_master_password_change_requests=requests))))

        self.assertIs(ReceiverEventDrain.drain_master_password_change_requests(drain), True)
        self.assertIs(ReceiverEventDrain.drain_master_password_change_requests(drain), False)


if __name__ == '__main__':
    unittest.main()
