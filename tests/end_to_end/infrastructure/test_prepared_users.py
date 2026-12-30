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

from pathlib import Path
from tempfile import TemporaryDirectory

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.statics import MsgDir
from tests.end_to_end.common.prepared_users import EXCHANGES, load_test_users


class TestPreparedUsers(unittest.TestCase):
    """Exercise contact setup and reopening with a fresh shared test fixture."""

    def test_setting_up_four_users_lets_each_pair_chat_after_reopening(self) -> None:
        """Set up every contact through the GUI, then reopen and send fresh messages."""
        directory = self.enterContext(TemporaryDirectory())
        session   = load_test_users(self, setup=Path(directory) / 'users')

        for first, second, method in EXCHANGES:
            for sender, recipient in ((first, second), (second, first)):
                with self.subTest(sender=sender, recipient=recipient, exchange=method):
                    run_action(session, sender,    'select_navigation_contact', profile='main', which=recipient)
                    run_action(session, recipient, 'select_navigation_contact', profile='main', which=sender)

                    message = f'After reopening: {sender} to {recipient}'
                    run_action(session, sender,    'send_message',  text=message)
                    run_action(session, recipient, 'check_message', text=message, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
