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

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestDecimalLocalProtectionKey(unittest.TestCase):
    """Install matching local keys through normal decimal inputs and use them for encrypted chat."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Register two fresh installations without reusing prepared accounts or local keys."""
        self.session = self.enterContext(FunctionalitySession((User.Alice, User.Bob), initial_setup=True, settings=True))
        for side in self.session.sides:
            run_action(self.session, side, 'create_master_passwords')

    def complete_setup_and_chat(self, methods: tuple[str, str]) -> None:
        """Complete each input method, verify installed keys, then exchange contacts and real messages."""
        session = self.session
        for side, method in zip(session.sides, methods):
            with self.subTest(participant=side, input_method=method):
                run_action(session, side, 'complete_decimal_setup', method=method)
                run_action(session, side, 'check_initial_setup')
        commands: dict[User, str] = {}
        for side in session.sides:
            commands[side] = session.send(side, 'exchange_initial_contacts')
        for side, command in commands.items():
            session.wait_result(side, command)
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can chat after decimal protection key entry in {self._testMethodName}'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_type_or_click_the_decimal_protection_key_and_exchange_messages(self) -> None:
        """Edit and reveal chunks, reject an incomplete key and bad checksum, then type or click all 87 digits."""
        self.complete_setup_and_chat(('keyboard', 'numpad'))

    def test_reject_invalid_pastes_then_paste_the_complete_protection_key_and_exchange_messages(self) -> None:
        """Reject wrong lengths, characters, and checksums before accepting plain and grouped whole-key pastes."""
        self.complete_setup_and_chat(('paste', 'paste-spaced'))


if __name__ == '__main__':
    unittest.main()
