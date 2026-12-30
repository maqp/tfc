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

import os
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestLocalKeySetupWithoutRelayReadiness(unittest.TestCase):
    """Replace local keys without Networked Computer and recover normal profile and contact traffic."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob using the real configurable diode simulator routes."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_OFFLINE_LOCAL_KEYS': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def replace_key_and_recover(self,
                                method     : str,
                                completion : str,
                                ) -> None:
        """Ignore stale and unauthenticated events, then complete with actual Source traffic and chat."""
        session = self.session
        run_action(session, User.Alice, 'begin_offline_key_setup', method=method)
        run_action(session, User.Alice, 'confirm_offline_key')
        run_action(session, User.Alice, 'restore_local_key_route')
        if completion == 'command':
            run_action(session, User.Alice, 'complete_offline_key_with_command')
            run_action(session, User.Alice, 'prepare_settings_contact')
        else:
            text = 'An authenticated Source message completes setup after the ready notice was lost'
            run_action(session, User.Alice, 'send_message', text=text)
            run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_offline_key_recovery')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still chat after local-key setup using {method}'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_move_the_source_adapter_to_receiver_and_finish_setup_with_relay_stopped(self) -> None:
        """Juggle the adapter, lose the ready packet, and dismiss Receiver setup only after a Source command."""
        self.replace_key_and_recover('juggling', 'command')

    def test_bridge_both_diodes_and_finish_setup_while_tor_is_still_bootstrapping(self) -> None:
        """Bridge Tx to Rx, lose the ready packet, and dismiss Receiver setup only after a Source message."""
        self.replace_key_and_recover('bridge', 'message')


if __name__ == '__main__':
    unittest.main()
