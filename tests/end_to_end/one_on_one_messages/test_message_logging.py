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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestMessageLogging(unittest.TestCase):
    """Apply one contact's logging preference without changing other histories."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob/Chuck installations and select their main profiles."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def test_enable_and_disable_contact_message_logging(self) -> None:
        """Retain saved messages while excluding unlogged sends and receives through restart."""
        saved = 'bob packet-log saved before toggle'
        off   = ['alice packet-log received while off', 'bob packet-log sent while off']
        on    = ['alice packet-log received after enabling', 'bob packet-log sent after enabling']
        other = ['bob packet-log Chuck history', 'chuck packet-log while Bob logs Alice off']

        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Bob, 'save_contact_option', setting='unread', enabled=True)
        run_action(session, User.Bob, 'send_message', text=other[0])
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'check_saved_message', text=other[0])
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Bob, 'send_message', text=saved)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=saved)

        run_action(session, User.Bob, 'save_contact_option', setting='logging', enabled=False)
        run_action(session, User.Bob, 'check_edit_logging', enabled=False)
        run_action(session, User.Bob, 'select_group_contact', which=User.Chuck)
        run_action(session, User.Bob, 'check_contact_option', enabled=True)
        run_action(session, User.Chuck, 'send_message', text=other[1])
        run_action(session, User.Bob, 'check_saved_message', text=other[1])
        run_action(session, User.Bob, 'select_group_contact', which=User.Alice)
        for sender, peer, text in ((User.Alice, User.Bob, off[0]), (User.Bob, User.Alice, off[1])):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            run_action(session, User.Bob, 'check_unsaved_message', text=text)
            run_action(session, User.Alice, 'check_saved_message', text=text)

        run_action(session, User.Bob, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Bob, 'check_edit_logging', enabled=True)
        for sender, text in zip((User.Alice, User.Bob), on, strict=True):
            run_action(session, sender, 'send_message', text=text)
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'check_saved_message', text=text)
        for text in off:
            run_action(session, User.Bob, 'check_unsaved_message', text=text)

        session.restart()
        run_action(session, User.Bob, 'prepare_settings_contact')
        run_action(session, User.Bob, 'check_edit_logging', enabled=True)
        run_action(session, User.Bob, 'load_history', method='button', keep=saved, missing=[*off, *other], order=[saved, *on])
        run_action(session, User.Bob, 'export_history', keep=saved, missing=[*off, *other], order=[saved, *on])
        run_action(session, User.Bob, 'select_group_contact', which=User.Chuck)
        run_action(session, User.Bob, 'check_contact_option', enabled=True)
        run_action(session, User.Bob, 'load_history', method='command', keep=other[0], order=other, missing=[saved, *off, *on])


if __name__ == '__main__':
    unittest.main()
