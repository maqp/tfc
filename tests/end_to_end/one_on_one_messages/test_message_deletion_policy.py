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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


class TestMessageDeletionPolicy(unittest.TestCase):
    """Let recipients choose whether a friend's deletion request removes their copy."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends with saved histories enabled."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)

    def test_keep_or_delete_a_friends_message_according_to_my_choice(self) -> None:
        """Change the recipient's choice while always removing the sender's own copy."""
        session = self.session
        run_action(session, User.Alice, 'save_deletion_policy', enabled=False)
        for visit, respect in enumerate((False, True, False)):
            with self.subTest(respect_deletion_requests=respect, visit=visit):
                original = f'alice original for deletion choice {visit}'
                reply    = f'bob reply for deletion choice {visit}'
                probe    = f'alice follow-up after deletion choice {visit}'
                run_action(session, User.Bob, 'save_deletion_policy', enabled=respect)
                for sender, text in ((User.Alice, original), (User.Bob, reply)):
                    run_action(session, sender, 'send_message', text=text)
                    for side in session.sides:
                        run_action(session, side, 'check_saved_message', text=text)
                run_action(session, User.Alice, 'delete_message', text=original)
                run_action(session, User.Alice, 'send_message', text=probe)
                for side in session.sides:
                    run_action(session, side, 'check_saved_message', text=probe)
                run_action(session, User.Alice, 'check_deleted_message', which=User.Alice, missing=original, order=[reply, probe])
                action = 'check_deleted_message' if respect else 'check_retained_message'
                run_action(session, User.Bob, action, which=User.Alice, text=original,
                           missing=original if respect else '', order=[reply, probe])
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')
                    keep  = probe if side == User.Alice else reply
                    order = [reply, probe] if side == User.Alice or respect else [original, reply, probe]
                    run_action(session, side, 'load_history', method='command', keep=keep, order=order,
                               missing=original if side == User.Alice or respect else '')
                    run_action(session, side, 'export_history', keep=keep, order=order,
                               missing=original if side == User.Alice or respect else '')
                run_action(session, User.Bob, action, which=User.Alice, text=original, method='loaded',
                           missing=original if respect else '', order=[reply, probe])


if __name__ == '__main__':
    unittest.main()
