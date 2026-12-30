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


class TestMessageEditHistory(unittest.TestCase):
    """Edit saved messages and retain their revisions through restart and export."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_edit_older_message_after_loading_saved_history(self) -> None:
        """Edit an older loaded message while the peer's original exists only in its log."""
        markers = ['alice before stored edit', 'alice stored original', 'alice after stored edit',
                   'bob before stored edit', 'bob stored control', 'bob after stored edit']
        edited  = 'alice stored replacement: café 東京 🙂'
        order   = list(markers)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for text in markers:
            sender = User(text.split(' ', 1)[0])
            run_action(session, sender, 'send_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
        for side, text in ((User.Alice, markers[1]), (User.Bob, markers[4])):
            run_action(session, side, 'load_history', method='command', keep=f'{side} before stored edit', order=order)
            run_action(session, side, 'capture_direct_edit', text=text, order=order)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_edit_original_only_stored', which=User.Alice, order=order)
        run_action(session, User.Alice, 'load_history', method='button', keep=markers[0], order=order)
        run_action(session, User.Bob, 'check_edit_original_only_stored', which=User.Alice, order=order)
        run_action(session, User.Alice, 'edit_message', text=markers[1], keep=edited)
        order[1] = edited
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], enabled=True)
            run_action(session, side, 'load_history', method='command', keep=f'{side} before stored edit', order=order,
                       missing=markers[1])
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], method='loaded', enabled=True)

        for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
            run_action(session, side, 'check_revision_view', which=User.Alice, method=endpoint,
                       setting='history', order=[markers[1], edited])

    def test_keep_message_edits_after_restart_and_history_export(self) -> None:
        """Restart after a stored edit and retain its identity, exports, and revision viewers."""
        markers = ['alice before stored edit', 'alice stored original', 'alice after stored edit',
                   'bob before stored edit', 'bob stored control', 'bob after stored edit']
        edited  = 'alice stored replacement: café 東京 🙂'
        order   = list(markers)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for text in markers:
            sender = User(text.split(' ', 1)[0])
            run_action(session, sender, 'send_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
        for side, text in ((User.Alice, markers[1]), (User.Bob, markers[4])):
            run_action(session, side, 'load_history', method='command', keep=f'{side} before stored edit', order=order)
            run_action(session, side, 'capture_direct_edit', text=text, order=order)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_edit_original_only_stored', which=User.Alice, order=order)
        run_action(session, User.Alice, 'load_history', method='button', keep=markers[0], order=order)
        run_action(session, User.Bob, 'check_edit_original_only_stored', which=User.Alice, order=order)
        run_action(session, User.Alice, 'edit_message', text=markers[1], keep=edited)
        order[1] = edited
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], enabled=True)
            run_action(session, side, 'load_history', method='command', keep=f'{side} before stored edit', order=order,
                       missing=markers[1])
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], method='loaded', enabled=True)

        session.restart()
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], enabled=False)
            run_action(session, side, 'load_history', method='button', keep=f'{side} before stored edit', order=order,
                       missing=markers[1])
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], method='loaded', enabled=False)
            run_action(session, side, 'export_history', keep=edited if side == User.Alice else markers[3],
                       missing=markers[1])
            run_action(session, side, 'check_stored_edit_exports', which=User.Alice, text=edited, direction=direction,
                       order=order)
            run_action(session, side, 'check_stored_edit', which=User.Alice, text=edited, direction=direction, order=order,
                       revisions=[markers[1], edited], method='loaded', enabled=False)
        for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
            run_action(session, side, 'check_revision_view', which=User.Alice, method=endpoint,
                       setting='history', order=[markers[1], edited])


if __name__ == '__main__':
    unittest.main()
