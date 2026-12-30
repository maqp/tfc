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
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestProfileOrderTrafficMasking(unittest.TestCase):
    """Keep profile order, selected identities, and drafts intact during traffic masking."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and create two empty profiles using Qt's native drag platform."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            for name in ('Work', 'Personal'):
                run_action(self.session, side, 'create_navigation_profile', text=name)

    def test_prevent_profile_pinning_and_reordering_during_traffic_masking(self) -> None:
        """Reject menus and native drops in both sections, restart, then recover unpinning and dragging."""
        session = self.session
        normal  = ['personal', 'main', 'work']
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'drag_navigation_row', setting='profiles', which='personal', method='main',
                       count=0, order=normal, normal=normal, pinned=[])
            run_action(session, side, 'prepare_settings_contact')

        for pinned_section in (False, True):
            pinned = ['main', 'work'] if pinned_section else []
            order  = ['main', 'work', 'personal'] if pinned_section else normal
            for side in session.sides:
                if pinned_section:
                    run_action(session, side, 'pin_navigation_row', setting='profiles', which='main', enabled=True,
                               order=['main', 'personal', 'work'], normal=normal, pinned=['main'])
                    run_action(session, side, 'pin_navigation_row', setting='profiles', which='work', enabled=True,
                               order=order, normal=normal, pinned=pinned)
                run_action(session, side, 'prepare_settings_contact')
                run_action(session, side, 'set_traffic_masking', enabled=True)
                run_action(session, side, 'check_settings_masking_state', enabled=True)
                run_action(session, side, 'prepare_search_navigation',
                           keep=f'{side} profile masking draft café 東京 🙂')
                # The worker stops on a failed check, so let the failure end the journey.
                for target in ('main', 'work', 'personal'):
                    run_action(session, side, 'check_masked_navigation_pin', setting='profiles', which=target,
                               order=order, normal=normal, pinned=pinned)
                run_action(session, side, 'reject_masked_navigation_drag', setting='profiles',
                           which='main', method='work', count=1 if pinned_section else 2,
                           order=order, normal=normal, pinned=pinned)
                run_action(session, side, 'set_traffic_masking', enabled=False)
                run_action(session, side, 'check_settings_masking_state', enabled=False)

            for sender, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                text = f'{sender} profile route after rejected masked navigation {pinned_section}'
                run_action(session, sender, 'send_after_abandoned_edit', text=text)
                run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)

        session.restart()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'check_navigation_order', setting='profiles',
                       order=['main', 'work', 'personal'], normal=normal, pinned=['main', 'work'])

            run_action(session, side, 'pin_navigation_row', setting='profiles', which='work', enabled=False,
                       order=['main', 'personal', 'work'], normal=normal, pinned=['main'])
            run_action(session, side, 'pin_navigation_row', setting='profiles', which='main', enabled=False,
                       order=normal, normal=normal, pinned=[])
            run_action(session, side, 'drag_navigation_row', setting='profiles', which='main', method='work',
                       count=2, order=['personal', 'work', 'main'], normal=['personal', 'work', 'main'], pinned=[])


if __name__ == '__main__':
    unittest.main()
