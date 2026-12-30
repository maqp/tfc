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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestProfileSwitching(unittest.TestCase):
    """Keep contact forms, unsent edits, and delivered messages bound to their profiles."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select their original Main contacts."""
        self.session = load_test_users(self)
        for side, peer in PEERS.items():
            run_action(self.session, side, 'select_group_contact', which=peer)
        for side in self.session.sides:
            run_action(self.session, side, 'create_extra_profile')
            run_action(self.session, side, 'rename_and_select_profile')

    def test_switch_profiles_without_mixing_contacts_or_unsent_messages(self) -> None:
        """Retain contact drafts and cancel edits on switching without sending either draft."""
        session = self.session
        for side in session.sides:
            with self.subTest(installation=side, draft='contact form'):
                run_action(session, side, 'open_contact_setup')
                run_action(session, side, 'check_existing_profile_draft')
                run_action(session, side, 'check_duplicate_contact')
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                peers = [peer for peer in session.sides if peer != side]
                run_action(session, side, 'check_profile_contacts', profile='main', peers=peers)

        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        for profile in ('main', 'private'):
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'select_history_contact', which=profile)
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'check_edit_logging', enabled=True)
            for sender in (User.Alice, User.Bob):
                text = f'{sender} {profile} original before switching profiles'
                run_action(session, sender, 'send_message', text=text)
                for viewer in (User.Alice, User.Bob):
                    run_action(session, viewer, 'check_saved_message', text=text)

        for sender in (User.Alice, User.Bob):
            for source in ('main', 'private'):
                with self.subTest(sender=sender, source=source, draft='message edit'):
                    destination = 'private' if source == 'main' else 'main'
                    original    = f'{sender} {source} original before switching profiles'
                    draft       = f'{sender} {source} unsent message: café 東京 🙂'
                    replacement = f'{sender} {source} unsent edit: Grüße 雪 🌍'
                    probe       = f'{sender} explicit fresh message in {destination} after leaving {source}'
                    for side in (User.Alice, User.Bob):
                        run_action(session, side, 'select_history_contact', which=source)
                    for viewer in session.sides:
                        run_action(session, viewer, 'capture_forwarding_baseline', text=original,
                                   profile=source if viewer in (User.Alice, User.Bob) else 'main',
                                   which=PEERS[viewer], direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming,
                                   count=int(viewer in (User.Alice, User.Bob)))

                    run_action(session, sender, 'open_edit_with_draft', text=original, keep=draft, value=replacement)
                    run_action(session, sender, 'select_history_contact', which=destination)
                    run_action(session, sender, 'check_restored_edit_draft', keep=draft)
                    run_action(session, PEERS[sender], 'select_history_contact', which=destination)
                    for viewer in session.sides:
                        run_action(session, viewer, 'check_forwarding_unsent')
                    for viewer in (User.Alice, User.Bob):
                        peers = [PEERS[viewer]]
                        if destination == 'main':
                            peers = [peer for peer in session.sides if peer != viewer]
                        run_action(session, viewer, 'check_profile_contacts', profile=destination, peers=peers)

                    # Replace the retained composer draft before the only explicit send.
                    run_action(session, sender, 'send_after_abandoned_edit', text=probe)
                    for viewer in (User.Alice, User.Bob):
                        run_action(session, viewer, 'check_message', text=probe,
                                   direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                        for missing in (draft, replacement):
                            run_action(session, viewer, 'check_canceled_message_absent', text=missing, keep=probe)
                        keep   = f'{viewer} {destination} original before switching profiles'
                        hidden = [f'{side} {source} original before switching profiles' for side in (User.Alice, User.Bob)]
                        run_action(session, viewer, 'check_conversation_view', keep=keep,
                                   missing=[*hidden, draft, replacement])
                    for viewer in (User.Chuck, User.David):
                        run_action(session, viewer, 'check_forwarding_unsent')

                    for viewer in (User.Alice, User.Bob):
                        run_action(session, viewer, 'select_history_contact', which=source)
                        keep   = f'{viewer} {source} original before switching profiles'
                        hidden = [f'{side} {destination} original before switching profiles'
                                  for side in (User.Alice, User.Bob)]
                        run_action(session, viewer, 'check_conversation_view', keep=keep,
                                   missing=[*hidden, probe, draft, replacement])
                        run_action(session, viewer, 'check_saved_message', text=original)


if __name__ == '__main__':
    unittest.main()
