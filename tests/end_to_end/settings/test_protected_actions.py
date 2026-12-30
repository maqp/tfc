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

from typing import Optional as O

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
ACCESS_POLICIES = ('auth_clear_packet_history', 'auth_contact_nickname',
                   'auth_group_name', 'ask_password_for_log_access')


class TestProtectedActions(unittest.TestCase):
    """Apply saved password policies to real contact, group, packet, and history controls."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, save direct controls, and join the same four-person group."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for sender in session.sides:
            text = f'{sender} protected application history control'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)

        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    def test_require_passwords_for_protected_contact_and_history_actions(self) -> None:
        """Cancel protected actions, authenticate them, relax their policies, and restore protection."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            if phase != 'protected':
                for side in session.sides:
                    run_action(session, side, 'open_settings_dialog')
                    for setting in ACCESS_POLICIES:
                        run_action(session, side, 'edit_bool_setting', setting=setting, enabled=enabled)
                    action = 'save_settings_changes' if enabled else 'save_access_policy_batch'
                    run_action(session, side, action)

            # Reopen saved-only history and persisted policies without live rows satisfying the load check.
            session.restart()
            for side in session.sides:
                with self.subTest(installation=side, phase=phase):
                    run_action(session, side, 'open_settings_dialog')
                    for setting in ACCESS_POLICIES:
                        run_action(session, side, 'check_bool_setting', setting=setting, enabled=enabled)
                    run_action(session, side, 'close_settings_dialog')
                    run_action(session, side, 'select_group_contact', which=PEERS[side])
                    run_action(session, side, 'check_packet_history_policy', enabled=enabled)
                    nick = f'{side} {phase} {PEERS[side]}' if enabled else PEERS[side].title()
                    run_action(session, side, 'check_contact_name_policy', enabled=enabled, nick=nick)
                    group = f'{side} {phase} Friends' if enabled else 'Friends'
                    run_action(session, side, 'check_group_name_policy', enabled=enabled, nick=group)
                    run_action(session, side, 'select_group_contact', which=PEERS[side])
                    run_action(session, side, 'check_log_access_policy', enabled=enabled,
                               text=f'{side} protected application history control')

        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name=f'{side} restored Friends', members=members)
            run_action(session, side, 'select_group_contact', which=PEERS[side])
        for sender in session.sides:
            text = f'{sender} fresh probe after restoring application access policies'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)


TRANSMITTER_PASSWORD_RULES = {
    'General': {
        'auth_send_message':          'Send message',
        'auth_edit_message':          'Edit message',
        'auth_delete_message':        'Delete message',
        'auth_send_file':             'Send file',
        'auth_clear_packet_history': 'Clear packet history',
        'auth_resend_relay_setup':    'Resend Relay setup data',
        'auth_relay_settings':        'Change Relay settings',
        'auth_classify':              'Classify',
        'auth_declassify':            'Declassify',
    },
    'Profile settings': {
        'auth_create_profile':    'Create profile',
        'auth_delete_profile':    'Delete profile',
        'auth_migrate_profile':   'Migrate profile',
        'auth_profile_online':    'Bring profile online/offline',
        'auth_profile_settings':  'Save profile settings',
    },
    'Contact settings': {
        'auth_share_contact':     'Share contact',
        'auth_start_psk_import':  'Start PSK import',
        'auth_traffic_masking':   'Change traffic masking',
    },
    'Group settings': {
        'auth_create_join_group': 'Create/join group',
    },
}
PASSWORD_RULES_OFF_BY_DEFAULT = {'auth_send_message', 'auth_edit_message',
                                 'auth_create_profile', 'auth_traffic_masking'}


class TestTransmitterPasswordRules(unittest.TestCase):
    """Apply the expanded Settings password rules to established conversations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_transmitter_password_rules_keep_their_settings_after_i_reopen_the_app(self) -> None:
        """Find each rule by its label and verify disabled and restored rules across login."""
        session = self.session
        self.check_password_rules()
        for enabled in (True, False, True):
            with self.subTest(password_required=enabled):
                self.save_password_rules(enabled)
                session.restart()
                self.check_password_rules(enabled)

    def save_password_rules(self, enabled: bool) -> None:
        """Set all the expanded rules in Access controls and save them."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        for rules in TRANSMITTER_PASSWORD_RULES.values():
            for key in rules:
                run_action(session, User.Alice, 'edit_bool_setting', setting=key, enabled=enabled)
        run_action(session, User.Alice, 'save_settings_changes')

    def check_password_rules(self, enabled: O[bool] = None) -> None:
        """Inspect the label, section, and saved state of each password switch."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        for section, rules in TRANSMITTER_PASSWORD_RULES.items():
            for key, label in rules.items():
                expected = key not in PASSWORD_RULES_OFF_BY_DEFAULT if enabled is None else enabled
                run_action(session, User.Alice, 'check_bool_setting', setting=key, enabled=expected,
                           method='check_password_policy', text=label, value=section)
        run_action(session, User.Alice, 'close_settings_dialog')

    def test_reading_access_controls_help_keeps_my_unsaved_password_choices(self) -> None:
        """Read distinct risks for Send message and Declassify without losing either draft switch."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_send_message', enabled=True)
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_declassify', enabled=False)

        for setting, action, risk in (
                ('auth_send_message', 'Send message',
                 'Attacker with brief physical access can send (whisper) messages to your contacts in your name.'),
                ('auth_declassify', 'Declassify',
                 'Attacker with brief physical access can export unencrypted files from your Source Computer '
                 'to the Networked Computer.')):
            with self.subTest(action=action):
                run_action(session, User.Alice, 'read_access_control_help', setting=setting, text=action, value=risk)
                run_action(session, User.Alice, 'check_bool_setting', setting='auth_send_message', enabled=True)
                run_action(session, User.Alice, 'check_bool_setting', setting='auth_declassify', enabled=False)
        run_action(session, User.Alice, 'close_settings_dialog')

    def test_clear_histories_keeps_my_packets_until_i_approve_with_my_saved_password_rule(self) -> None:
        """Keep packet records through rejection, then clear them on all three programs."""
        session = self.session
        for password_required in (True, False):
            with self.subTest(password_required=password_required):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_clear_packet_history',
                           enabled=password_required)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')
                for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} sends a message before clearing packet history ({password_required})'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, User.Alice, 'check_packet_history_policy', enabled=password_required, method='clear')
                text = f'Alice can still chat after clearing packet history ({password_required})'
                run_action(session, User.Alice, 'send_message', text=text)
                run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_sending_editing_and_deleting_messages_obey_my_saved_password_rules(self) -> None:
        """Keep rejected drafts and originals, then deliver approved sends, edits, and deletions."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Bob, 'save_deletion_policy', enabled=True)
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                self.save_password_rules(enabled)
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')

                original = f'alice {phase} original message'
                edited   = f'alice {phase} edited message'
                control  = f'alice {phase} message kept after deletion'
                policy   = {'method': 'check_password_policy', 'enabled': enabled}

                for text in (control, original):
                    run_action(session, User.Alice, 'send_message', text=text, **policy)
                    run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, User.Alice, 'edit_message', text=original, keep=edited, **policy)
                for side in session.sides:
                    run_action(session, side, 'check_saved_message', text=edited)
                run_action(session, User.Alice, 'delete_message', text=edited, **policy)
                for side in session.sides:
                    run_action(session, side, 'check_deleted_message', which=User.Alice,
                               missing=[original, edited], order=[control])

    def test_creating_and_joining_a_group_obey_my_saved_password_rule(self) -> None:
        """Keep both group drafts through rejection and deliver chat after both submissions."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                for side in session.sides:
                    run_action(session, side, 'open_settings_dialog')
                    run_action(session, side, 'edit_bool_setting', setting='auth_create_join_group', enabled=enabled)
                    run_action(session, side, 'save_settings_changes')
                session.restart()

                run_action(session, User.Alice, 'create_group', method='check_password_policy', enabled=enabled)
                run_action(session, User.Bob, 'join_group', method='check_password_policy', enabled=enabled)
                text = f'Friends can chat after {phase} group setup'
                run_action(session, User.Alice, 'send_group_message', text=text)
                run_action(session, User.Bob, 'check_group_message', text=text, direction=MsgDir.Incoming)
                if phase != 'restored':
                    for side in (User.Bob, User.Alice):
                        run_action(session, side, 'confirm_group_removal')
                    (session.shared / 'alice.group.json').unlink()

    def test_turning_traffic_masking_on_and_off_obeys_my_saved_password_rule(self) -> None:
        """Keep the current masking state through rejection and apply approved changes on both endpoints."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_traffic_masking', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                run_action(session, User.Alice, 'prepare_settings_contact')
                for masking in (True, False):
                    method = 'protected' if enabled else 'relaxed'
                    run_action(session, User.Alice, 'set_traffic_masking', enabled=masking, method=method)
                    run_action(session, User.Alice, 'check_settings_masking_state', enabled=masking)

    def test_changing_contact_requests_on_relay_obeys_my_saved_password_rule(self) -> None:
        """Keep Relay's current policy through rejection and apply only the approved Settings save."""
        session = self.session
        for phase, enabled, allow in (('protected', True, False),
                                      ('relaxed', False, True),
                                      ('restored', True, False)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_relay_settings', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                run_action(session, User.Alice, 'check_contact_request_setting', enabled=not allow)
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='allow_contact_requests', enabled=allow)
                if enabled:
                    run_action(session, User.Alice, 'begin_protected_settings_save', method='relay_contact_requests',
                               enabled=allow)
                    run_action(session, User.Alice, 'reject_settings_password')
                    run_action(session, User.Alice, 'check_contact_request_setting', enabled=not allow)
                    run_action(session, User.Alice, 'cancel_settings_authentication')
                    run_action(session, User.Alice, 'check_contact_request_setting', enabled=not allow)
                    run_action(session, User.Alice, 'check_bool_setting', setting='allow_contact_requests', enabled=allow)
                    run_action(session, User.Alice, 'begin_protected_settings_save', method='relay_contact_requests',
                               enabled=allow)
                    run_action(session, User.Alice, 'authenticate_settings_save')
                else:
                    run_action(session, User.Alice, 'save_settings_dialog')
                run_action(session, User.Alice, 'check_contact_request_setting', enabled=allow)

    def test_resending_relay_setup_obeys_my_saved_password_rule(self) -> None:
        """Confirm Relay only after the approved resend and deliver a new message afterward."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_resend_relay_setup', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                run_action(session, User.Alice, 'resend_relay_setup_with_password_policy', enabled=enabled)
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')
                text = f'Bob can chat after {phase} Relay setup replay'
                run_action(session, User.Alice, 'send_message', text=text)
                run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)


class TestFreshAccessControls(unittest.TestCase):
    """Start TFC with empty data directories and its built-in password rules."""

    def test_i_can_send_edit_create_a_profile_and_change_masking_without_a_password_on_first_use(self) -> None:
        """Read the four off switches, deliver a message and edit, toggle masking, and create Work."""
        session = self.enterContext(FunctionalitySession(group=True, settings=True))
        run_action(session, User.Alice, 'open_settings_dialog')
        for section, rules in TRANSMITTER_PASSWORD_RULES.items():
            for setting, label in rules.items():
                if setting in PASSWORD_RULES_OFF_BY_DEFAULT:
                    run_action(session, User.Alice, 'check_bool_setting', setting=setting, enabled=False,
                               method='check_password_policy', text=label, value=section)
        run_action(session, User.Alice, 'close_settings_dialog')

        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        policy   = {'method': 'check_password_policy', 'enabled': False}
        original = 'Alice sends a message with the default password rules'
        edited   = 'Alice edits a message with the default password rules'
        run_action(session, User.Alice, 'send_message', text=original, **policy)
        run_action(session, User.Bob, 'check_message', text=original, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'edit_message', text=original, keep=edited, **policy)
        run_action(session, User.Bob, 'check_message', text=edited, direction=MsgDir.Incoming)

        for masking in (True, False):
            run_action(session, User.Alice, 'set_traffic_masking', enabled=masking, method='relaxed')
            run_action(session, User.Alice, 'check_settings_masking_state', enabled=masking)
        run_action(session, User.Alice, 'create_extra_profile', **policy)


if __name__ == '__main__':
    unittest.main()
