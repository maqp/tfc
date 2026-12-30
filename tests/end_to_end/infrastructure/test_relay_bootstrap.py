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
import time
import unittest

from collections.abc import Callable
from pathlib import Path
from threading import Event
from unittest.mock import patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.statics import BufferFileDir, BufferFileName, DataDir, ProgramID
from src.common.utils.io_replay import FILE_CACHE_DIR_NAME, INCOMING_DIR_NAME, OUTGOING_DIR_NAME
from src.gui.common.accent_settings import RELAY_GUI_SETTINGS_PATH
from tests.end_to_end.common.e2e_settings import NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import deliver_file, wait_for_profile_route, wait_for_relay_buffers
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestRelayBootstrap(unittest.TestCase):
    """Require a complete Relay Setup before confirming a fresh installation."""

    def assert_relay_has_not_written_setup_caches(self, working: Path) -> None:
        """Require the replay, packet-history, and GUI caches to remain empty before setup completes."""
        cache_files: list[Path] = []
        for directory in (INCOMING_DIR_NAME, OUTGOING_DIR_NAME, FILE_CACHE_DIR_NAME):
            cache = working / directory / ProgramID.RP
            cache_files.extend(path.relative_to(working) for path in cache.rglob('*') if path.is_file())
        if (working / RELAY_GUI_SETTINGS_PATH).exists():
            cache_files.append(RELAY_GUI_SETTINGS_PATH)
        self.assertEqual(sorted(cache_files), [], 'Relay wrote cache files before completing Relay Setup')

    def test_resending_relay_setup_after_interruption_lets_me_exchange_messages(self) -> None:
        """Withhold or reorder real setup datagrams, then finish setup and send both ways."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_RELAY_BOOTSTRAP': '1'}))
        session = self.enterContext(FunctionalitySession((User.Alice, User.Bob), initial_setup=True, settings=True))
        fault   = session.shared / 'relay-setup-fault'
        fault.write_text('missing-key')
        for side in session.sides:
            run_action(session, side, 'create_master_passwords')

        working = session.working_dirs[User.Alice]
        run_action(session, User.Alice, 'check_incomplete_relay_setup', method='missing-key')
        self.assert_relay_has_not_written_setup_caches(working)

        for mode in ('late-key', 'missing-snapshot', 'missing-completion', 'early-completion'):
            with self.subTest(interruption=mode):
                fault.write_text(mode)
                run_action(session, User.Alice, 'retry_relay_setup')
                run_action(session, User.Alice, 'check_incomplete_relay_setup', method=mode)
                self.assert_relay_has_not_written_setup_caches(working)

        fault.unlink()
        run_action(session, User.Alice, 'retry_relay_setup')
        for side in session.sides:
            run_action(session, side, 'complete_initial_setup')
            run_action(session, side, 'check_initial_setup')

        exchanges = {side: session.send(side, 'exchange_initial_contacts') for side in session.sides}
        for side, command in exchanges.items():
            session.wait_result(side, command)
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can send after Alice resends Relay Setup Data'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


class TestRelaySetupResend(unittest.TestCase):
    """Restore established Relay profiles with their own chats and access restrictions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Start fresh friends, with Bob in both Default and Work."""
        self.session = self.enterContext(FunctionalitySession((User.Alice, User.Bob, User.Chuck), group=True, settings=True))
        session      = self.session

        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        alice_chuck = session.send(User.Alice, 'add_peer_contact', which=User.Chuck)
        chuck_alice = session.send(User.Chuck, 'add_peer_contact', which=User.Alice)
        session.wait_result(User.Alice, alice_chuck)
        session.wait_result(User.Chuck, chuck_alice)
        alice_bob = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_alice = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_bob)
        session.wait_result(User.Bob, bob_alice)

        self.select_bob_chat('main')
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', name='Friends', members=[User.Bob, User.Chuck])
        self.select_bob_chat('work')
        run_action(session, User.Alice, 'create_control_group', which=User.Bob)
        run_action(session, User.Bob, 'join_expanded_group', which='control', name='Side Room', members=[User.Alice],
                   member_profiles={User.Alice: 'work'})
        for profile in ('main', 'work'):
            self.select_bob_chat(profile)
            for side in (User.Alice, User.Bob):
                run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)

        run_action(session, User.Alice, 'pin_navigation_row', setting='profiles', which='work', enabled=True,
                   order=['work', 'main', 'personal'], pinned=['work'])
        self.select_bob_chat('main')
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='main',
                   which='friends', enabled=True, order=['friends', User.Bob, User.Chuck],
                   normal=[User.Bob, User.Chuck, 'friends'], pinned=['friends'])
        self.select_bob_chat('main')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')

    def select_bob_chat(self, profile: str) -> None:
        """Select the matching Bob conversation at both ends."""
        run_action(self.session, User.Alice, 'select_navigation_contact', profile=profile, which=User.Bob)
        run_action(self.session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice,
                   method='work' if profile == 'work' else '')

    def check_profiles_and_groups(self) -> None:
        """Compare visible navigation, exact group memberships, and profile-specific blocking."""
        session = self.session
        run_action(session, User.Alice, 'check_navigation_order', setting='profiles',
                   order=['work', 'main', 'personal'], pinned=['work'])
        for profile, label, name, order, normal, pinned, members in (
                ('main', 'friends', 'Friends', ['friends', User.Bob, User.Chuck],
                 [User.Bob, User.Chuck, 'friends'], ['friends'], [User.Bob, User.Chuck]),
                ('work', 'control', 'Side Room', [User.Bob, 'control'],
                 [User.Bob, 'control'], [], [User.Bob])):
            run_action(session, User.Alice, 'select_navigation_contact', profile=profile,
                       which=User.Chuck if profile == 'main' else User.Bob)
            run_action(session, User.Alice, 'check_navigation_order', setting='conversations', profile=profile,
                       order=order, normal=normal, pinned=pinned)
            run_action(session, User.Alice, 'check_group_membership', which=label, name=name, members=members)
            run_action(session, User.Alice, 'check_relay_group_membership', profile=profile, which=label, members=members)
        run_action(session, User.Alice, 'check_profile_blocking_isolation', which=User.Chuck, enabled=True)

    def test_resending_relay_setup_keeps_my_profile_order_groups_and_blocked_contact(self) -> None:
        """Resend in two export orders, reopen, and keep Default Bob blocked while Work delivers."""
        session = self.session
        work    = read_record(session.shared / 'alice.ordering_Work.json')
        assert work is not None
        blocked_text = 'Bob sent this to Default while blocked'
        blocked_file = 'held-in-default.bin'
        run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice)
        run_action(session, User.Bob, 'send_message', text=blocked_text)
        run_action(session, User.Bob, 'send_file', file_name=blocked_file)
        wait_for_relay_buffers(session, User.Bob)

        for order in ('original', 'reverse'):
            with self.subTest(export_order=order):
                if order == 'reverse':
                    session.restart()
                    self.check_profiles_and_groups()
                self.select_bob_chat('work')
                run_action(session, User.Alice, 'resend_relay_setup_in_order', method=order, enabled=True)
                self.check_profiles_and_groups()
                text = f'Side Room after {order} Relay Setup Data'
                run_action(session, User.Alice, 'select_control_group')
                run_action(session, User.Alice, 'send_control_group_message', text=text)
                run_action(session, User.Bob, 'check_control_group_message', text=text, direction=MsgDir.Incoming)
                run_action(session, User.Chuck, 'check_group_message_absent', text=text)
                run_action(session, User.Alice, 'check_message_absent', text=blocked_text)
                run_action(session, User.Alice, 'check_file_cancelled', file_name=blocked_file)
                wait_for_relay_buffers(session, User.Bob)

        self.check_work_delivery_after_delayed_connection(work['address'])
        run_action(session, User.Alice, 'check_restored_blocking')
        run_action(session, User.Alice, 'watch_incoming_file')
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        run_action(session, User.Alice, 'check_message', text=blocked_text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_file', file_name=blocked_file)
        wait_for_relay_buffers(session, User.Bob, pending=False)

    def check_work_delivery_after_delayed_connection(self, address: str) -> None:
        """Hold a Work download, then receive it and deliver attachments with masking on and off."""
        session = self.session
        self.select_bob_chat('work')

        attempted = Event()
        text      = 'Work message waiting for Relay to reconnect'

        def hold_work_request(profile: str, path: str) -> bool:
            """Interrupt Work's onion requests while allowing other profiles to connect."""
            if profile != address:
                return False
            if path == '/':
                attempted.set()
            return True

        session.router.drop_request = hold_work_request
        try:
            run_action(session, User.Alice, 'send_message', text=text)
            self.assertTrue(attempted.wait(NETWORK_STATE_TIMEOUT_SECONDS), 'Bob did not try to connect to Work')
            run_action(session, User.Bob, 'check_message_absent', text=text)
        finally:
            session.router.drop_request = None
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        deliver_file(session, User.Alice, User.Bob, 'work-after-reconnect.bin')

        for enabled in (True, False):
            run_action(session, User.Alice, 'set_traffic_masking', enabled=enabled)
            run_action(session, User.Alice, 'check_settings_masking_state', enabled=enabled)
            phase = 'enabled' if enabled else 'disabled'
            text  = f'Work message with Traffic Masking {phase}'
            run_action(session, User.Alice, 'send_message', text=text)
            run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
            file_name = f'work-traffic-masking-{phase}.bin'
            if enabled:
                run_action(session, User.Alice, 'send_file', file_name=file_name)
                run_action(session, User.Bob, 'check_masked_file_received', file_name=file_name)
                run_action(session, User.Bob, 'open_received_file_link', file_name=file_name)
            else:
                deliver_file(session, User.Alice, User.Bob, file_name)


class TestRelayStorage(unittest.TestCase):
    """Keep shared Relay preferences and profile-owned data available where they belong."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Open Alice and Bob's established conversations in Default."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        self.select_conversations('main')

    def select_conversations(self, profile: str) -> None:
        """Switch both users through the selected profile's visible contact row."""
        for side in self.session.sides:
            run_action(self.session, side, 'select_history_contact', which=profile)

    def address(self,
                side        : User,
                record_type : str  = 'address',
                ) -> str:
        """Resolve an account from the normal setup or profile-creation handoff."""
        record = read_record(self.session.shared / f'{side}.{record_type}.json')
        self.assertIsNotNone(record)
        assert record is not None
        return record['address']

    def wait_for(self, condition: Callable[[], bool], failure: str) -> None:
        """Wait for real Relay disk writes and acknowledged buffer removal."""
        deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            self.session.check_workers()
            if condition():
                return
            time.sleep(0.1)
        self.fail(failure)

    def reopen(self) -> None:
        """Reopen both installations and require their exact saved profile identities."""
        for side in self.session.sides:
            run_action(self.session, side, 'capture_migration_restart')
        self.session.restart()

    def test_switching_profiles_and_reopening_delivers_each_queued_message_to_its_own_chat(self) -> None:
        """Hold each profile's real download across restart and then release the routes one at a time."""
        session = self.session
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        alice_exchange = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob_exchange   = session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_exchange)
        session.wait_result(User.Bob, bob_exchange)

        addresses = {'main': self.address(User.Alice), 'work': self.address(User.Alice, 'ordering_Work')}
        held     = set(addresses.values())
        router   = session.router

        def hold_download(address: str, path: str) -> bool:
            """Leave Alice's outbound messages on disk until the chosen profile is released."""
            with router.lock:
                return address in held and path.rpartition('/')[0].endswith('/messages')

        router.drop_request = hold_download

        directory = session.working_dirs[User.Alice] / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
        pattern   = f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*'

        messages = {'main': 'Default message held over reopening', 'work': 'Work message held over reopening'}
        buffers  : dict[str, Path] = {}

        for profile, text in messages.items():
            run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=User.Bob)
            before = set(directory.rglob(pattern))
            run_action(session, User.Alice, 'send_message', text=text)
            self.wait_for(lambda: bool(set(directory.rglob(pattern)) - before), f'{profile} message was not buffered')
            new_paths = set(directory.rglob(pattern)) - before
            self.assertEqual(len(new_paths), 1)
            buffers[profile] = new_paths.pop()
            run_action(session, User.Bob, 'check_message_absent', text=text)

        self.assertNotEqual(buffers['main'].parent, buffers['work'].parent)
        ciphertext = {path: path.read_bytes() for path in buffers.values()}
        self.reopen()
        for path, contents in ciphertext.items():
            self.assertEqual(path.read_bytes(), contents, 'Reopening changed an undelivered Relay buffer')

        for profile in messages:
            run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice,
                       method='work' if profile == 'work' else '')
            with router.lock:
                held.remove(addresses[profile])
            run_action(session, User.Bob, 'check_message', text=messages[profile], direction=MsgDir.Incoming)
            self.wait_for(lambda: not buffers[profile].exists(), f'{profile} acknowledgement did not clear its buffer')
            if profile == 'main':
                run_action(session, User.Bob, 'check_message_absent', text=messages['work'])
                self.assertEqual(buffers['work'].read_bytes(), ciphertext[buffers['work']])
        router.drop_request = None

    def test_deleting_a_profile_and_reopening_keeps_relay_settings_and_only_saved_history(self) -> None:
        """Remove Work's stored data and restore Relay preferences and authenticated packet history."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='allow_contact_requests', enabled=False)
        run_action(session, User.Alice, 'save_settings_changes')

        text = 'Default message before deleting Work'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_relay_packet_history', enabled=False)

        for name in ('Work', 'Personal'):
            run_action(session, User.Alice, 'create_navigation_profile', text=name)
        work     = self.address(User.Alice, 'ordering_Work')
        personal = self.address(User.Alice, 'ordering_Personal')
        main     = self.address(User.Alice)

        database_dir = session.working_dirs[User.Alice] / DataDir.USER_DATA

        def profile_files(onion_address: str) -> set[Path]:
            """Find Relay databases named for the exact profile key, including temporary writes."""
            key = OnionPublicKeyProfile.from_onion_address(onion_address).public_bytes_raw.hex()
            return set(database_dir.glob(f'{ProgramID.RP}_*_{key}*'))

        self.wait_for(lambda: all(profile_files(address) for address in (main, work, personal)),
                      'Relay did not create per-profile encrypted storage')
        run_action(session, User.Alice, 'check_contact_request_setting', enabled=False)
        wait_for_profile_route(session, work, online=True)
        run_action(session, User.Alice, 'delete_navigation_profile', setting='profiles', which='work')
        wait_for_profile_route(session, work, online=False)
        self.assertFalse(profile_files(work), 'Deleting Work left its Relay databases on disk')
        for profile in (main, personal):
            self.assertTrue(profile_files(profile), "Deleting Work removed another profile's databases")

        self.reopen()
        wait_for_profile_route(session, work, online=False)
        self.assertFalse(profile_files(work), "Reopening recreated the deleted profile's Relay databases")
        for profile in (main, personal):
            self.assertTrue(profile_files(profile), "Reopening lost a surviving profile's Relay databases")
        run_action(session, User.Alice, 'check_contact_request_setting', enabled=False)
        run_action(session, User.Alice, 'check_relay_packet_history', enabled=True)

        for side in session.sides:
            run_action(session, side, 'show_system_log')
        self.select_conversations('main')
        text = 'Default message after reopening without Work'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
