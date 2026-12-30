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

import faulthandler
import hashlib
import os
import signal
import sys
import time
import traceback

from contextlib import AbstractContextManager, ExitStack, nullcontext
from functools import partial
from pathlib import Path
from queue import Empty
from types import SimpleNamespace
from typing import TYPE_CHECKING, Callable, cast, Optional as O
from unittest.mock import patch

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QContextMenuEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QMenu, QPushButton

from src.backend.relay.process_onion_service import Tor
from src.common.crypto.hybrid_key_exchange import user_uses_ml_kem_public_key
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.launch_args import LaunchArgumentsLocalTest
from src.common.statics import DataDir, FieldLength, MAX_PASSWORD_INPUT_LENGTH, ProgramID, TFCSettingKey
from src.common.types_custom import BoolDataDiodeSockets, IntAutoLockTimeout, IntLocalTestProfile
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.database.db_settings import Settings
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from src.gui.receiver.backend_and_state.window_state import ReceiverGUIMessageQueueData
from src.gui.transmitter.statics import NICK_MAX_LENGTH
from tests.end_to_end.commands.session_steps import control_inactivity_clocks
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.blocking_steps import pause_receiver_contact_traffic
from tests.end_to_end.common.e2e_settings import (
    RELAY_BOOTSTRAP_TIMEOUT_SECONDS,
    RESUME_LOGIN_TIMEOUT_SECONDS,
    STARTUP_TIMEOUT_SECONDS,
    WORKER_SESSION_TIMEOUT_SECONDS,
    configure_qt_platform,
    run_e2e_local_test_gui,
)
from tests.end_to_end.common.emoji_steps import EmojiBrowserSteps
from tests.end_to_end.common.gui_input import check_action_password, focus_widget, paste_text, reject_action_password
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.local_test_profiles import lease_local_flask_port
from tests.end_to_end.common.scheduling_steps import (
    check_scheduled_message,
    choose_scheduled_action,
    open_schedule,
    schedule_draft,
    scheduled_bubbles,
    scheduled_message_delivered,
    send_scheduled_message_now,
    submit_schedule,
)
from tests.end_to_end.common.statics import MsgDir, User

if TYPE_CHECKING:
    from src.common.launch_args import LaunchArgumentsTCB
    from src.database.db_masterkey import MasterKey


# noinspection PyProtectedMember
class FunctionalityJourney(EmojiBrowserSteps):
    """Perform user actions only after both endpoints have matching hybrid keys."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.delayed_receiver_message: O[ReceiverGUIMessageQueueData] = None

        self.last_command        = ''
        self.last_message_report = 0.0
        self.readding_contact = False
        self.resume_navigation_deadline = 0.0

    def wait(self,
             stage        : str,
             predicate    : Callable[[], bool],
             continuation : Callable[[], None],
             *,
             deadline     : O[float] = None,
             ) -> None:
        """Honor controller shutdown while waiting for an unfinished GUI action."""
        command = read_record(self.file(self.side, 'command'))
        if command is not None and command['action'] == 'shutdown':
            self.done = True
            self.window.close()
            return
        super().wait(stage, predicate, continuation, deadline=deadline)

    def required_record(self, side: str, kind: str) -> dict[str, str]:
        """Read a required handoff record and fail with its identity if absent."""
        record = read_record(self.file(side, kind))
        if record is None:
            raise AssertionError(f'Missing {side} {kind} handoff record')
        return record

    def compare_fingerprints(self) -> None:
        """Use the normal hybrid verification, then keep the GUI session alive."""
        ours   = read_record(self.file(self.side, 'fingerprint'))
        theirs = read_record(self.file(self.other, 'fingerprint'))

        if ours is None or theirs is None:
            raise AssertionError('Both fingerprint records are required')

        if (ours['peer'] != theirs['address'] or theirs['peer'] != ours['address']
                or ours['tx'] != theirs['rx'] or ours['rx'] != theirs['tx']):
            raise AssertionError('Alice and Bob have different hybrid key fingerprints')

        self.wait('message composer ready after key exchange',
                  self.message_composer_ready, self.send_greeting)

    def input_relay_key(self) -> None:
        """Select Main's Relay tab before copying a re-added contact's key."""
        if self.readding_contact:
            relay = self.window.relay
            tabs = relay._profile_tabs
            index = tabs.profile_index(self.own_address)
            if index < 0:
                raise AssertionError('Main Relay profile tab was missing')
            QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
        super().input_relay_key()

    def publish_completion(self) -> None:
        """Require both Receivers to show the Tor-delivered greetings first."""
        if self.readding_contact:
            publish(self.file(self.side, 'readded'), {'address': self.own_address})
            self.wait('both re-added contacts exchange greetings',
                      lambda: all(self.file(side, 'readded').exists() for side in (User.Alice, User.Bob)),
                      self.finish_command)
            return
        if self.dedicated_mode:
            self.publish_dedicated_completion()
            return

        publish(self.file(self.side, 'complete'), {'address': self.own_address})

        self.wait('both Receivers show sent and received greetings',
                  lambda: all(self.file(side, 'complete').exists()
                              for side in (User.Alice, User.Bob)),
                  self.publish_ready)

    def publish_ready(self) -> None:
        """Signal that this real app is ready for repeated test actions."""
        self.initial_own_address  = self.own_address
        self.initial_peer_address = self.peer_address

        tx = self.window.transmitter._conversation_page

        self.main_profile_id = next(profile.profile_pub_key for profile in tx.backend.list_profiles()
                                    if profile.onion_address == self.own_address)
        publish(self.file(self.side, 'local_key_digest'),
                {'sha256': hashlib.sha256(self.initial_key.encode('ascii')).hexdigest(),
                 'key': self.initial_key})
        publish(self.file(self.side, 'ready'), {'address': self.own_address})
        self.poll_commands()

    def ready(self, window) -> None:
        """Register once, then use persisted login pages on relaunch."""
        if os.environ.get('TFC_E2E_RESUME') != '1':
            super().ready(window)
            return
        self.window = window
        self.guarded(self.resume_login)

    def resume_login(self) -> None:
        """Reject obsolete passwords before opening the existing installation."""
        self.stage = 'resumed login'
        publish(self.file(self.side, 'stage'), {'stage': self.stage})
        if (os.environ.get('TFC_E2E_SETTINGS') == '1'
                and os.environ.get('TFC_E2E_PASSWORD_CHANGED') != '1'):
            for settings_endpoint in ('transmitter', 'receiver'):
                page = self.login_page(settings_endpoint)
                if page._password_confirm.isVisible():
                    raise AssertionError(f'{settings_endpoint} reopened as a fresh installation')
                self.submit_login(settings_endpoint, self.password_old)
            self.resume_navigation_deadline = time.monotonic() + RESUME_LOGIN_TIMEOUT_SECONDS
            self.later(self.resume_navigation)
            return
        for target_endpoint in ('transmitter', 'receiver'):
            page = self.login_page(target_endpoint)
            if page._password_confirm.isVisible():
                raise AssertionError(f'{target_endpoint} reopened as a fresh installation')
            self.submit_login(target_endpoint, self.password_old)
        self.wait('old passwords rejected after restart',
                  lambda: all('Invalid master password' in self.login_page(endpoint)._status.text()
                              for endpoint in ('transmitter', 'receiver')),
                  self.resume_correct_login)

    def resume_correct_login(self) -> None:
        """Unlock both endpoints with the updated password after restart."""
        for endpoint in ('transmitter', 'receiver'):
            self.submit_login(endpoint, self.password_new)
        self.resume_navigation_deadline = time.monotonic() + RESUME_LOGIN_TIMEOUT_SECONDS
        self.later(self.resume_navigation)

    def resume_navigation(self) -> None:
        """Complete any normal Relay code prompt before checking restored state."""
        tx = self.window.transmitter
        rx = self.window.receiver
        tx_page = tx._stack.currentWidget()
        rx_page = rx._stack.currentWidget()
        if tx_page is tx._conversation_page and rx_page is rx._conversation_page:
            self.resume_state()
            return
        if tx_page is tx._relay_setup_page:
            dialog = self.window.relay._onion_status_dialog
            if (dialog is not None and dialog._confirmation_code.isVisible()
                    and not tx._relay_setup_page._confirmation_code.text()):
                QTest.keyClicks(tx._relay_setup_page._confirmation_code,
                                dialog._confirmation_code.text())
        if time.monotonic() >= self.resume_navigation_deadline:
            raise AssertionError(f'Restart did not restore conversations: '
                                 f'Transmitter={type(tx_page).__name__}, Receiver={type(rx_page).__name__}')
        self.later(self.resume_navigation)

    def resume_state(self) -> None:
        """Recover runtime IDs from persisted profiles and original account records."""
        tx = self.window.transmitter._conversation_page
        profiles = tx.backend.list_profiles()
        self.initial_own_address = self.required_record(self.side, 'address')['address']
        self.initial_peer_address = self.required_record(self.other, 'address')['address']
        dedicated = read_record(self.file(self.side, 'dedicated_address'))
        if os.environ.get('TFC_E2E_SETTINGS') == '1':
            work     = read_record(self.file(self.side, 'ordering_Work'))
            personal = read_record(self.file(self.side, 'ordering_Personal'))
            if work is None and personal is None:
                expected_addresses = {self.initial_own_address}
                if dedicated is not None:
                    expected_addresses.add(dedicated['address'])
                profile_ids = {profile.onion_address: profile.profile_pub_key for profile in profiles}
                if len(profiles) != len(expected_addresses) or profile_ids.keys() != expected_addresses:
                    raise AssertionError('Settings restart did not restore the original profile accounts')
                self.main_profile_id    = profile_ids[self.initial_own_address]
                self.private_profile_id = profile_ids[dedicated['address']] if dedicated is not None else ''
            else:
                originals = [profile for profile in profiles if profile.onion_address == self.initial_own_address]
                if len(originals) != 1:
                    raise AssertionError('Navigation restart lost an original profile fixture')
                expected_keys = {originals[0].profile_pub_key}
                for record in (work, personal):
                    if record is not None:
                        expected_keys.add(record['key'])
                if len(profiles) != len(expected_keys) or {profile.profile_pub_key for profile in profiles} != expected_keys:
                    raise AssertionError('Navigation restart changed the exact original profile identities')
                self.main_profile_id = originals[0].profile_pub_key
                self.private_profile_id = ''
            self.own_address = self.initial_own_address
            self.peer_address = self.initial_peer_address
            original_key = self.required_record(self.side, 'local_key_digest')
            self.initial_key = original_key['key']
            self.initial_key_digest = original_key['sha256']
            publish(self.file(self.side, 'ready'), {'address': self.own_address})
            self.poll_commands()
            return
        dedicated_address = dedicated['address'] if dedicated else ''

        self.main_profile_id = next(profile.profile_pub_key for profile in profiles
                                    if profile.onion_address == self.initial_own_address)
        self.private_profile_id = next(profile.profile_pub_key for profile in profiles
                                       if (profile.onion_address == dedicated_address if dedicated_address
                                           else profile.onion_address != self.initial_own_address))
        self.own_address = self.initial_own_address
        self.peer_address = self.initial_peer_address
        original_key = self.required_record(self.side, 'local_key_digest')
        self.initial_key = original_key['key']
        self.initial_key_digest = original_key['sha256']
        publish(self.file(self.side, 'ready'), {'address': self.own_address})
        self.poll_commands()

    def poll_commands(self) -> None:
        """Read the next file-mediated instruction from the test controller."""
        if time.monotonic() >= self.deadline:
            self.stage = 'functionality commands'
            raise TimeoutError(f'{self.side}: functionality session exceeded its deadline')

        command = read_record(self.file(self.side, 'command'))
        if command is None or command['id'] == self.last_command:
            self.later(self.poll_commands)
            return
        self.stage = command['action']
        publish(self.file(self.side, 'stage'), {'stage': self.stage})
        self.run_command(command)

    def run_command(self, command: dict[str, str]) -> None:
        """Run the same instruction that was offered to the specialized journeys."""
        self.stage        = 'functionality commands'
        self.last_command = command['id']
        if command['action'] == 'shutdown':
            self.done = True
            self.window.close()
        else:
            revisions = command.get('revisions', [])
            if not isinstance(revisions, list) or not all(isinstance(text, str) for text in revisions):
                raise AssertionError('Edit command revisions must be a list of text')

            enabled: object = command.get('enabled', False)

            self.pending_id         = command['id']
            self.expected_nick      = command.get('nick', '')
            self.expected_text      = command.get('text', '')
            self.expected_direction = MsgDir(command['direction']) if 'direction' in command else None
            self.expected_target    = command.get('which', '')
            self.expected_setting   = command.get('setting', '')
            self.expected_value     = command.get('value', '')
            self.expected_enabled   = enabled is True
            self.expected_count     = command.get('count', 0)
            self.expected_method    = command.get('method', '')
            self.expected_file_name = command.get('file_name', '')
            self.expected_keep      = command.get('keep', '')
            self.expected_missing   = command.get('missing', '')
            self.expected_order     = command.get('order', [])
            self.expected_revisions = revisions
            self.expected_profile   = command.get('profile', '')
            self.expected_online    = command.get('online', False)
            self.stage              = command['action']

            if command['action'] == 'change_nick_command':
                self.change_nick_command()
            elif command['action'] == 'check_contact_nickname':
                self.wait('saved nickname displayed on both endpoints', self.nick_visible, self.finish_command)
            elif command['action'] == 'exercise_emoji_browser':
                self.exercise_emoji_browser()
            elif command['action'] == 'send_browser_emoji':
                self.send_browser_emoji()
            elif command['action'] == 'check_emoji_delivery':
                self.check_emoji_delivery()
            elif command['action'] == 'check_emoji_history':
                self.check_emoji_history()
            elif command['action'] == 'exercise_emoji_suggestions':
                self.exercise_emoji_suggestions()
            elif command['action'] == 'check_emoji_menu_dismissal':
                self.check_emoji_menu_dismissal()
            elif command['action'] == 'exercise_emoji_favorites':
                self.exercise_emoji_favorites()
            elif command['action'] == 'sort_emoji_favorites':
                self.sort_emoji_favorites()
            elif command['action'] == 'check_emoji_favorites_rekey':
                self.check_emoji_favorites_rekey()
            elif command['action'] == 'wipe_emoji_favorites':
                self.wipe_emoji_favorites()
            elif command['action'] == 'message_preview_settings':
                self.message_preview_settings()
            elif command['action'] == 'create_preview_group':
                self.create_preview_group()
            elif command['action'] == 'observe_message_preview':
                duration = float(command['duration']) if 'duration' in command else None
                self.observe_message_preview(duration=duration)
            elif command['action'] == 'receive_locked_preview':
                self.receive_locked_preview()
            elif command['action'] == 'observe_preview_overlays':
                self.observe_preview_overlays()
            elif command['action'] == 'check_address_copy_authentication':
                self.check_address_copy_authentication()
            elif command['action'] == 'open_declassification':
                self.open_declassification()
            elif command['action'] == 'reject_declassification_during_masking':
                self.reject_declassification_during_masking()
            elif command['action'] == 'reject_classification_during_masking':
                self.reject_classification_during_masking()
            elif command['action'] == 'reject_passthrough_during_masking':
                self.reject_passthrough_during_masking()
            elif command['action'] == 'check_no_contact_file_transfer':
                self.check_no_contact_file_transfer()
            elif command['action'] == 'send_passthrough':
                self.send_passthrough()
            elif command['action'] == 'request_classification':
                self.request_classification()
            elif command['action'] == 'choose_classification_file':
                self.choose_classification_file()
            elif command['action'] == 'answer_classification_approval':
                self.answer_classification_approval()
            elif command['action'] == 'replay_classification':
                self.replay_classification()
            elif command['action'] == 'check_classification_not_imported':
                self.check_classification_not_imported()
            elif command['action'] == 'check_classified_file':
                self.check_classified_file()
            elif command['action'] == 'check_classification_error':
                self.check_classification_error()
            elif command['action'] == 'reject_declassification_authentication':
                self.reject_declassification_authentication()
            elif command['action'] == 'choose_declassification_file':
                self.choose_declassification_file()
            elif command['action'] == 'answer_declassification_warning':
                self.answer_declassification_warning()
            elif command['action'] == 'check_declassification_not_exported':
                self.check_declassification_not_exported()
            elif command['action'] == 'check_declassified_file':
                self.check_declassified_file()
            elif command['action'] == 'check_declassification_write_failure':
                self.check_declassification_write_failure()
            elif command['action'] == 'reject_blocking_authentication':
                self.reject_blocking_authentication()
            elif command['action'] == 'change_contact_blocking':
                self.change_contact_blocking()
            elif command['action'] == 'reject_blocked_delivery':
                self.reject_blocked_delivery()
            elif command['action'] == 'check_blocked_incoming':
                self.check_blocked_incoming()
            elif command['action'] == 'check_receiver_contact_traffic_queued':
                self.check_receiver_contact_traffic_queued()
            elif command['action'] == 'check_restored_blocking':
                self.check_restored_blocking()
            elif command['action'] == 'check_unrelated_blocking':
                self.check_unrelated_blocking()
            elif command['action'] == 'check_profile_blocking_isolation':
                self.check_profile_blocking_isolation()
            elif command['action'] == 'share_with_blocked_destinations':
                self.share_with_blocked_destinations()
            elif command['action'] == 'check_shared_contact_card':
                self.check_shared_contact_card()
            elif command['action'] == 'reject_blocked_group_delivery':
                self.reject_blocked_group_delivery(cast(list[str], command.get('members', [User.Bob, User.Charlie])))
            elif command['action'] == 'reject_blocked_group_forward':
                self.reject_blocked_group_forward()
            elif command['action'] == 'check_rejected_group_delivery':
                self.check_rejected_group_delivery()
            elif command['action'] == 'cancel_wipe':
                self.cancel_wipe()
            elif command['action'] == 'confirm_wipe':
                self.confirm_wipe()
            elif command['action'] == 'change_nick_gui':
                self.change_nick_gui()
            elif command['action'] == 'send_message':
                self.send_marked_message()
            elif command['action'] == 'schedule_message':
                tx = self.window.transmitter._conversation_page
                schedule_draft(tx, self.expected_text, int(self.expected_value), self.authenticate_history_action,
                               password_required=self.expected_enabled)
                self.finish_command()
            elif command['action'] == 'open_message_schedule':
                open_schedule(self.window.transmitter._conversation_page, self.authenticate_history_action,
                              password_required=self.expected_enabled)
                self.finish_command()
            elif command['action'] == 'check_scheduled_message':
                check_scheduled_message(self.window.transmitter._conversation_page,
                                        self.expected_text, int(self.expected_value))
                self.finish_command()
            elif command['action'] == 'reschedule_message':
                tx = self.window.transmitter._conversation_page
                choose_scheduled_action(tx, self.expected_text, 'Reschedule')
                submit_schedule(tx, 'Reschedule', int(self.expected_value))
                self.finish_command()
            elif command['action'] == 'delete_scheduled_message':
                tx = self.window.transmitter._conversation_page
                choose_scheduled_action(tx, self.expected_text, 'Delete')
                if self.expected_text in scheduled_bubbles(tx).toPlainText():
                    raise AssertionError('The deleted draft remained in the schedule')
                self.finish_command()
            elif command['action'] == 'send_scheduled_message_now':
                send_scheduled_message_now(self.window.transmitter._conversation_page, self.expected_text,
                                           self.authenticate_history_action)
                self.finish_command()
            elif command['action'] == 'check_scheduled_delivery':
                send_at = int(self.expected_value) if self.expected_value else None
                self.wait('scheduled delivery in the Transmitter transcript',
                          lambda: scheduled_message_delivered(self.window.transmitter._conversation_page,
                                                              self.expected_text, send_at),
                          self.finish_command)
            elif command['action'] == 'send_multiline_draft':
                self.send_multiline_draft()
            elif command['action'] == 'complete_command_in_expanded_composer':
                self.complete_command_in_expanded_composer()
            elif command['action'] == 'complete_remove_logs_command':
                self.complete_remove_logs_command()
            elif command['action'] == 'check_message':
                self.wait('message received in correct conversation', self.message_visible, self.finish_command)
            elif command['action'] == 'check_message_absent':
                messages = self.window.receiver._conversation_page._conversation_state.live_messages_by_uid
                if any(message.content == self.expected_text
                       for conversation in messages.values() for message in conversation):
                    raise AssertionError('Unexpected message in Receiver')
                self.finish_command()
            elif command['action'] == 'check_relay_file_retry_is_quiet':
                self.check_relay_file_retry_is_quiet()
            elif command['action'] == 'wait_for_file_decryption_key':
                self.wait_for_file_decryption_key(self.expected_nick)
            elif command['action'] == 'copy_address':
                self.copy_address()
            elif command['action'] == 'verify_fingerprints':
                self.verify_fingerprints()
            elif command['action'] == 'verify_fingerprints_command':
                self.verify_fingerprints_command()
            elif command['action'] == 'select_with_command':
                self.select_with_command()
            elif command['action'] == 'select_with_keyboard':
                self.select_with_keyboard()
            elif command['action'] == 'check_bad_commands':
                self.check_bad_commands()
            elif command['action'] == 'check_rejected_command':
                self.check_rejected_command()
            elif command['action'] == 'check_oversized_drafts':
                self.check_oversized_drafts()
            elif command['action'] == 'open_settings_dialog':
                self.open_settings_dialog()
            elif command['action'] == 'close_settings_dialog':
                self.close_settings_dialog()
            elif command['action'] == 'escape_settings_dialog':
                self.escape_settings_dialog()
            elif command['action'] == 'edit_bool_setting':
                self.edit_bool_setting()
            elif command['action'] == 'check_bool_setting':
                self.check_bool_setting()
            elif command['action'] == 'read_access_control_help':
                self.read_access_control_help()
            elif command['action'] == 'save_settings_dialog':
                self.save_settings_dialog()
            elif command['action'] == 'begin_protected_settings_save':
                self.begin_protected_settings_save()
            elif command['action'] == 'reject_settings_password':
                self.reject_settings_password()
            elif command['action'] == 'cancel_settings_authentication':
                self.cancel_settings_authentication()
            elif command['action'] == 'authenticate_settings_save':
                self.authenticate_settings_save()
            elif command['action'] == 'edit_interface_choice':
                self.edit_interface_choice()
            elif command['action'] == 'edit_interface_accent':
                self.edit_interface_accent()
            elif command['action'] == 'edit_message_contrast':
                self.edit_message_contrast()
            elif command['action'] == 'save_interface_settings':
                self.save_interface_settings()
            elif command['action'] == 'check_interface_visibility':
                self.check_interface_visibility()
            elif command['action'] == 'check_message_contrast':
                self.check_message_contrast()
            elif command['action'] == 'check_accent_samples':
                self.check_accent_samples()
            elif command['action'] == 'check_relay_packet_history':
                from tests.end_to_end.infrastructure.relay_bootstrap_steps import check_relay_packet_history
                check_relay_packet_history(self, reopened=bool(self.expected_enabled))
            elif command['action'] == 'check_double_space_noop':
                self.check_double_space_noop()
            elif command['action'] == 'prepare_settings_contact':
                self.prepare_settings_contact()
            elif command['action'] == 'save_settings_changes':
                self.save_settings_changes()
            elif command['action'] == 'check_new_contact_defaults':
                self.check_new_contact_defaults()
            elif command['action'] == 'wait_for_inactivity_lock':
                unlock_time = command.get('value')
                self.wait_for_inactivity_lock(receiver_unlock_time=int(unlock_time) if unlock_time is not None else None)
            elif command['action'] == 'check_default_inactivity_lock':
                self.check_default_inactivity_lock()
            elif command['action'] == 'observe_unlocked_period':
                self.observe_unlocked_period(duration=float(command['value']))
            elif command['action'] == 'keep_transmitter_active':
                self.keep_transmitter_active(duration=float(command['value']))
            elif command['action'] == 'send_activity_messages':
                self.send_activity_messages(duration=float(command['value']))
            elif command['action'] == 'observe_receiver_fallback':
                self.observe_receiver_fallback(duration=float(command['value']))
            elif command['action'] == 'unlock_receiver_after_inactivity':
                self.unlock_receiver_after_inactivity()
            elif command['action'] == 'check_self_destruct_indicator':
                self.check_self_destruct_indicator()
            elif command['action'] == 'check_self_destruct_policy_label':
                self.check_self_destruct_policy_label()
            elif command['action'] == 'change_self_destruct_timer_with_password_policy':
                self.change_self_destruct_timer_with_password_policy()
            elif command['action'] == 'save_self_destruct_timer':
                self.save_self_destruct_timer()
            elif command['action'] == 'check_self_destruct_timer':
                self.check_self_destruct_timer()
            elif command['action'] == 'select_self_destruct_contact':
                self.select_self_destruct_contact()
            elif command['action'] == 'check_message_deadline':
                self.check_message_deadline()
            elif command['action'] in ('check_recipient_policies', 'edit_recipient_policies'):
                whisper  : object = command['whisper']
                expiry   : object = command['expiry']
                deletion : object = command['deletion']
                if not isinstance(whisper, bool) or not isinstance(expiry, bool) or not isinstance(deletion, bool):
                    raise AssertionError('Recipient policy commands require three Boolean choices')
                if command['action'] == 'check_recipient_policies':
                    self.check_recipient_policies(whisper=whisper, expiry=expiry, deletion=deletion)
                else:
                    expect_password: object = command.get('expect_password')
                    if expect_password is not None and not isinstance(expect_password, bool):
                        raise AssertionError('Expected password prompt must be a Boolean choice')
                    self.edit_recipient_policies(whisper         = whisper,
                                                 expiry          = expiry,
                                                 deletion        = deletion,
                                                 expect_password = expect_password)
            elif command['action'] == 'save_message_privacy_policy':
                self.save_message_privacy_policy()
            elif command['action'] == 'send_privacy_whisper':
                self.send_privacy_whisper()
            elif command['action'] == 'capture_privacy_message':
                self.capture_privacy_message()
            elif command['action'] == 'check_privacy_message':
                self.check_privacy_message()
            elif command['action'] == 'save_deletion_policy':
                self.save_deletion_policy()
            elif command['action'] == 'check_retained_message':
                self.check_retained_message()
            elif command['action'] == 'delete_message':
                self.delete_message()
            elif command['action'] == 'check_deleted_message':
                self.check_deleted_message()
            elif command['action'] == 'edit_message':
                self.edit_message()
            elif command['action'] == 'capture_forwarding_baseline':
                self.capture_forwarding_baseline()
            elif command['action'] == 'create_pending_forwarding_contact':
                self.create_pending_forwarding_contact()
            elif command['action'] == 'set_forwarding_contact_blocked':
                self.set_forwarding_contact_blocked()
            elif command['action'] == 'check_unavailable_forwarding':
                self.check_unavailable_forwarding()
            elif command['action'] == 'remove_forwarding_destination':
                tx = self.window.transmitter._conversation_page
                profile_id, self.peer_address = self.forwarding_destination()
                self.click_profile(profile_id)
                self.own_address = next(profile.onion_address for profile in tx.backend.list_profiles()
                                        if profile.profile_pub_key == profile_id)
                if self.expected_method != 'command':
                    self._click_settings_recipient(self.peer_address)
                self.remove_contact_action(cancel=False)
            elif command['action'] == 'check_forwarding_unsent':
                self.check_forwarding_unsent()
            elif command['action'] == 'open_forwarding':
                self.open_forwarding()
            elif command['action'] == 'send_forwarding_source':
                self.send_forwarding_source()
            elif command['action'] == 'send_search_message':
                self.send_search_message()
            elif command['action'] == 'create_navigation_profile':
                self.create_navigation_profile()
            elif command['action'] == 'select_navigation_contact':
                self.select_navigation_contact()
            elif command['action'] == 'rename_navigation_profile':
                self.rename_navigation_profile()
            elif command['action'] == 'delete_navigation_profile':
                self.delete_navigation_profile()
            elif command['action'] in ('check_navigation_order', 'pin_navigation_row', 'drag_navigation_row',
                                       'check_masked_navigation_pin', 'reject_masked_navigation_drag'):
                pinned: str | list[str] = command.get('pinned', [])
                if not isinstance(pinned, list) or not all(isinstance(name, str) for name in pinned):
                    raise AssertionError('Pinned navigation fixtures must be a list of names')
                normal: str | list[str] = command.get('normal', [])
                if not isinstance(normal, list) or not all(isinstance(name, str) for name in normal):
                    raise AssertionError('Normal navigation order must be a list of names')
                self.expected_normal_order = normal
                if command['action'] == 'check_navigation_order':
                    self.check_navigation_order(pinned)
                elif command['action'] == 'drag_navigation_row':
                    self.drag_navigation_row(pinned)
                elif command['action'] == 'check_masked_navigation_pin':
                    self.check_masked_navigation_pin(pinned)
                elif command['action'] == 'reject_masked_navigation_drag':
                    self.drag_navigation_row(pinned, blocked=True)
                else:
                    self.pin_navigation_row(pinned)
            elif command['action'] == 'capture_search_message':
                self.capture_search_message()
            elif command['action'] == 'prepare_search_navigation':
                self.prepare_search_navigation()
            elif command['action'] == 'select_search_result':
                self.select_search_result()
            elif command['action'] == 'dismiss_search_views':
                self.dismiss_search_views()
            elif command['action'] == 'check_fresh_search_form':
                self.check_fresh_search_form()
            elif command['action'] == 'wait_search_expiry':
                self.wait_search_expiry()
            elif command['action'] == 'prepare_history_search':
                self.prepare_history_search()
            elif command['action'] == 'prepare_search_authentication':
                self.prepare_search_authentication()
            elif command['action'] == 'open_search_history_authentication':
                self.open_search_history_authentication()
            elif command['action'] == 'reject_search_history_password':
                self.reject_search_history_password()
            elif command['action'] == 'cancel_search_history_authentication':
                self.cancel_search_history_authentication()
            elif command['action'] == 'check_search_history_excluded':
                self.check_search_history_excluded()
            elif command['action'] in ('search_direct_messages', 'search_history_messages', 'search_scoped_messages',
                                       'toggle_history_search', 'authenticate_search_history'):
                outgoing = command.get('outgoing', [])
                if not isinstance(outgoing, list) or not all(isinstance(text, str) for text in outgoing):
                    raise AssertionError('Search outgoing matches must be a list of text')
                if command['action'] == 'search_scoped_messages':
                    senders = command.get('senders', [])
                    if not isinstance(senders, list) or not all(isinstance(text, str) for text in senders):
                        raise AssertionError('Search senders must be a list of text')
                    if len(senders) != len(self.expected_order):
                        raise AssertionError('Scoped search requires one sender label per Receiver match')
                    self.search_scoped_messages(outgoing, senders)
                elif command['action'] == 'toggle_history_search':
                    self.toggle_history_search(outgoing)
                elif command['action'] == 'authenticate_search_history':
                    senders = command.get('senders', [])
                    if not isinstance(senders, list) or not all(isinstance(text, str) for text in senders):
                        raise AssertionError('Search senders must be a list of text')
                    if senders and len(senders) != len(self.expected_order):
                        raise AssertionError('Authenticated search requires one sender label per Receiver match')
                    self.authenticate_search_history(outgoing, senders)
                else:
                    self.search_direct_messages(outgoing, include_history=command['action'] == 'search_history_messages')
            elif command['action'] == 'choose_forwarding_destination':
                self.choose_forwarding_destination()
            elif command['action'] == 'cancel_forwarding':
                self.cancel_forwarding()
            elif command['action'] == 'send_preserved_forwarding_draft':
                self.send_preserved_forwarding_draft()
            elif command['action'] == 'check_canceled_forward_copy_absent':
                self.check_canceled_forward_copy_absent()
            elif command['action'] == 'send_forwarded_draft':
                self.send_forwarded_draft()
            elif command['action'] == 'check_forwarded_delivery':
                self.check_forwarded_delivery()
            elif command['action'] == 'check_forward_source':
                self.check_forward_source()
            elif command['action'] == 'check_forwarding_history':
                self.check_forwarding_history()
            elif command['action'] == 'check_forwarding_destination_policy':
                self.check_forwarding_destination_policy()
            elif command['action'] == 'wait_forwarding_message_expired':
                self.wait_forwarding_message_expired()
            elif command['action'] == 'confirm_forwarding_after_expiry':
                self.confirm_forwarding_after_expiry()
            elif command['action'] == 'open_edit_with_draft':
                self.open_edit_with_draft()
            elif command['action'] == 'cancel_and_reject_empty_edits':
                self.cancel_and_reject_empty_edits()
            elif command['action'] == 'check_restored_edit_draft':
                self.check_restored_edit_draft()
            elif command['action'] == 'check_unsubmitted_edit':
                self.check_unsubmitted_edit()
            elif command['action'] == 'check_uneditable_row':
                self.check_uneditable_row()
            elif command['action'] == 'send_and_cancel_masked_message':
                self.send_and_cancel_masked_message()
            elif command['action'] == 'check_canceled_message_absent':
                self.check_canceled_message_absent()
            elif command['action'] == 'send_after_abandoned_edit':
                self.send_after_abandoned_edit()
            elif command['action'] == 'capture_direct_edit':
                self.capture_direct_edit()
            elif command['action'] == 'check_direct_edit':
                self.check_direct_edit()
            elif command['action'] == 'check_edit_logging':
                self.check_edit_logging()
            elif command['action'] == 'capture_private_log_baseline':
                self.capture_private_log_baseline()
            elif command['action'] == 'capture_private_edit':
                self.capture_private_edit()
            elif command['action'] == 'check_private_edit':
                self.check_private_edit()
            elif command['action'] == 'check_private_edit_logs':
                self.check_private_edit_logs()
            elif command['action'] == 'check_edit_original_only_stored':
                self.check_edit_original_only_stored()
            elif command['action'] == 'check_stored_edit':
                self.check_stored_edit()
            elif command['action'] == 'check_stored_edit_exports':
                self.check_stored_edit_exports()
            elif command['action'] == 'check_revision_view':
                self.check_revision_view()
            elif command['action'] == 'check_timed_revisions':
                self.check_timed_revisions()
            elif command['action'] == 'open_expiring_edit':
                self.open_expiring_edit()
            elif command['action'] == 'open_expiring_revisions':
                self.open_expiring_revisions()
            elif command['action'] == 'open_expiring_forward':
                self.open_expiring_forward()
            elif command['action'] == 'open_expiring_search':
                self.open_expiring_search()
            elif command['action'] == 'wait_timed_edit_cleanup':
                self.wait_timed_edit_cleanup()
            elif command['action'] == 'wait_changed_timer_expiry':
                self.wait_changed_timer_expiry()
            elif command['action'] == 'check_restarted_expiry':
                self.check_restarted_expiry()
            elif command['action'] == 'watch_late_expired_message':
                self.watch_late_expired_message()
            elif command['action'] == 'check_late_expired_message':
                self.check_late_expired_message()
            elif command['action'] == 'check_self_destructing_message':
                self.check_self_destructing_message()
            elif command['action'] == 'wait_self_destructing_messages_removed':
                self.wait_self_destructing_messages_removed()
            elif command['action'] == 'check_new_group_defaults':
                self.check_new_group_defaults()
            elif command['action'] == 'resend_relay_setup_with_password_policy':
                self.resend_relay_setup_with_password_policy()
            elif command['action'] == 'resend_relay_setup_in_order':
                from tests.end_to_end.infrastructure.relay_bootstrap_steps import resend_relay_setup_in_order
                resend_relay_setup_in_order(self, reverse=self.expected_method == 'reverse')
            elif command['action'] == 'check_contact_request_setting':
                self.check_contact_request_setting()
            elif command['action'] == 'check_contact_request_card':
                self.check_contact_request_card()
            elif command['action'] == 'open_relay_contact_requests':
                self.open_relay_contact_requests()
            elif command['action'] == 'delete_relay_contact_request':
                self.delete_relay_contact_request()
            elif command['action'] == 'check_automatic_history':
                self.check_automatic_history()
            elif command['action'] == 'save_access_policy_batch':
                self.save_access_policy_batch()
            elif command['action'] == 'check_contact_name_policy':
                self.check_contact_name_policy()
            elif command['action'] == 'check_group_name_policy':
                self.check_group_name_policy()
            elif command['action'] == 'check_packet_history_policy':
                self.check_packet_history_policy()
            elif command['action'] == 'check_log_access_policy':
                self.check_log_access_policy()
            elif command['action'] == 'edit_numeric_setting':
                self.edit_numeric_setting()
            elif command['action'] == 'check_numeric_setting':
                self.check_numeric_setting()
            elif command['action'] == 'reject_invalid_padding':
                self.reject_invalid_padding()
            elif command['action'] == 'check_setting_owner':
                self.check_setting_owner()
            elif command['action'] == 'check_relay_transfer_settings':
                self.check_relay_transfer_settings()
            elif command['action'] == 'record_replay_packets':
                self.record_replay_packets()
            elif command['action'] == 'check_replay_packets':
                self.check_replay_packets()
            elif command['action'] == 'send_limit_file':
                self.send_limit_file()
            elif command['action'] == 'check_limit_file':
                self.check_limit_file()
            elif command['action'] == 'capture_settings_snapshot':
                self.capture_settings_snapshot()
            elif command['action'] == 'check_settings_restart_identity':
                self.check_settings_restart_identity()
            elif command['action'] == 'check_settings_snapshot_dialog':
                self.check_settings_snapshot_dialog()
            elif command['action'] == 'check_settings_snapshot_owners':
                self.check_settings_snapshot_owners()
            elif command['action'] == 'check_restored_transfer_policies':
                self.check_restored_transfer_policies()
            elif command['action'] == 'check_settings_masking_state':
                self.check_settings_masking_state()
            elif command['action'] == 'check_masked_settings_controls':
                self.check_masked_settings_controls()
            elif command['action'] == 'check_masked_file_bypass':
                self.check_masked_file_bypass()
            elif command['action'] == 'open_settings_file_confirmation':
                self.open_settings_file_confirmation()
            elif command['action'] == 'act_settings_file_confirmation':
                self.act_settings_file_confirmation(command.get('value', ''))
            elif command['action'] == 'check_masked_file_received':
                self.check_masked_file_received()
            elif command['action'] == 'check_double_space_lock':
                self.check_double_space_lock()
            elif command['action'] == 'check_double_space_exit':
                self.check_double_space_exit()
            elif command['action'] == 'create_extra_profile':
                self.create_extra_profile()
            elif command['action'] == 'check_profile_contacts':
                # Scalar handoff typing does not describe this command's JSON list.
                profile_peers = cast(list[str], cast(object, command['peers']))
                self.check_profile_contacts(command['profile'], profile_peers)
            elif command['action'] == 'rename_and_select_profile':
                self.rename_and_select_profile()
            elif command['action'] == 'open_contact_setup':
                self.open_contact_setup()
            elif command['action'] == 'check_existing_profile_draft':
                self.check_existing_profile_draft()
            elif command['action'] == 'check_duplicate_contact':
                self.check_duplicate_contact()
            elif command['action'] == 'create_profile_from_contact':
                self.create_profile_from_contact()
            elif command['action'] == 'create_bob_profile':
                self.create_bob_profile()
            elif command['action'] == 'start_dedicated_contact':
                self.start_dedicated_contact()
            elif command['action'] == 'delete_extra_profile':
                self.delete_extra_profile()
            elif command['action'] == 'select_history_contact':
                self.select_history_contact()
            elif command['action'] == 'save_contact_option':
                self.save_contact_option()
            elif command['action'] == 'check_saved_message':
                self.check_saved_message()
            elif command['action'] == 'check_contact_option':
                self.check_contact_option()
            elif command['action'] == 'check_conversation_view':
                self.check_conversation_view()
            elif command['action'] == 'check_scroll_after_switch':
                self.check_scroll_after_switch()
            elif command['action'] == 'check_unsaved_message':
                self.check_unsaved_message()
            elif command['action'] == 'show_system_log':
                self.show_system_log()
            elif command['action'] == 'wait_for_receiver_system_message':
                system_log = self.window.receiver._conversation_page._conversation_state.system_log_messages
                self.wait('expected diagnostic in Receiver System Log',
                          lambda: any(self.expected_text in row.content for row in system_log),
                          self.finish_command)
            elif command['action'] == 'check_unread_count':
                self.check_unread_count()
            elif command['action'] == 'send_whisper':
                self.send_whisper(self.password_old)
            elif command['action'] == 'check_whisper':
                self.check_whisper()
            elif command['action'] == 'check_whisper_command_history':
                self.check_whisper_command_history(self.expected_text, self.expected_value)
            elif command['action'] == 'reset_history_view':
                self.reset_history_view()
            elif command['action'] == 'clear_history_selection':
                self.clear_history_selection()
            elif command['action'] == 'seed_dated_history':
                self.seed_dated_history(command['value'])
            elif command['action'] == 'load_history':
                self.load_history(command.get('value', ''))
            elif command['action'] == 'export_history':
                self.export_history()
            elif command['action'] == 'remove_contact_logs':
                self.remove_contact_logs()
            elif command['action'] == 'send_file':
                self.send_file()
            elif command['action'] == 'reject_attachment':
                self.reject_attachment(self.expected_profile)
            elif command['action'] == 'check_pending_incoming_file':
                self.check_pending_incoming_file()
            elif command['action'] == 'decide_incoming_file':
                self.decide_incoming_file()
            elif command['action'] == 'check_file':
                self.check_file(command.get('value', ''))
            elif command['action'] == 'open_received_file_link':
                self.open_received_file_link()
            elif command['action'] == 'watch_incoming_file':
                self.watch_incoming_file()
            elif command['action'] == 'check_file_blocked':
                self.check_file_blocked()
            elif command['action'] == 'watch_blocked_file':
                self.watch_blocked_file()
            elif command['action'] == 'set_traffic_masking':
                self.set_traffic_masking()
            elif command['action'] == 'cancel_queued_file':
                self.cancel_queued_file()
            elif command['action'] == 'check_file_cancelled':
                self.check_file_cancelled()
            elif command['action'] == 'change_trust_level':
                self.change_trust_level()
            elif command['action'] == 'export_fingerprints':
                self.export_fingerprints()
            elif command['action'] == 'print_fingerprints':
                self.print_fingerprints()
            elif command['action'] == 'print_relay_fingerprints_for_cleanup':
                self.print_relay_fingerprints_for_cleanup()
            elif command['action'] == 'cancel_new_key_exchange':
                self.cancel_new_key_exchange()
            elif command['action'] == 'capture_contact_keys':
                self.capture_contact_keys()
            elif command['action'] == 'check_contact_keys':
                self.check_contact_keys()
            elif command['action'] == 'start_new_hybrid_exchange':
                self.start_new_hybrid_exchange()
            elif command['action'] == 'start_new_psk_exchange':
                self.start_new_psk_exchange()
            elif command['action'] == 'set_profile_online':
                self.set_profile_online()
            elif command['action'] == 'check_peer_presence':
                self.check_peer_presence()
            elif command['action'] == 'reconnect_relay':
                self.reconnect_relay()
            elif command['action'] == 'set_overnight_schedule':
                self.set_overnight_schedule()
            elif command['action'] == 'cancel_schedule_edits_after_restart':
                self.cancel_schedule_edits_after_restart()
            elif command['action'] == 'lock_unlock':
                self.lock_unlock()
            elif command['action'] == 'change_master_password':
                self.change_master_password()
            elif command['action'] == 'replace_local_key':
                password_changed = command.get('password_changed', True)
                if not isinstance(password_changed, bool):
                    raise AssertionError('Local-key password_changed must be a boolean')
                self.replace_local_key(password_changed=password_changed)
            elif command['action'] == 'check_resumed_state':
                self.check_resumed_state()
            elif command['action'] == 'check_nonempty_profile':
                self.check_nonempty_profile()
            elif command['action'] == 'cancel_contact_removal':
                self.remove_contact_action(cancel=True)
            elif command['action'] == 'remove_contact':
                self.remove_contact_action(cancel=False)
            elif command['action'] == 'check_removed_contact':
                self.check_removed_contact()
            elif command['action'] == 'delete_from_conversation_menu':
                self.delete_from_conversation_menu()
            elif command['action'] == 'check_conversation_presence':
                self.wait('conversation presence agrees on Transmitter, Receiver, and Relay',
                          lambda: self.conversation_presence_matches(self.expected_enabled), self.finish_command)
            elif command['action'] == 'pause_receiver_conversation_refresh':
                self.window.receiver._conversation_refresh_timer.stop()
                self.finish_command()
            elif command['action'] == 'resume_receiver_after_file_progress_queue_fills':
                receiver = self.window.receiver
                backend  = receiver.backend
                if backend is None or not backend.queues.receiver_file_reception_progress.full():
                    raise AssertionError('Receiver file progress did not fill its queue while display updates were paused')
                receiver._conversation_refresh_timer.start()
                self.finish_command()
            elif command['action'] == 'delay_receiver_message':
                self.delay_receiver_message()
            elif command['action'] == 'check_delayed_receiver_message_discarded':
                self.check_delayed_receiver_message_discarded()
            elif command['action'] == 'start_readd_contact':
                self.start_readd_contact()
            else:
                raise AssertionError(f'Unknown functionality action: {command["action"]}')

    def check_nonempty_profile(self) -> None:
        """Require the normal profile menu to refuse deletion while Main owns a contact."""
        tx = self.window.transmitter._conversation_page
        menu = self.open_profile_menu(self.main_profile_id)
        buttons = [button for button in menu.findChildren(QPushButton)
                   if button.text() == 'Delete Profile']
        if len(buttons) != 1:
            raise AssertionError('Delete Profile menu action was missing')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        popover = tx._delete_profile_popover
        if (popover is None or popover.delete_button is not None
                or not any('Contacts:' in label.text() for label in popover.findChildren(QLabel))):
            raise AssertionError('Nonempty profile deletion was not blocked')
        QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
        if not any(profile.profile_pub_key == self.main_profile_id
                   for profile in tx.backend.list_profiles()):
            raise AssertionError('Blocked deletion removed the Main profile')
        self.finish_command()

    def remove_contact_action(self, *, cancel: bool) -> None:
        """Exercise Contact Settings or /rm and its protected confirmation."""
        tx = self.window.transmitter._conversation_page
        if self.expected_method == 'command':
            tx.message_input.clear()
            QTest.keyClicks(tx.message_input, '/rm ' + self.peer_address)
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        else:
            QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
            popover = tx.active_contact_settings_card
            if popover is None or not popover.isVisible():
                raise AssertionError('Contact Settings did not open')
            QTest.mouseClick(popover.remove_contact_button, Qt.MouseButton.LeftButton)

        auth = tx._action_authentication_popover
        confirmation = tx._action_confirmation_popover
        if auth is not None and auth.isVisible():
            if cancel:
                QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
            else:
                password_changed = (os.environ.get('TFC_E2E_RESUME') == '1'
                                    and os.environ.get('TFC_E2E_SETTINGS') != '1')
                password = self.password_new if password_changed else self.password_old
                QTest.keyClicks(auth.password_input, password)
                QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        elif confirmation is not None and confirmation.isVisible():
            button = confirmation.cancel_button if cancel else confirmation.confirm_button
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        else:
            raise AssertionError('Contact removal lacked its protected confirmation')

        if cancel:
            if self.peer_address not in tx.contacts_by_address:
                raise AssertionError('Canceled removal deleted the contact')
            tx.message_input.clear()
            popover = tx.active_contact_settings_card
            if popover is not None and popover.isVisible():
                buttons = [button for button in popover.findChildren(QPushButton)
                           if button.text() == 'Cancel']
                if len(buttons) != 1:
                    raise AssertionError('Contact Settings Cancel button was missing')
                QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
            self.finish_command()
        else:
            self.wait('removed contact absent from Transmitter, Receiver, and Relay',
                      self.contact_removed_everywhere, self.finish_command)

    def contact_removed_everywhere(self) -> bool:
        """Require contact removal in Transmitter, Receiver, and Relay."""
        tx = self.window.transmitter._conversation_page
        rx_state = self.window.receiver._conversation_page._conversation_state
        relay = self.window.relay
        return (self.peer_address not in tx.contacts_by_address
                and all(contact.identifier != self.peer_address or contact.kind != 'contact'
                        for contact in rx_state.conversations_by_uid.values())
                and (self.own_address, self.peer_address) not in relay._known_contact_addresses)

    def check_removed_contact(self) -> None:
        """Prove a removed contact has no Receiver conversation or Relay route."""
        if not self.contact_removed_everywhere():
            raise AssertionError('Removed contact survived on an endpoint')
        state = self.window.receiver._conversation_page._conversation_state
        if any(message.content == self.expected_text
               for messages in state.live_messages_by_uid.values() for message in messages):
            raise AssertionError('Removed contact delivered the marked message')
        self.finish_command()

    def deletion_target(self) -> tuple[str, str, str]:
        """Resolve the requested contact or group to its conversation row."""
        if self.expected_target == 'friends':
            group_id = self.required_record(User.Alice, 'group')['id']
            return 'group', group_id, self.window.transmitter._conversation_page.group_selector(group_id)
        address = self.required_record(self.expected_target, 'address')['address']
        return 'contact', address, address

    def conversation_presence_matches(self, present: bool) -> bool:
        """Check the named profile's conversation lists and its Relay contact or group."""
        tx    = self.window.transmitter._conversation_page
        rx    = self.window.receiver._conversation_page
        relay = self.window.relay

        kind, identifier, selector = self.deletion_target()

        record = 'ordering_Work' if self.expected_profile == 'work' else 'address'
        owner  = self.required_record(self.side, record)['address']
        active = next(profile for profile in tx.backend.list_profiles() if profile.active)
        if active.onion_address != owner or self.receiver_profile_id() != active.profile_pub_key:
            return False
        if relay._profile_tabs.profile_index(owner) < 0:
            return False

        tx_rows = {tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole)
                   for row in range(tx.contacts_widget.count())}
        rx_rows = {rx._conversations.item(row).data(Qt.ItemDataRole.UserRole)
                   for row in range(rx._conversations.count())}
        rx_matches = [row for row in rx._backend.list_conversations()
                      if row.kind == kind and row.identifier == identifier
                      and row.profile_pub_key == active.profile_pub_key]
        rx_visible = any(row.kind == kind and row.identifier == identifier and uid in rx_rows
                         for uid, row in rx._conversation_state.conversations_by_uid.items())

        relay_conversations = relay._groups_page._groups if kind == 'group' else relay._known_contact_addresses
        tx_conversations    = tx.groups_by_id if kind == 'group' else tx.contacts_by_address
        return ((selector in tx_rows) == present and (identifier in tx_conversations) == present
                and bool(rx_matches) == present and rx_visible == present
                and ((owner, identifier) in relay_conversations) == present)

    def open_conversation_delete_menu(self, selector: str, label: str) -> tuple[QMenu, QPushButton]:
        """Open the menu for an unselected conversation and find its visible Delete action."""
        tx   = self.window.transmitter._conversation_page
        view = tx.contacts_widget
        rows = [view.item(index) for index in range(view.count())
                if view.item(index).data(Qt.ItemDataRole.UserRole) == selector]
        if len(rows) != 1:
            raise AssertionError('The Delete target did not have a unique conversation row')
        if tx.selected_address in (None, selector) or rows[0].isSelected():
            raise AssertionError('Select a different conversation before opening the Delete menu')
        view.scrollToItem(rows[0])
        point = view.visualItemRect(rows[0]).center()
        QApplication.sendEvent(view.viewport(), QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                                                  view.viewport().mapToGlobal(point)))

        menu = tx._contact_context_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('The conversation menu did not open')
        buttons = [button for button in menu.findChildren(QPushButton) if button.isVisible() and button.text() == label]
        if len(buttons) != 1:
            raise AssertionError(f'The clicked conversation did not offer {label}')
        return menu, buttons[0]

    def delete_from_conversation_menu(self) -> None:
        """Exercise authentication, confirmation, or Traffic Masking on the clicked Delete action."""
        if not self.conversation_presence_matches(True):
            raise AssertionError('The clicked conversation was missing before opening the Delete menu')
        kind, identifier, selector = self.deletion_target()

        tx    = self.window.transmitter._conversation_page
        name  = tx.groups_by_id[identifier].name if kind == 'group' else tx.contacts_by_address[identifier].nick
        label = f'Delete {kind.title()}'

        menu, button = self.open_conversation_delete_menu(selector, label)
        masked       = self.expected_method == 'masked'
        if button.isEnabled() == masked:
            raise AssertionError(f'{label} had the wrong enabled state')
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        if masked:
            QTest.keyClick(menu, Qt.Key.Key_Escape)
            if tx._action_authentication_popover is not None or tx._action_confirmation_popover is not None:
                raise AssertionError(f'{label} opened a prompt during Traffic Masking')
            self.wait(f'{label} leaves the masked conversation intact',
                      lambda: self.conversation_presence_matches(True), self.finish_command)
            return

        title       = f'Delete {kind}'
        description = f"{title} '{name}'."
        if self.expected_method == 'wrong_password':
            reject_action_password(tx, lambda: self.conversation_presence_matches(True), description)
            self.finish_command()
            return
        if self.expected_method in ('confirm', 'cancel_confirmation'):
            confirmation = tx._action_confirmation_popover
            if (tx._action_authentication_popover is not None or confirmation is None or not confirmation.isVisible()
                    or confirmation.confirm_button.text() != title
                    or not any(item.isVisible() and item.text() == description for item in confirmation.findChildren(QLabel))
                    or not self.conversation_presence_matches(True)):
                raise AssertionError(f'{label} did not ask for explicit confirmation for {name}')
            if self.expected_method == 'cancel_confirmation':
                QTest.mouseClick(confirmation.cancel_button, Qt.MouseButton.LeftButton)
                if tx._action_confirmation_popover is not None or not self.conversation_presence_matches(True):
                    raise AssertionError(f'Cancel did not preserve {name}')
                self.finish_command()
                return
            QTest.mouseClick(confirmation.confirm_button, Qt.MouseButton.LeftButton)
        else:
            auth = tx._action_authentication_popover
            if (auth is None or not auth.isVisible()
                    or not any(item.isVisible() and item.text() == description for item in auth.findChildren(QLabel))):
                raise AssertionError(f'{label} did not ask for the password for {name}')
            if self.expected_method == 'switch_profiles':
                self.switch_profiles_with_delete_pending()
                return
            self.authenticate_history_action()
        self.wait(f'{name} disappears from Transmitter, Receiver, and Relay',
                  lambda: self.conversation_presence_matches(False), self.finish_command)

    def switch_profiles_with_delete_pending(self) -> None:
        """Click Work while the password prompt is open and require it to close."""
        tx      = self.window.transmitter._conversation_page
        work_id = self.required_record(self.side, 'ordering_Work')['key']
        self.click_profile(work_id)
        active = next(profile for profile in tx.backend.list_profiles() if profile.active)
        if active.profile_pub_key != work_id or tx._action_authentication_popover is not None:
            raise AssertionError('Switching to Work did not dismiss the pending deletion')
        self.wait('Receiver follows the switch to Work', lambda: self.receiver_profile_id() == work_id,
                  self.finish_command)

    def delay_receiver_message(self) -> None:
        """Hold a real worker message before the paused Receiver refresh can display it."""
        rx: ReceiverWindowShell = self.window.receiver

        timer   = rx._conversation_refresh_timer
        backend = rx._backend
        assert backend is not None
        if timer.isActive():
            raise AssertionError('Receiver conversation refresh must be paused before sending the message')
        queue = backend.queues.receiver_gui_messages
        uid   = bytes.fromhex(self.contact_uid())

        pending: list[ReceiverGUIMessageQueueData] = []

        def capture_message() -> bool:
            """Take only the marked worker message out of the pending refresh."""
            while True:
                try:
                    event = queue.get_nowait()
                except Empty:
                    return False
                window_uid, _, _, content, *_ = event
                if window_uid == uid and content == self.expected_text:
                    self.delayed_receiver_message = event
                    return True
                pending.append(event)

        def resume_refresh() -> None:
            """Resume Receiver refreshes while the marked event remains delayed."""
            for event in pending:
                queue.put(event)
            timer.start()
            self.finish_command()

        self.wait('Receiver worker produced the message before contact removal', capture_message, resume_refresh)

    def check_delayed_receiver_message_discarded(self) -> None:
        """Deliver the delayed event after removal and require Receiver to discard its plaintext."""
        if not self.contact_removed_everywhere():
            raise AssertionError('Remove the contact before releasing its delayed message')
        event = self.delayed_receiver_message
        if event is None:
            raise AssertionError('No Receiver worker message was delayed')

        rx: ReceiverWindowShell = self.window.receiver

        backend = rx._backend
        assert backend is not None

        window_uid, _, _, content, *_ = event

        queue = backend.queues.receiver_gui_messages
        uid   = window_uid.hex()
        state = rx._conversation_page._conversation_state

        def check_discarded() -> None:
            """Require the removed conversation to stay absent from the Receiver display and cache."""
            if (uid in state.live_messages_by_uid
                    or any(row.content == content for row in state.rendered_messages)
                    or not self.contact_removed_everywhere()):
                raise AssertionError('A delayed message restored plaintext for the removed contact')
            self.delayed_receiver_message = None
            self.finish_command()

        queue.put(event)
        self.wait('Receiver refresh consumed the delayed worker message', lambda: queue.qsize() == 0, check_discarded)

    def start_readd_contact(self) -> None:
        """Start a fresh hybrid exchange for the same accounts and Main profiles."""
        self.readding_contact = True
        own_key = OnionPublicKeyContact.from_onion_address(self.own_address)
        peer_key = OnionPublicKeyContact.from_onion_address(self.peer_address)
        self.responder = not user_uses_ml_kem_public_key(
            own_key.public_bytes_raw, peer_key.public_bytes_raw)
        self.open_contact_setup(self.enter_readded_contact)

    def enter_readded_contact(self) -> None:
        """Fill the Main-profile form for the previously removed contact."""
        tx = self.window.transmitter._conversation_page
        selection = tx._profile_selection_dialog
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        index = selection.profile_combo.findData(self.main_profile_id)
        if index < 0:
            raise AssertionError('Main profile was unavailable for re-add')
        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Re-add address form did not open')
        self.paste_address(form, self.peer_address)
        QTest.keyClicks(form._nick, 'Bob' if self.side == User.Alice else 'Alice')
        if not form.can_submit:
            raise AssertionError(f'Re-added address was rejected: {form._address_status.text()}')
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('fresh hybrid exchange for re-added contact',
                  lambda: tx.active_key_exchange_dialog is not None, self.exchange_keys)

    def change_nick_command(self) -> None:
        """Type and submit /nick in the selected contact's message composer."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Peer contact is not selected')
        QTest.keyClicks(tx.message_input, f'/nick {self.expected_nick}')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_nick_change()

    def _open_wipe_authentication(self):
        """Open the protected wipe action through Transmitter's main menu."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx._main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open for wipe')
        QTest.mouseClick(menu.wipe_item, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Wipe did not require master-password authentication')
        return auth

    def cancel_wipe(self) -> None:
        """Cancel the real wipe prompt and keep both endpoints available."""
        auth = self._open_wipe_authentication()
        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        if (self.window.transmitter._conversation_page.backend is None
                or self.window.receiver._conversation_page._backend is None):
            raise AssertionError('Canceling wipe stopped an endpoint')
        self.finish_command()

    def confirm_wipe(self) -> None:
        """Authenticate the real wipe action and let the stack shut down."""
        auth = self._open_wipe_authentication()
        QTest.keyClicks(auth.password_input, self.password_old)
        self.done = True
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

    def change_nick_gui(self) -> None:
        """Edit Nick from the Contact Settings card opened by its title."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Peer contact is not selected')
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx.active_contact_settings_card
        if popover is None or not popover.isVisible():
            raise AssertionError('Contact Settings did not open from the conversation title')
        popover._nick.selectAll()
        if self.expected_method == 'oversized-pastes':
            contact = tx.contacts_by_address[self.peer_address]
            draft   = 'Draft'
            QTest.keyClicks(popover._nick, draft)
            popover._nick.selectAll()
            paste_text(popover._nick, 'N' * (NICK_MAX_LENGTH + 1))
            QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
            if (not popover.isVisible() or popover._nick.text() != draft or popover.save_button.isEnabled()
                    or 'at most' not in popover._status.text()
                    or tx.contacts_by_address[self.peer_address] != contact
                    or tx._action_authentication_popover is not None):
                raise AssertionError('An oversized nickname replaced the draft or started saving it')
            popover._nick.selectAll()
        QTest.keyClicks(popover._nick, self.expected_nick)
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        self.authenticate_nick_change()

    def authenticate_nick_change(self) -> None:
        """Enter the real master password if the nickname policy prompts for it."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        if self.expected_method == 'oversized-pastes':
            if auth is None or not auth.isVisible():
                raise AssertionError('Saving a nickname did not ask for the master password')
            contact   = tx.contacts_by_address[self.peer_address]
            oversized = self.password_old.ljust(MAX_PASSWORD_INPUT_LENGTH + 1, 'x')
            paste_text(auth.password_input, oversized)
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
            if (not auth.isVisible() or auth.password_input.text() != oversized
                    or 'at most' not in auth.status_label.text()
                    or tx.contacts_by_address[self.peer_address] != contact):
                raise AssertionError('Nickname authentication accepted or clipped an oversized password')
            auth.password_input.selectAll()
        if auth is not None:
            QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('nickname replicated to Receiver', self.nick_visible, self.finish_command)

    def nick_visible(self) -> bool:
        """Check both endpoint GUIs show the chosen local contact nickname."""
        tx    = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        names = [contact.name for contact in state.conversations_by_uid.values()
                 if contact.kind == 'contact' and contact.identifier == self.peer_address]
        title = self.expected_nick[:50] + '…' if len(self.expected_nick) > 50 else self.expected_nick
        return (tx.contacts_by_address[self.peer_address].nick == self.expected_nick
                and tx.conversation_title.text() == title
                and names == [self.expected_nick])

    def finish_command(self) -> None:
        """Report only after both GUI surfaces have updated."""
        publish(self.file(self.side, 'result'), {'id'  : self.pending_id,
                                                'nick' : self.expected_nick,
                                                'text' : self.expected_text})
        self.later(self.poll_commands)

    def contact_uid(self) -> str:
        """Find the peer conversation by its full account, not a display name."""
        state   = self.window.receiver._conversation_page._conversation_state
        matches = [uid for uid, contact in state.conversations_by_uid.items()
                   if contact.kind == 'contact' and contact.identifier == self.peer_address]
        if len(matches) != 1:
            raise AssertionError(f'Expected one Receiver conversation for {self.other}')
        return matches[0]

    def message_visible(self) -> bool:
        """Require one exact copy with the expected direction and conversation."""
        state = self.window.receiver._conversation_page._conversation_state
        uid   = self.contact_uid()
        expected_from_user = self.expected_direction == MsgDir.Outgoing
        matches = [message for message in state.live_messages_by_uid.get(uid, [])
                   if message.content == self.expected_text and not message.system
                   and message.is_from_user == expected_from_user]

        wrong_conversation = any(message.content == self.expected_text
                                 for other_uid, messages in state.live_messages_by_uid.items()
                                 if other_uid != uid for message in messages)

        if time.monotonic() - self.last_message_report >= 5:
            self.last_message_report = time.monotonic()
            publish(self.file(self.side, 'message_check'), {'stage'              : self.stage,
                                                            'matches'            : str(len(matches)),
                                                            'active_uid'         : str(state.active_uid),
                                                            'contact_uid'        : uid,
                                                            'peer_online'        : str(self.peer_online(self.peer_address)),
                                                            'wrong_conversation' : str(wrong_conversation)})
        return len(matches) == 1 and not wrong_conversation

    def send_marked_message(self) -> None:
        """Submit text through the composer and check the sender's Receiver."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address or not tx.send_button.isEnabled():
            raise AssertionError('Peer contact is not ready for a message')

        QTest.keyClicks(tx.message_input, self.expected_text)
        if self.expected_method == 'check_password_policy':
            address = tx.selected_address
            profile = tx.backend.onion_service.profiles.active_profile_pub_key
            nick    = tx.contacts_by_address[address].nick

            def draft_is_pending() -> bool:
                """Keep the draft and recipient until the message is approved."""
                return (tx.message_input.toPlainText() == self.expected_text
                        and tx.selected_address == address
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile
                        and self.expected_text not in tx.message_view.toPlainText())

            check_action_password(tx, lambda: QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton),
                                  draft_is_pending, self.authenticate_history_action, self.expected_enabled is True,
                                  f'Send a message to {nick}.')
        else:
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            password = self.password_new if os.environ.get('TFC_E2E_PASSWORD_CHANGED') == '1' else self.password_old
            self.authenticate_message_send(password)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError(f'Transmitter did not queue the marked message once: '
                                 f'{tx._status.text()!r}, composer={tx.message_input.toPlainText()!r}')

        self.expected_direction = MsgDir.Outgoing
        self.wait('outgoing message in Receiver', self.message_visible, self.finish_command)

    def drag_composer_divider(self, distance: int) -> None:
        """Drag the visible divider and verify the editor and its controls remain usable."""
        pane   = self.window.transmitter._conversation_page.conversation_pane
        field  = pane.message_input
        handle = pane.composer_splitter.handle(1)
        if handle is None or not handle.isVisible():
            raise AssertionError('The message box divider was missing')

        draft  = field.toPlainText()
        caret  = field.textCursor().position()
        height = field.height()
        start  = handle.rect().center()
        end    = start + QPoint(0, distance)

        QTest.mousePress(handle, Qt.MouseButton.LeftButton, pos=start)
        QTest.mouseMove(handle, end)
        QTest.mouseRelease(handle, Qt.MouseButton.LeftButton, pos=handle.rect().center())
        QApplication.processEvents()
        if (height - field.height()) * distance <= 0:
            raise AssertionError(f'Dragging the divider did not resize the message box: {height} to {field.height()}')
        if field.toPlainText() != draft or field.textCursor().position() != caret:
            raise AssertionError('Dragging the divider changed the draft or caret')
        for button in (pane.send_button, pane.file_button, pane.composer.emoji_button):
            if not button.isVisible() or not button.isEnabled():
                raise AssertionError(f'Resizing made a composer control unavailable: {button.toolTip()}')

    def send_multiline_draft(self) -> None:
        """Type line breaks and submit the draft through the matching Enter gesture."""
        tx    = self.window.transmitter._conversation_page
        field = tx.message_input
        if tx.selected_address != self.peer_address or field.toPlainText():
            raise AssertionError('Expected an empty message box for the selected contact')

        whisper = self.expected_method == 'whisper'
        draft   = self.expected_text if whisper else self.expected_text.removesuffix('😀 😀')
        lines   = draft.split('\n')
        focus_widget(field)
        QTest.keyClicks(field, lines[0])
        self.drag_composer_divider(-100)
        focus_widget(field)
        for line in lines[1:]:
            QTest.keyClick(field, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
            QTest.keyClicks(field, line)

        if whisper:
            self.submit_multiline_draft()
            return

        QTest.keyClicks(field, ':grinning')
        if not field.emoji_suggestions.isVisible():
            raise AssertionError('Typing :grinning did not show emoji suggestions in the multiline draft')
        QTest.keyClick(field, Qt.Key.Key_Return)
        if field.toPlainText() != draft + '😀' or field.emoji_suggestions.isVisible():
            raise AssertionError('Enter did not insert the suggested emoji into the multiline draft')
        QTest.keyClicks(field, ' ')

        browser = self.open_emoji_browser()

        def cancel_file_selection() -> None:
            """Dismiss the file picker, shrink the editor, and send the untouched draft."""
            picker = self.attachment_picker()
            QTest.keyClick(picker, Qt.Key.Key_Escape)
            if picker.isVisible():
                raise AssertionError('Escape did not close Select file to send')
            self.drag_composer_divider(100)
            self.submit_multiline_draft()

        def insert_emoji() -> None:
            """Insert the second emoji through the browser and open the file picker."""
            self.click_browser_emoji(browser, 'Smileys & Emotion', '😀')
            if browser.isVisible() or field.toPlainText() != self.expected_text:
                raise AssertionError('The emoji browser did not insert at the end of the multiline draft')
            self.open_attachment_picker(cancel_file_selection)

        self.wait('multiline draft emoji browser finished loading its real grid',
                  lambda: browser.categories.isEnabled() and not browser._load_timer.isActive(), insert_emoji)

    def submit_multiline_draft(self) -> None:
        """Require the exact draft before sending and one outgoing Receiver copy afterward."""
        tx      = self.window.transmitter._conversation_page
        field   = tx.message_input
        whisper = self.expected_method == 'whisper'
        if field.toPlainText() != self.expected_text:
            raise AssertionError(f'Expected the exact multiline draft, got {field.toPlainText()!r}')

        field.setFocus()
        modifier = Qt.KeyboardModifier.AltModifier if whisper else Qt.KeyboardModifier.NoModifier
        QTest.keyClick(field, Qt.Key.Key_Return, modifier)
        self.authenticate_message_send(self.password_old)
        if field.toPlainText() or tx._status.text() != ('Whisper queued' if whisper else 'Message queued'):
            raise AssertionError('Enter did not queue the multiline draft and clear the message box')

        self.expected_direction = MsgDir.Outgoing
        self.wait('outgoing multiline draft in Receiver',
                  self.whisper_visible if whisper else self.message_visible, self.finish_command)

    def complete_command_in_expanded_composer(self) -> None:
        """Choose /about from the command suggestions and open About with a second Enter."""
        tx    = self.window.transmitter._conversation_page
        field = tx.message_input
        self.drag_composer_divider(-100)
        focus_widget(field)
        QTest.keyClicks(field, '/abo')
        popup = tx.message_completer.popup()
        if popup is None or not popup.isVisible():
            raise AssertionError('Typing /abo in the expanded message box did not show command suggestions')
        QTest.keyClick(field, Qt.Key.Key_Return)
        if (field.toPlainText() != '/about' or popup.isVisible()
                or any(about.isVisible() for about in tx.findChildren(AboutPopover))):
            raise AssertionError('The first Enter did not complete /about without running it')
        QTest.keyClick(field, Qt.Key.Key_Return)
        about = tx._about_popover
        if about is None or not about.isVisible() or about.windowTitle() != 'About Tinfoil Chat':
            raise AssertionError('The second Enter did not open About Tinfoil Chat')
        self.finish_command()

    def complete_remove_logs_command(self) -> None:
        """Read the complete contact suggestion, submit it separately, and cancel Remove logs."""
        tx      = self.window.transmitter._conversation_page
        field   = tx.message_input
        contact = tx.contacts_by_address[self.peer_address]
        label   = f'/rmlogs {contact.nick} ({contact.address})'
        if self.expected_method == 'expanded':
            self.drag_composer_divider(-100)
        else:
            self.window.showNormal()
            self.window.resize(900, self.window.height())
            QApplication.processEvents()

        QApplication.setActiveWindow(self.window)
        field.setFocus()
        QTest.keyClicks(field, f'/rmlogs {contact.nick}')
        popup = tx.message_completer.popup()
        if popup is None or not popup.isVisible():
            raise AssertionError('Typing /rmlogs and the contact name did not show a suggestion')

        row = popup.model().index(0, 0)
        if popup.model().rowCount() != 1 or row.data(Qt.ItemDataRole.DisplayRole) != label:
            raise AssertionError('The Remove logs suggestion did not show the complete contact address')
        row_rect  = popup.visualRect(row)
        viewport  = popup.viewport()
        row_width = popup.sizeHintForIndex(row).width()
        if self.expected_method == 'narrow' and field.width() >= row_width:
            raise AssertionError('The narrow message box must be smaller than the Remove logs suggestion')
        if row_rect.intersected(viewport.rect()).width() < row_width:
            raise AssertionError(f'The Remove logs suggestion was clipped in the {self.expected_method} message box')

        QTest.keyClick(popup, Qt.Key.Key_Return)
        prompts = (tx._action_authentication_popover, tx._action_confirmation_popover)
        if field.toPlainText() != f'/rmlogs {contact.address}' or popup.isVisible() or any(prompts):
            raise AssertionError('Choosing the suggestion did not leave Remove logs in the message box for review')
        if not any(message.content == self.expected_keep for message in self.persisted_messages()):
            raise AssertionError('The saved message was missing before submitting Remove logs')

        QTest.keyClick(field, Qt.Key.Key_Return)
        prompt      = tx._action_authentication_popover or tx._action_confirmation_popover
        description = f"Remove message logs for '{contact.nick}'."
        if prompt is None or not prompt.isVisible() or not any(
                text.text() == description and text.isVisible() for text in prompt.findChildren(QLabel)):
            raise AssertionError('Submitting the command did not ask to authorize Remove logs for the chosen contact')

        QTest.mouseClick(prompt.cancel_button, Qt.MouseButton.LeftButton)
        if prompt.isVisible() or not any(message.content == self.expected_keep for message in self.persisted_messages()):
            raise AssertionError('Cancel did not close Remove logs and preserve the saved message')
        field.selectAll()
        QTest.keyClick(field, Qt.Key.Key_Backspace)
        self.finish_command()

    def send_after_abandoned_edit(self) -> None:
        """Replace the restored draft through the GUI and explicitly send a normal message."""
        tx = self.window.transmitter._conversation_page
        if tx.is_editing_message:
            raise AssertionError('Changing recipients retained the old message edit')
        tx.message_input.selectAll()
        QTest.keyClick(tx.message_input, Qt.Key.Key_Backspace)
        self.send_marked_message()

    def copy_address(self) -> None:
        """Copy the account from Contact Settings without showing it there."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx._contact_settings_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Contact Settings did not open')

        visible_text = [label.text() for label in popover.findChildren(QLabel) if label.isVisible()]
        if any(self.peer_address in value for value in visible_text):
            raise AssertionError('Contact Settings revealed the full address')

        QTest.mouseClick(popover._copy_address_button, Qt.MouseButton.LeftButton)
        if QApplication.clipboard().text() != self.peer_address:
            raise AssertionError('Copy Address did not copy the complete address')

        cancel = [button for button in popover.findChildren(QPushButton) if button.text() == 'Cancel']
        if len(cancel) != 1:
            raise AssertionError('Contact Settings Cancel button was missing')

        QTest.mouseClick(cancel[0], Qt.MouseButton.LeftButton)
        self.finish_command()

    def verify_fingerprints(self) -> None:
        """Compare displayed fingerprints and save one trust level."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        ours    = read_record(self.file(self.side, 'fingerprint'))
        theirs  = read_record(self.file(self.other, 'fingerprint'))

        if popover is None or not popover.isVisible() or ours is None or theirs is None:
            raise AssertionError('Fingerprint verification did not open')

        if (popover._user_fingerprint.text() != ours['tx']
                or popover._contact_fingerprint.text() != ours['rx']
                or ours['tx'] != theirs['rx'] or ours['rx'] != theirs['tx']):
            raise AssertionError('Displayed fingerprints do not match the peer')

        selector = popover._trust_selector
        if selector is None:
            raise AssertionError('Trust-level control was missing')

        QTest.keyClick(selector._slider, Qt.Key.Key_Right)
        if int(popover.trust_level) != 1:
            raise AssertionError('Trust-level control did not select level 1')

        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is not None:
            QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

        self.wait('saved trust level in Transmitter',
                  lambda: int(tx.contacts_by_address[self.peer_address].trust_level) == 1
                  and tx.verification_button.text() == '1',
                  self.finish_command)

    def verify_fingerprints_command(self) -> None:
        """Open the same fingerprint pair through /verify and compare both values."""
        tx = self.window.transmitter._conversation_page
        QTest.keyClicks(tx.message_input, '/verify')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        record = read_record(self.file(self.side, 'fingerprint'))
        if (popover is None or not popover.isVisible() or record is None
                or popover._user_fingerprint.text() != record['tx']
                or popover._contact_fingerprint.text() != record['rx']):
            raise AssertionError('/verify did not open the same contact fingerprints')
        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        self.finish_command()

    def click_system_log(self) -> None:
        """Use the System Log button to leave the current contact."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)
        if not tx.is_system_log_address(tx.selected_address):
            raise AssertionError('System Log was not selected')

    def selected_peer(self) -> bool:
        """Check the composer target and both endpoint conversation selections."""
        tx      = self.window.transmitter._conversation_page
        state   = self.window.receiver._conversation_page._conversation_state
        matches = [uid for uid, contact in state.conversations_by_uid.items()
                   if contact.kind == 'contact' and contact.identifier == self.peer_address]

        return (tx.selected_address == self.peer_address
                and tx.message_input.isEnabled() and tx.send_button.isEnabled()
                and len(matches) == 1 and state.active_uid == matches[0])

    def select_with_command(self) -> None:
        """Select the peer by its full account through /msg."""
        if self.expected_target:
            self.other        = self.expected_target
            self.peer_address = self.required_record(self.other, 'address')['address']

        tx = self.window.transmitter._conversation_page
        if not tx.message_input.isEnabled() or not tx.send_button.isEnabled():
            raise AssertionError('/msg selection requires an enabled composer')
        QTest.keyClicks(tx.message_input, f'/msg {self.peer_address}')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.wait('/msg selects the peer on both endpoints', self.selected_peer,
                  self.finish_command)

    def select_with_keyboard(self) -> None:
        """Select the peer from System Log with Ctrl+Tab."""
        if self.expected_target:
            self.other        = self.expected_target
            self.peer_address = self.required_record(self.other, 'address')['address']
        self.click_system_log()
        tx = self.window.transmitter._conversation_page
        self.window.raise_()
        self.window.activateWindow()

        QApplication.setActiveWindow(self.window)
        tx.system_log_button.setFocus()
        QApplication.processEvents()
        attempts = tx.contacts_widget.count() if self.expected_target else 1
        for _ in range(attempts):
            QTest.keyClick(tx.system_log_button, Qt.Key.Key_Tab, Qt.KeyboardModifier.ControlModifier)
            QApplication.processEvents()
            if tx.selected_address == self.peer_address:
                break

        if tx.selected_address != self.peer_address:
            active = QApplication.activeWindow()
            raise AssertionError('Ctrl+Tab did not select the peer in Transmitter; '
                                 f'active window: {active.windowTitle() if active else "none"}')

        self.wait('keyboard selects the peer on both endpoints', self.selected_peer, self.finish_command)

    def check_bad_commands(self) -> None:
        """Reject missing and unsupported commands without sending a message."""
        tx     = self.window.transmitter._conversation_page
        before = sum(len(messages) for messages in
                     self.window.receiver._conversation_page._conversation_state.live_messages_by_uid.values())
        for command, status in (('/msg', 'No recipient specified'),
                                ('/msg missing-test-contact', 'Unknown recipient'),
                                ('/whisper', 'No whisper message specified'),
                                ('/logging maybe', 'Invalid setting value'),
                                ('/notacommand', 'not implemented in the GUI yet')):
            tx.message_input.clear()
            QTest.keyClicks(tx.message_input, command)
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            if status not in tx._status.text():
                raise AssertionError(f'{command} did not show useful feedback: {tx._status.text()}')

        after = sum(len(messages) for messages in
                    self.window.receiver._conversation_page._conversation_state.live_messages_by_uid.values())
        if before != after or tx.selected_address != self.peer_address:
            raise AssertionError('A bad command changed the contact or sent a message')

        tx.message_input.clear()
        self.finish_command()

    def check_rejected_command(self) -> None:
        """Keep the full command and the selected chat after the composer rejects it."""
        tx           = self.window.transmitter._conversation_page
        rx           = self.window.receiver._conversation_page._conversation_state
        selected     = tx.selected_address
        conversation = rx.active_uid

        self.enter_history_command(self.expected_text)
        if (self.expected_value not in tx._status.text() or tx.message_input.toPlainText() != self.expected_text
                or tx.selected_address != selected or rx.active_uid != conversation
                or tx._action_authentication_popover is not None):
            raise AssertionError(f'{self.expected_text} was not rejected without acting: {tx._status.text()}')
        tx.message_input.clear()
        self.finish_command()

    def check_oversized_drafts(self) -> None:
        """Paste whole drafts over the limit and reject them through the Send button."""
        tx = self.window.transmitter._conversation_page
        for prefix in ('', '/whisper '):
            draft = prefix + 'a' * (FieldLength.MESSAGE_MAX_LEN - len(prefix)) + ' end of draft'
            QApplication.clipboard().setText(draft)
            QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
            if tx.message_input.toPlainText() != draft:
                raise AssertionError('Pasting an oversized draft clipped its ending')
            QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            if (f'Message drafts must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters' not in tx._status.text()
                    or tx.message_input.toPlainText() != draft or tx._action_authentication_popover is not None):
                raise AssertionError(f'Send did not reject and retain the whole oversized draft: {tx._status.text()}')
            tx.message_input.selectAll()
            QTest.keyClick(tx.message_input, Qt.Key.Key_Backspace)
        self.finish_command()


def disable_prepared_user_auto_lock() -> AbstractContextManager[object]:
    """Store a zero timeout before either prepared endpoint starts its timer."""
    initialize_settings = Settings.__init__
    initialized_programs: set[ProgramID] = set()

    def initialize_without_auto_lock(settings         : Settings,
                                     master_key       : 'MasterKey',
                                     launch_arguments : 'LaunchArgumentsTCB',
                                     ) -> None:
        """Disable inactivity locking on the first settings load for each endpoint."""
        initialize_settings(settings, master_key, launch_arguments)
        if settings.program_id in initialized_programs:
            return

        if settings.auto_lock_timeout:
            settings.set_setting_value(TFCSettingKey.AUTO_LOCK_TIMEOUT, IntAutoLockTimeout(0))
            settings.store_settings()
        initialized_programs.add(settings.program_id)

    return patch.object(Settings, '__init__', new=initialize_without_auto_lock)


# noinspection PyBroadException
def main(side                 : User,
         shared               : Path,
         working              : Path,
         profile              : int,
         e2e_test_port_number : int
         ) -> int:
    """Run one complete local-testing stack through the shared loopback router."""
    # Keep the Python stacks when the controller terminates an unresponsive GUI.
    # Backend children keep their own SIGTERM behavior.
    faulthandler.register(signal.SIGTERM, chain=True)
    os.register_at_fork(after_in_child=partial(faulthandler.unregister, signal.SIGTERM))
    configure_qt_platform()
    journey: FunctionalityJourney
    deadline = time.monotonic() + WORKER_SESSION_TIMEOUT_SECONDS

    offline_keys    = os.environ.get('TFC_E2E_OFFLINE_LOCAL_KEYS') == '1'
    diode_tests     = os.environ.get('TFC_E2E_DATA_DIODES') == '1'
    redundant_tests = os.environ.get('TFC_E2E_REDUNDANT_DIODES') == '1'
    masked_group    = side == User.Alice and os.environ.get('TFC_E2E_MASKED_GROUP') == '1'
    relay_restart   = os.environ.get('TFC_E2E_RELAY_RESTART', '')

    prepared_users = os.environ.get('TFC_E2E_PREPARED_USERS') == '1'
    building_users = prepared_users and os.environ.get('TFC_E2E_RESUME') != '1'
    loading_users  = os.environ.get('TFC_E2E_LOAD_USERS') == '1'

    replace_relay        = bool(relay_restart) and side == User.Alice
    simulate_diodes      = BoolDataDiodeSockets(offline_keys or diode_tests or redundant_tests or masked_group
                                               or replace_relay)
    loopback_router_port = None if relay_restart == 'tor' else e2e_test_port_number

    conditions: AbstractContextManager[object] = nullcontext()
    if offline_keys:
        from tests.end_to_end.local_keys.offline_local_key_steps import OfflineLocalKeyJourney, offline_local_key_conditions
        journey = OfflineLocalKeyJourney(side, shared, working, deadline, e2e_test_port_number)

        conditions = offline_local_key_conditions()
    elif redundant_tests:
        from tests.end_to_end.infrastructure.redundant_serial_steps import RedundantSerialJourney
        journey = RedundantSerialJourney(side, shared, working, deadline, e2e_test_port_number)
    elif diode_tests:
        from tests.end_to_end.settings.data_diode_steps import DataDiodeJourney
        journey = DataDiodeJourney(side, shared, working, deadline, e2e_test_port_number)
    elif masked_group:
        from tests.end_to_end.group_files.traffic_masking_steps import MaskedGroupJourney
        masking_journey = MaskedGroupJourney(side, shared, working, deadline, e2e_test_port_number)
        journey         = masking_journey
        conditions      = masking_journey.wire_capture
    elif replace_relay:
        from tests.end_to_end.infrastructure.relay_restart_steps import RelayRestartJourney
        journey = RelayRestartJourney(side, shared, working, deadline, e2e_test_port_number)
    elif os.environ.get('TFC_E2E_LOCAL_KEY_CANDIDATES') == '1':
        from tests.end_to_end.local_keys.local_key_candidate_steps import LocalKeyCandidateJourney
        journey = LocalKeyCandidateJourney(side, shared, working, deadline, e2e_test_port_number)
    elif os.environ.get('TFC_E2E_RELAY_BOOTSTRAP') == '1' and side == User.Alice:
        from tests.end_to_end.infrastructure.relay_bootstrap_steps import RelayBootstrapJourney, interrupt_relay_setup
        journey = RelayBootstrapJourney(side, shared, time.monotonic() + RELAY_BOOTSTRAP_TIMEOUT_SECONDS)
        conditions = interrupt_relay_setup(shared / 'relay-setup-fault')
    elif os.environ.get('TFC_E2E_INITIAL_SETUP') == '1':
        from tests.end_to_end.local_keys.initial_setup_steps import InitialSetupJourney
        journey = InitialSetupJourney(side, shared, time.monotonic() + STARTUP_TIMEOUT_SECONDS)
    elif os.environ.get('TFC_E2E_RECEIVER_WIPE') == '1':
        from tests.end_to_end.wipe.receiver_wipe_steps import ReceiverWipeJourney
        journey = ReceiverWipeJourney(side, shared, working, deadline, e2e_test_port_number)
    elif os.environ.get('TFC_E2E_DATABASE_RECOVERY') == '1':
        from tests.end_to_end.settings.database_recovery_steps import DatabaseRecoveryJourney, hold_database_commit
        journey = DatabaseRecoveryJourney(side, shared, working, deadline, e2e_test_port_number)

        conditions = hold_database_commit(journey.file(side, 'database_interruption'),
                                          journey.file(side, 'database_commit_reached'))
    elif os.environ.get('TFC_E2E_RATCHET_CATCHUP') == '1':
        from tests.end_to_end.one_on_one_messages.ratchet_catchup_steps import RatchetCatchupJourney, ratchet_catchup_conditions
        journey = RatchetCatchupJourney(side, shared, deadline)
        if side == User.Alice:
            conditions = ratchet_catchup_conditions(shared)
    elif prepared_users:
        from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney
        journey = PreparedUsersJourney(side, shared, working, deadline, e2e_test_port_number)
        if os.environ.get('TFC_E2E_PSK_IMPORT_INTERRUPTION') == '1':
            from tests.end_to_end.key_exchanges.psk_exchange_steps import interrupt_psk_import
            conditions = interrupt_psk_import(journey.file(side, 'psk_import_interruption'),
                                              journey.file(side, 'psk_import_write_reached'),
                                              journey.file(side, 'psk_import_release_write'))
        elif side == User.Bob and os.environ.get('TFC_E2E_OBSERVE_PENDING_PSK_MESSAGES') == '1':
            from tests.end_to_end.key_exchanges.psk_exchange_steps import observe_pending_psk_messages
            conditions = observe_pending_psk_messages(shared / 'bob.pending_psk_message')
    elif os.environ.get('TFC_E2E_MIGRATION') == '1':
        from tests.end_to_end.profile_migration.profile_migration_steps import ProfileMigrationJourney
        journey = ProfileMigrationJourney(side, shared, deadline, e2e_test_port_number)
    elif os.environ.get('TFC_E2E_GROUP') == '1':
        from tests.end_to_end.group_setup.group_steps import GroupJourney
        journey = GroupJourney(side, shared, deadline)
    else:
        journey = FunctionalityJourney(side, shared, deadline)
    if side == User.Alice and os.environ.get('TFC_E2E_PAUSE_RECEIVER_CONTACT_TRAFFIC') == '1':
        conditions = pause_receiver_contact_traffic(shared / 'alice.pause_messages', shared / 'alice.pause_files')
    receive_fault = os.environ.get('TFC_E2E_RECEIVE_RECOVERY')
    if side == User.Alice and receive_fault:
        from tests.end_to_end.infrastructure.receive_recovery_steps import receive_fault_conditions
        conditions = receive_fault_conditions(receive_fault, shared / 'alice.corrupt_next_message')

    argon2_costs = small_argon2_costs(minimum_memory=os.environ.get('TFC_E2E_MINIMUM_ARGON2_MEMORY') == '1')
    idle_clocks  = (control_inactivity_clocks(shared, side)
                    if os.environ.get('TFC_E2E_INACTIVITY_CLOCK') == '1' else nullcontext())

    # Apply the fixture setting to fresh builds and copies of existing caches.
    auto_lock = disable_prepared_user_auto_lock() if building_users or loading_users else nullcontext()

    previous_cwd = Path.cwd()
    try:
        with conditions, argon2_costs, idle_clocks, auto_lock, ExitStack() as flask_port_leases, \
             patch.object(Tor, 'get_available_local_port', new=staticmethod(partial(lease_local_flask_port,
                                                                                   flask_port_leases))), \
             patch.dict(os.environ, {TFC_WORKING_DIR_ENV: str(working)}), \
             patch('pathlib.Path.home', return_value=working), \
             patch('src.gui.local_testing.local_testing.setup_working_dir'), \
             patch('src.gui.local_testing.local_testing.print_terminal_banner'), \
             patch('src.database.db_logs.DataDir',
                   SimpleNamespace(USER_DATA=DataDir.USER_DATA,
                                   EXPORTED_LOGS=str(working / 'exported_logs'))), \
             patch('src.database.db_logs.MessageLog.open_export_directory'), \
             patch('src.gui.local_testing.local_testing.process_arguments_local_test', return_value=LaunchArgumentsLocalTest(local_test_profile   = IntLocalTestProfile(profile),
                                                                                                                             data_diode_sockets   = simulate_diodes,
                                                                                                                             local_test_user      = f'e2e-{side}',
                                                                                                                             e2e_test_port_number = loopback_router_port)):
            os.chdir(working)
            run_e2e_local_test_gui(on_window_ready=journey.ready)
    except Exception:
        publish(journey.file(side, 'error'), {'stage': journey.stage,
                                              'traceback': traceback.format_exc()})
        return 1
    finally:
        os.chdir(previous_cwd)

    if getattr(journey, 'settings_exit_id', '') and journey.error is None:
        programs_closed = all(not program.isVisible() for program in
                              (journey.window.transmitter, journey.window.receiver, journey.window.relay))
        children_stopped = all(not process.is_alive() for process in journey.settings_exit_processes)
        publish(journey.file(side, 'terminal_exit'), {
            'id': journey.settings_exit_id,
            'programs_closed': str(programs_closed),
            'children_stopped': str(children_stopped)})
    error_file = journey.file(side, 'error')
    if not journey.done and journey.error is None and not error_file.is_file():
        publish(error_file, {
            'stage': journey.stage, 'traceback': 'Local-testing application exited early.'})

    return 0 if journey.done else 1


if __name__ == '__main__':
    sys.exit(main(User(sys.argv[1]),
                  Path(sys.argv[2]),
                  Path(sys.argv[3]),
                  int(sys.argv[4]),
                  int(sys.argv[5])))
