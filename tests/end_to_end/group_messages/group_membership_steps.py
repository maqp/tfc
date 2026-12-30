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

from collections.abc import Sequence
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton

from src.common.entities.window_uid import WindowUID
from src.common.gateway.serial_receive import decode_and_validate_serial_copy
from src.common.statics import DatagramHeader
from src.common.utils.io_replay import split_numbered_packet
from src.gui.local_testing.data_diode_sim import DataDiodeBridge
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
from src.gui.transmitter.group_management.group_details_dialog import GroupDetailDialog
from src.gui.transmitter.group_management.group_member_selection import GroupMemberCard
from src.gui.transmitter.group_management.join_group_dialog import JoinGroupDialog
from tests.end_to_end.common.gui_input import check_action_password
from tests.end_to_end.common.statics import User
from tests.end_to_end.group_messages.group_history_steps import GroupHistorySteps


# Mixed into GroupJourney; changes are made with the visible group controls.
# noinspection PyProtectedMember
class GroupMembershipSteps(GroupHistorySteps):
    """Join, edit, and remove groups using the embedded Qt controls."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        """Initialize the command-specific membership expectations."""
        super().__init__(side, shared, deadline)
        self.expected_name = ''
        self.expected_members: Sequence[str] = []
        self.expected_member_profiles: dict[str, str] = {}

        self.group_join_copies  : list[bytes] = []
        self.group_join_capture : ExitStack   = ExitStack()

    def open_group_form(self, *, join: bool, continuation) -> None:
        """Open Create Group or Join Group from the recipient menu."""
        tx = self.window.transmitter._conversation_page
        menu = self.open_add_menu()
        QTest.mouseClick(menu.join_group_button if join else menu.create_group_button,
                         Qt.MouseButton.LeftButton)
        self.wait('group form opened', lambda: tx.active_group_dialog is not None, continuation)

    def submit_group_form(self) -> None:
        """Submit the visible group form, authenticating when required."""
        tx = self.window.transmitter._conversation_page
        button = tx.conversation_pane.group_submit_button
        if self.expected_method != 'check_password_policy':
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            if tx.backend.settings.auth_create_join_group:
                self.authenticate_history_action()
            return

        dialog   = tx.active_group_dialog
        name     = dialog._name.text()
        group_id = dialog._group_id.text() if isinstance(dialog, JoinGroupDialog) else None
        members  = set(dialog._selected_addresses)

        profile = tx.backend.onion_service.profiles.active_profile_pub_key
        groups  = set(tx.groups_by_id)

        def group_is_pending() -> bool:
            """Keep the group form and its selected contacts until the user approves."""
            return (tx.active_group_dialog is dialog and dialog._name.text() == name
                    and (not isinstance(dialog, JoinGroupDialog) or dialog._group_id.text() == group_id)
                    and dialog._selected_addresses == members
                    and tx.backend.onion_service.profiles.active_profile_pub_key == profile
                    and set(tx.groups_by_id) == groups)

        check_action_password(tx, lambda: QTest.mouseClick(button, Qt.MouseButton.LeftButton),
                              group_is_pending, self.authenticate_history_action, self.expected_enabled is True,
                              f'{dialog.action_text}: {dialog.placeholder_title}.')

    def select_member(self, address: str, continuation) -> None:
        """Select a group member after its animated card settles."""
        dialog = self.window.transmitter._conversation_page.active_group_dialog
        cards = [card for card in dialog._member_cards if card._address == address]
        if len(cards) != 1 or not cards[0].isEnabled():
            raise AssertionError(f'Group member card missing or disabled: {address[:8]}')
        QTest.mouseClick(cards[0], Qt.MouseButton.LeftButton)
        self.wait('group member selected', lambda: address in dialog._selected_addresses,
                  continuation)

    def address_for(self, side: str) -> str:
        """Read a named participant's original, Work, or migrated account."""
        profile = self.expected_member_profiles.get(side, 'main')
        if profile not in ('main', 'work', 'migrated'):
            raise AssertionError('Group members require Main, Work, or migrated addresses')
        record = 'address'
        if profile == 'work':
            record = 'ordering_Work'
        elif profile == 'migrated':
            record = 'migration_address'
        return self.required_record(side, record)['address']

    def edit_group(self) -> None:
        """Rename Friends and/or change its selected members on this installation."""
        dialog = self.open_group_details()
        if self.expected_name:
            dialog._name.setText(self.expected_name)
        wanted = {self.address_for(side) for side in self.expected_members}
        cards = dialog._member_scroll.findChildren(GroupMemberCard)
        if not wanted <= {card._address for card in cards}:
            raise AssertionError('A requested group member has no eligible card')
        self._edit_group_cards(dialog, cards, wanted)

    def _edit_group_cards(
            self,
            dialog : GroupDetailDialog,
            cards  : list[GroupMemberCard],
            wanted : set[str],
            ) -> None:
        """Select the exact draft membership, then save or cancel the form."""
        changes = [card for card in cards if (card._address in wanted) !=
                   (card._address in dialog._selected_addresses)]
        if changes:
            card = changes[0]
            if not card.isEnabled():
                raise AssertionError(f'Group member is disabled: {card._address[:8]}')
            QTest.mouseClick(card, Qt.MouseButton.LeftButton)
            self.wait('group member card changed',
                      lambda: (card._address in dialog._selected_addresses) ==
                      (card._address in wanted),
                      lambda: self._edit_group_cards(dialog, cards, wanted))
            return
        if dialog._selected_addresses != wanted:
            raise AssertionError('Group member selection did not match requested addresses')
        if self.expected_method == 'cancel':
            self._cancel_group_edit(dialog)
            return
        QTest.mouseClick(dialog.save_button, Qt.MouseButton.LeftButton)
        tx = self.window.transmitter._conversation_page
        if tx._action_authentication_popover is not None:
            self.authenticate_history_action()
        self.wait('group details saved in Transmitter and Receiver',
                  self.group_membership_matches, self.finish_command)

    def _cancel_group_edit(self, dialog: GroupDetailDialog) -> None:
        """Cancel the visible draft and preserve its original endpoint identities."""
        before = dialog._group
        uid    = WindowUID(bytes.fromhex(self.target_group_uid()))

        buttons = [button for button in dialog.findChildren(QPushButton) if button.text() == 'Cancel']
        if len(buttons) != 1:
            raise AssertionError('Group Details had no unique Cancel button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)

        def unchanged() -> bool:
            """Compare the original group with the saved Transmitter and Receiver."""
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page._backend.group_list.get_group_by_window_uid(uid)
            return bool(not dialog.isVisible() and tx.groups_by_id.get(before.group_id) == before
                        and rx.group_name.value == before.name
                        and {member.onion_address for member in rx} == set(before.member_addresses))

        self.wait('canceled group edit preserved saved details', unchanged, self.finish_command)

    def rename_group(self) -> None:
        """Rename the selected group through its composer command and authentication."""
        self.enter_group_command(f'/nick {self.expected_name}')
        if self.window.transmitter._conversation_page._action_authentication_popover is not None:
            self.authenticate_history_action()
        self.wait('command renamed group on both endpoints', self.group_membership_matches, self.finish_command)

    def group_membership_matches(self) -> bool:
        """Compare group name and members in both endpoint views."""
        group_id = self.target_group_id()
        tx = self.window.transmitter._conversation_page
        group = tx.groups_by_id.get(group_id)
        wanted = {self.address_for(side) for side in self.expected_members}
        if group is None or set(group.member_addresses) != wanted:
            return False
        if self.expected_name and group.name != self.expected_name:
            return False
        state = self.window.receiver._conversation_page._conversation_state
        matches = [entry for entry in state.conversations_by_uid.values()
                   if entry.kind == 'group' and entry.identifier == group_id]
        if len(matches) != 1:
            return False
        uid = WindowUID(bytes.fromhex(matches[0].uid))

        receiver = self.window.receiver._conversation_page._backend.group_list.get_group_by_window_uid(uid)
        return bool((not self.expected_name or matches[0].name == self.expected_name)
                    and f'{len(wanted)} member(s)' in matches[0].detail
                    and {member.onion_address for member in receiver} == wanted
                    and (not self.expected_name or receiver.group_name.value == self.expected_name))

    def check_group_membership(self) -> None:
        """Wait for the expected name and member list to appear."""
        self.wait('expected group membership on both endpoints',
                  self.group_membership_matches, self.finish_command)

    def watch_group_join_copies(self) -> None:
        """Record the real Relay-to-Receiver wire copies until the join notice is checked."""
        panel = next(panel for panel in self.window._diode_panels if panel._key == 'relay_to_destination')

        bridge: DataDiodeBridge = panel._bridge
        prepare = bridge._prepare_packet

        def record_copy(packet: bytes) -> tuple[str, bytes, bool]:
            """Observe the bytes the simulator will deliver to Receiver."""
            action, wire, manual = prepare(packet)
            if action != 'Dropped':
                self.group_join_copies.append(wire)
            return action, wire, manual

        self.group_join_capture.enter_context(patch.object(bridge, '_prepare_packet', side_effect=record_copy))
        self.finish_command()

    def check_receiver_group_notice(self) -> None:
        """Read the notice in the selected Receiver conversation and check its scope."""
        rx    = self.window.receiver._conversation_page
        state = rx._conversation_state

        transcript: EphemeralMsgLog = rx._messages

        uid   = self.target_group_uid()
        text  = self.expected_text
        count = 0 if self.expected_method == 'absent' else 1

        def displayed() -> bool:
            """Match the full notice in the selected group and reject copies elsewhere."""
            if state.active_uid != uid:
                raise AssertionError('Select the expected Receiver group before reading its notices')
            for other_uid, messages in state.live_messages_by_uid.items():
                if other_uid != uid and any(message.content == text for message in messages):
                    raise AssertionError(f'Receiver showed {text!r} in another conversation')
            copies = transcript.toPlainText().splitlines().count(text)
            if copies > count:
                raise AssertionError(f'Receiver showed {text!r} {copies} times, expected {count}')
            return copies == count

        self.wait(f'Receiver group notice {text!r}', displayed, self.finish_command)

    def check_repeated_group_join(self) -> None:
        """Require three identical wire copies of one join notification."""
        gateway = self.window.receiver._conversation_page._backend.gateway

        def repeated() -> bool:
            """Count copies of the notification before Receiver discards redundant delivery."""
            joins: list[bytes] = []
            for wire in self.group_join_copies:
                decoded = decode_and_validate_serial_copy(gateway, wire)
                if decoded is None:
                    continue
                _, payload = split_numbered_packet(decoded)
                if payload.startswith(DatagramHeader.NOTIFY_GROUP_JOIN):
                    joins.append(decoded)
            if len(set(joins)) > 1 or len(joins) > 3:
                raise AssertionError('Expected only three identical group join packets on the wire')
            return len(joins) == 3

        def captured() -> None:
            """Stop observing once all three copies have reached the diode."""
            self.group_join_capture.close()
            self.finish_command()

        self.wait('three identical group join packets on the wire', repeated, captured)

    def join_expanded_group(self) -> None:
        """Join Friends with Alice and Bob through the group form."""
        self.open_group_form(join=True, continuation=self._fill_expanded_group)

    def _fill_expanded_group(self) -> None:
        dialog = self.window.transmitter._conversation_page.active_group_dialog
        QTest.keyClicks(dialog._name, self.expected_name)
        QTest.keyClicks(dialog._group_id, self.target_group_id())
        self._select_expanded_member(0)

    def _select_expanded_member(self, index: int) -> None:
        if index < len(self.expected_members):
            self.select_member(self.address_for(self.expected_members[index]),
                               lambda: self._select_expanded_member(index + 1))
            return
        tx = self.window.transmitter._conversation_page
        if not tx.active_group_dialog.can_submit:
            raise AssertionError('Expanded group join form was invalid')
        self.submit_group_form()
        self.wait('three-member group joined', self.group_membership_matches,
                  self.finish_command)

    def check_group_message_absent(self) -> None:
        """Allow delivery queues to drain, then reject a copy in any conversation."""
        QTimer.singleShot(2000, self._assert_group_message_absent)

    def _assert_group_message_absent(self) -> None:
        state = self.window.receiver._conversation_page._conversation_state
        if any(message.content == self.expected_text for messages
               in state.live_messages_by_uid.values() for message in messages):
            raise AssertionError(f'Removed member received {self.expected_text!r}')
        self.finish_command()

    def _group_removal_prompt(self):
        tx = self.window.transmitter._conversation_page
        dialog = self.open_group_details()
        QTest.mouseClick(dialog.remove_button, Qt.MouseButton.LeftButton)
        prompt = tx._action_authentication_popover or tx._action_confirmation_popover
        if prompt is None or not prompt.isVisible():
            raise AssertionError('Group removal did not request confirmation')
        return prompt

    def cancel_group_removal(self) -> None:
        """Cancel the removal prompt and require Friends to remain."""
        prompt = self._group_removal_prompt()
        QTest.mouseClick(prompt.cancel_button, Qt.MouseButton.LeftButton)
        self.wait('canceled group removal preserved group',
                  lambda: self.target_group_id() in self.window.transmitter
                  ._conversation_page.groups_by_id
                  and self.target_group_uid() in self.window.receiver
                  ._conversation_page._conversation_state.conversations_by_uid,
                  self.finish_command)

    def confirm_group_removal(self) -> None:
        """Authorize removal and wait for the local group to vanish."""
        prompt = self._group_removal_prompt()
        if prompt is self.window.transmitter._conversation_page._action_authentication_popover:
            self.authenticate_history_action()
        else:
            QTest.mouseClick(prompt.confirm_button, Qt.MouseButton.LeftButton)
        self.wait('group removed from Transmitter and Receiver',
                  self.removed_group_matches, self.finish_command)

    def removed_group_matches(self) -> bool:
        """Check the removed group is absent from both endpoints."""
        group_id = self.target_group_id()
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        return (group_id not in tx.groups_by_id
                and all(entry.kind != 'group' or entry.identifier != group_id
                        for entry in state.conversations_by_uid.values()))

    def check_removed_group(self) -> None:
        """Wait for the local group removal to finish."""
        self.wait('removed group absent on both endpoints',
                  self.removed_group_matches, self.finish_command)
