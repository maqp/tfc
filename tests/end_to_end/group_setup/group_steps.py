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

from pathlib import Path
from typing import cast

from PySide6.QtCore import Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QPushButton

from src.common.crypto.hybrid_key_exchange import user_uses_ml_kem_public_key
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength
from src.gui.common.theme.colors import STATUS_ONLINE, TEXT_ERROR
from src.gui.relay.main_window.tabs.contact_requests_tab import INCORRECT_ACCOUNT_MARK
from src.gui.relay.main_window.tabs.groups_tab import GroupsPage
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from tests.end_to_end.common.statics import MsgDir, User
from tests.end_to_end.group_messages.group_membership_steps import GroupMembershipSteps
from tests.end_to_end.group_setup.relay_group_view_steps import check_group_activity
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record, reveal_relay_address


# noinspection PyProtectedMember
class GroupJourney(GroupMembershipSteps):
    """Keep Alice and Bob's contact session open while Charlie has his own stack."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        """Keep the additional peer separate from the initial Alice/Bob exchange."""
        super().__init__(side, shared, deadline)
        self.extra_peer = ''

    def exchange_addresses(self) -> None:
        """Exchange Alice/Bob keys first and publish other participants' accounts."""
        if self.side in (User.Alice, User.Bob):
            super().exchange_addresses()
            return
        self.stage = f'{self.side.title()} address availability'
        tx = self.window.transmitter
        panel = self.window.relay._address_panel
        if tx._stack.currentWidget() is not tx._conversation_page or len(panel._address_value) != 56:
            self.wait(self.stage, lambda: tx._stack.currentWidget() is tx._conversation_page
                      and len(panel._address_value) == 56, self.exchange_addresses)
            return
        self.own_address = reveal_relay_address(panel)
        publish(self.file(self.side, 'address'), {'address': self.own_address})
        self.publish_ready()

    def run_command(self, command: dict[str, str]) -> None:
        """Dispatch the next group journey command from the test controller."""
        action = command['action']
        actions = {
            'add_peer_contact': self.add_peer_contact,
            'continue_peer_contact': self.continue_peer_contact,
            'check_contact_comparison_cleared': self.check_contact_comparison_cleared,
            'exercise_relay_group_whois': self.exercise_relay_group_whois,
            'exercise_relay_group_menu': self.exercise_relay_group_menu,
            'refresh_group_members': self.refresh_group_members,
            'check_relay_group_activity': self.check_relay_group_activity,
            'check_relay_group_membership': self.check_relay_group_membership,
            'create_group': self.create_group,
            'join_group': self.join_group,
            'send_group_message': self.send_group_message,
            'check_group_message': self.check_group_message,
            'check_group': self.check_group,
            'check_group_absent': self.check_group_absent,
            'select_group': self.select_group,
            'select_group_with_completion': self.select_group_with_completion,
            'select_group_contact': self.select_group_contact,
            'save_group_option': self.save_group_option,
            'check_group_option': self.check_group_option,
            'check_group_saved': self.check_group_saved,
            'check_group_privacy_message': self.check_group_privacy_message,
            'send_timed_group_message': self.send_timed_group_message,
            'check_retained_group_message': self.check_retained_group_message,
            'check_deleted_group_message': self.check_deleted_group_message,
            'capture_group_edit': self.capture_group_edit,
            'check_group_edit': self.check_group_edit,
            'check_group_revision_view': self.check_group_revision_view,
            'check_unsubmitted_group_edit': self.check_unsubmitted_group_edit,
            'check_group_timer_isolation': self.check_group_timer_isolation,
            'check_group_unsaved': self.check_group_unsaved,
            'check_group_unread': self.check_group_unread,
            'check_group_view': self.check_group_view,
            'check_group_system_log': self.check_group_system_log,
            'check_group_scroll': self.check_group_scroll,
            'write_group_draft': self.write_group_draft,
            'check_group_draft': self.check_group_draft,
            'reset_group_view': self.reset_group_view,
            'clear_group_selection': self.clear_group_selection,
            'load_group_history': self.load_group_history,
            'check_group_log_access': self.check_group_log_access,
            'export_group_history': self.export_group_history,
            'remove_group_logs': self.remove_group_logs,
            'create_control_group': self.create_control_group,
            'join_control_group': self.join_control_group,
            'send_control_group_message': self.send_control_group_message,
            'check_control_group_message': self.check_control_group_message,
            'select_control_group': self.select_control_group,
            'check_control_group_option': self.check_control_group_option,
            'check_control_group_saved': self.check_control_group_saved,
            'edit_group': self.edit_group,
            'rename_group': self.rename_group,
            'check_group_membership': self.check_group_membership,
            'check_receiver_group_notice': self.check_receiver_group_notice,
            'check_repeated_group_join': self.check_repeated_group_join,
            'watch_group_join_copies': self.watch_group_join_copies,
            'join_expanded_group': self.join_expanded_group,
            'check_group_message_absent': self.check_group_message_absent,
            'cancel_group_removal': self.cancel_group_removal,
            'confirm_group_removal': self.confirm_group_removal,
            'check_removed_group': self.check_removed_group,
        }
        if action in actions:
            enabled: object = command.get('enabled', False)
            if not isinstance(enabled, bool):
                raise AssertionError('Group settings require a boolean value')

            self.last_command = command['id']
            self.pending_id = command['id']
            self.stage = action
            self.expected_text = command.get('text', '')
            self.expected_direction = MsgDir(command['direction']) if 'direction' in command else None
            self.expected_count = int(command.get('count', 0))
            self.expected_value = command.get('value', '')
            self.expected_target = command.get('which', '')
            self.expected_profile = command.get('profile', 'main')
            self.expected_method = command.get('method', '')
            self.expected_setting = command.get('setting', '')
            self.expected_enabled = enabled
            self.expected_keep = command.get('keep', '')
            self.expected_missing = command.get('missing', '')
            self.expected_order = command.get('order', [])
            self.expected_revisions = cast(list[str], command.get('revisions', []))
            self.expected_name = command.get('name', '')
            self.expected_members = cast(list[str], command.get('members', []))
            self.expected_member_profiles = cast(dict[str, str], command.get('member_profiles', {}))
            actions[action]()
            return
        super().run_command(command)

    def open_relay_group(self) -> GroupsPage:
        """Select the requested profile and group row through Relay's controls."""
        relay = self.window.relay
        page: GroupsPage = relay._groups_page

        record   = 'ordering_Work' if self.expected_profile == 'work' else 'address'
        owner    = self.required_record(self.side, record)['address']
        group_id = self.target_group_id()

        profiles = relay._profile_tabs
        index    = profiles.profile_index(owner)
        if index < 0:
            raise AssertionError('Relay did not offer the requested profile')
        QTest.mouseClick(profiles, Qt.MouseButton.LeftButton, pos=profiles.tabRect(index).center())
        tabs  = relay._tabs.tabBar()
        index = relay._tabs.indexOf(page)
        QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
        rows = [page._group_list.item(row) for row in range(page._group_list.count())
                if page._group_list.item(row).data(Qt.ItemDataRole.UserRole) == (owner, group_id)]
        if len(rows) != 1:
            raise AssertionError('Relay did not show the exact profile-owned group')
        page._group_list.scrollToItem(rows[0])
        QTest.mouseClick(page._group_list.viewport(), Qt.MouseButton.LeftButton,
                         pos=page._group_list.visualItemRect(rows[0]).center())
        return page

    def check_relay_group_activity(self) -> None:
        """Open Relay Log and check the requested group activity."""
        check_group_activity(self)
        self.finish_command()

    def check_relay_group_membership(self) -> None:
        """Open the group on its Relay profile and require exactly the chosen members."""
        record   = 'ordering_Work' if self.expected_profile == 'work' else 'address'
        owner    = self.required_record(self.side, record)['address']
        group_id = self.target_group_id()
        peers    = {self.address_for(peer) for peer in self.expected_members}
        page     = self.window.relay._groups_page

        def check_members() -> None:
            """Require the selected group to show only the expected local members."""
            self.open_relay_group()
            if {identity for identity in page._groups if identity[1] == group_id} != {(owner, group_id)}:
                raise AssertionError('Relay showed the group under the wrong profile')
            self.finish_command()

        self.wait('profile-owned group and exact local membership in Relay',
                  lambda: (owner, group_id) in page._groups
                  and page._groups[(owner, group_id)].local_members == peers, check_members)

    def refresh_group_members(self) -> None:
        """Fetch every known Friends member through Relay's visible Refresh control."""
        owner    = self.address_for(self.side)
        group_id = self.required_record(User.Alice, 'group')['id']
        page     = self.window.relay._groups_page
        self.wait('Friends published in Relay', lambda: (owner, group_id) in page._groups,
                  self._request_group_members)

    def _request_group_members(self) -> None:
        """Require the exact fetch targets and observe the real refresh batch."""
        page     = self.open_relay_group()
        owner    = self.address_for(self.side)
        group_id = self.required_record(User.Alice, 'group')['id']
        wanted   = {self.address_for(peer) for peer in self.expected_members}
        requests = QSignalSpy(page.refresh_requested)
        if not page._refresh_button.isEnabled():
            raise AssertionError('Relay group Refresh control was disabled')
        QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
        if (requests.count() != 1 or requests.at(0)[0] != group_id
                or set(requests.at(0)[1]) != wanted
                or (owner, group_id) not in page._refresh_progress_by_group):
            raise AssertionError('Relay did not start the exact Friends member refresh batch')
        self.wait('complete peer claims and graph after Relay refresh',
                  self._group_members_refreshed, self.finish_command)

    def _group_members_refreshed(self) -> bool:
        """Check all peer claims and graph accounts without changing local membership."""
        page     = self.window.relay._groups_page
        owner    = self.address_for(self.side)
        group_id = self.required_record(User.Alice, 'group')['id']
        identity = (owner, group_id)
        group    = page._groups[identity]
        peers    = {self.address_for(peer) for peer in self.expected_members}
        members  = peers | {owner}
        return (identity not in page._refresh_progress_by_group and page._refresh_button.isEnabled()
                and group.local_members == peers and set(page._graph._addresses()) == members
                and all(group.claims.get(peer) == members - {peer} for peer in peers))

    def exercise_relay_group_whois(self) -> None:
        """Resolve Main's real group/member request while both endpoints display Work."""
        tx    = self.window.transmitter._conversation_page
        shell = self.window.receiver
        rx    = shell._conversation_page
        owner = OnionPublicKeyProfile.from_onion_address(self.required_record(self.side, 'address')['address'])

        group_id = self.required_record(User.Alice, 'group')['id']
        address  = self.required_record(self.expected_target, 'address')['address']
        work     = self.required_record(self.side, 'ordering_Work')['key']
        if self.expected_method == 'member':
            contact = rx._backend.contact_list.get_contact_by_address_or_nick(address, owner)
            text    = f'Addr: {address[:FieldLength.ONION_ADDRESS_TRUNC]}\nNick: {contact.nick.value}'
        elif self.expected_method == 'group':
            group = rx._backend.group_list.get_group_by_id(GroupID.from_string(group_id), owner)
            text  = f'Group ID: {group_id}\nGroup name: {group.group_name.value}'
        else:
            raise AssertionError('WHOIS requires a member or group-ID control')
        self.click_profile(work)

        def request() -> None:
            """Click the real graph/header control and observe the owning request signal."""
            page  = self.open_relay_group()
            graph = page._graph

            def click() -> None:
                """Record unchanged histories and selections before sending the lookup."""
                history  = self.forwarding_state()
                selected = (tx.selected_address, rx._conversation_state.active_uid)

                member_requests = QSignalSpy(page.whois_requested)
                group_requests  = QSignalSpy(page.group_id_whois_requested)

                button  = page._group_id_whois_button
                refresh = page._refresh_button

                lookup_rect  = button.rect().translated(button.mapToGlobal(button.rect().topLeft()))
                refresh_rect = refresh.rect().translated(refresh.mapToGlobal(refresh.rect().topLeft()))
                if (not button.isVisible() or not button.isEnabled() or not refresh.isVisible()
                        or not page._group_id_label.isVisible()
                        or lookup_rect.intersects(refresh_rect)):
                    raise AssertionError('Relay group header actions were unavailable or overlapped')
                if self.expected_method == 'member':
                    point = graph._whois_button_rect(address).center().toPoint()
                    if not graph.rect().contains(point):
                        raise AssertionError('Member WHOIS was outside the visible graph')
                    QTest.mouseClick(graph, Qt.MouseButton.LeftButton, pos=point)
                    if member_requests.count() != 1 or member_requests.at(0) != [address] or group_requests.count():
                        raise AssertionError('Member WHOIS requested the wrong address or action')
                else:
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                    if (group_requests.count() != 1 or group_requests.at(0) != [group_id, owner.onion_address]
                            or member_requests.count()):
                        raise AssertionError('Group WHOIS requested the wrong group or owner')

                def received() -> None:
                    """Check the plain text on Receiver without selecting Main there."""
                    popup = shell._whois_notification
                    self.check_overlay_layout(popup, [text])
                    active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
                    if (active != work or self.receiver_profile_id() != work
                            or (tx.selected_address, rx._conversation_state.active_uid) != selected
                            or self.forwarding_state() != history):
                        raise AssertionError('WHOIS changed an endpoint profile, conversation, or message history')
                    dismissed = QSignalSpy(popup.dismissed)
                    destroyed = QSignalSpy(popup.destroyed)
                    QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
                    self.wait('WHOIS dismissed and deleted exactly once',
                              lambda: shell._whois_notification is None
                              and dismissed.count() == 1 and destroyed.count() == 1, self.finish_command)

                self.wait('real Relay-to-Receiver WHOIS result',
                          lambda: shell._whois_notification is not None, received)

            self.wait('known group member painted with a WHOIS control',
                      lambda: address in graph._node_positions and address in page._known_addresses, click)

        self.wait('Work selected on Receiver and Main group received by Relay',
                  lambda: self.receiver_profile_id() == work and shell._whois_notification is None
                  and (owner.onion_address, group_id) in self.window.relay._groups_page._groups, request)

    def exercise_relay_group_menu(self) -> None:
        """Fetch real unknown members and keep their Add menu usable across Relay polls."""
        relay    = self.window.relay
        page     = relay._groups_page
        record   = 'ordering_Work' if self.expected_profile == 'work' else 'address'
        owner    = self.required_record(self.side, record)['address']
        group_id = self.required_record(User.Alice, 'group')['id']
        address  = self.required_record(self.expected_target, 'address')['address']
        peer     = self.required_record(User.Bob, 'address')['address']

        identity = (owner, group_id)
        button   = Qt.MouseButton.RightButton if self.expected_method == 'right' else Qt.MouseButton.LeftButton

        def refresh() -> None:
            """Fetch Bob's actual membership claim through the visible Refresh action."""
            self.open_relay_group()
            previous_claim = page._groups[identity].claims.get(peer)
            requests       = QSignalSpy(page.refresh_requested)
            QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
            if requests.count() != 1 or requests.at(0)[0] != group_id or peer not in requests.at(0)[1]:
                raise AssertionError('Refresh did not request the known member of the selected group')

            def refreshed() -> bool:
                """Wait for a new claim and its visible node before opening the menu."""
                claim = page._groups[identity].claims.get(peer)
                return (page._refresh_button.isEnabled() and claim is not None and claim is not previous_claim
                        and address in claim and address in page._graph._node_positions)

            self.wait('real peer membership fetched and graph painted', refreshed, open_menu)

        def open_menu() -> None:
            """Open the unknown member's native menu and observe normal polling."""
            graph = page._graph
            if address in page._known_addresses:
                raise AssertionError('The menu fixture unexpectedly became a known contact')
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page

            contacts       = (tx.backend.list_contacts(), rx._backend.list_conversations())
            history        = self.forwarding_state()
            existing       = relay._contact_request_cards_by_address.get((owner, address))
            requested      = QSignalSpy(page.add_as_contact_requested)
            previous_claim = page._groups[identity].claims.get(peer)

            if self.expected_value == 'refresh':
                refreshes = QSignalSpy(page.refresh_requested)
                QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
                if (refreshes.count() != 1 or refreshes.at(0)[0] != group_id
                        or peer not in refreshes.at(0)[1] or identity not in page._refresh_progress_by_group):
                    raise AssertionError('The menu probe did not start a real member refresh')

            QTest.mouseClick(graph, button, pos=graph._node_positions[address].toPoint())
            menu = graph._context_menu
            if menu is None or not menu.isVisible():
                raise AssertionError('Unknown group member did not open its native menu')
            actions = menu.actions()
            if (len(actions) != 1 or actions[0].text() != 'Add as Contact'
                    or actions[0].data() != address or not actions[0].isEnabled()):
                raise AssertionError('The unknown-member action had stale text, address, or enabled state')
            ticks = QSignalSpy(relay._poll_timer.timeout)
            if self.expected_value == 'refresh' and identity not in page._refresh_progress_by_group:
                raise AssertionError('Member refresh finished before the Add menu opened')

            def held() -> bool:
                """Retain the same menu through backend polls and a requested member refresh."""
                if graph._context_menu is not menu or not menu.isVisible():
                    raise AssertionError('Relay polling or member refresh closed the unknown-member menu')
                if self.expected_value == 'refresh':
                    claim = page._groups[identity].claims.get(peer)
                    if identity in page._refresh_progress_by_group or claim is None or claim is previous_claim:
                        return False
                    if address not in claim:
                        raise AssertionError('The refreshed graph lost the requested unknown member')
                return ticks.count() >= 3

            def dismiss() -> None:
                """Dismiss through Escape, then reopen the same member before invoking Add."""
                destroyed = QSignalSpy(menu.destroyed)
                QTest.keyClick(menu, Qt.Key.Key_Escape)

                def add() -> None:
                    """Click the reopened action and require one correctly owned Relay request card."""
                    QTest.mouseClick(graph, button, pos=graph._node_positions[address].toPoint())
                    reopened = graph._context_menu
                    if reopened is None or not reopened.isVisible():
                        raise AssertionError('Dismissed unknown-member menu could not reopen')
                    action = reopened.actions()[0]
                    if action.data() != address:
                        raise AssertionError('Reopened Add action retained another member address')
                    QTest.mouseClick(reopened, Qt.MouseButton.LeftButton,
                                     pos=reopened.actionGeometry(action).center())
                    card = relay._contact_request_cards_by_address.get((owner, address))
                    if (requested.count() != 1 or requested.at(0) != [address]
                            or card is None or not card.isVisible() or card.address != address
                            or (existing is not None and card is not existing)
                            or relay._tabs.currentIndex() != relay._scoped_tab_indices[relay.TAB_CONTACT_REQUESTS]):
                        raise AssertionError('Add as Contact opened a stale, duplicate, or wrongly owned request')
                    if (tx.backend.list_contacts(), rx._backend.list_conversations()) != contacts:
                        raise AssertionError('Browsing Relay group menus changed the contact or conversation catalog')
                    if self.forwarding_state() != history:
                        raise AssertionError('Browsing Relay group menus changed message history')
                    self.finish_command()

                self.wait('dismissed member menu deleted',
                          lambda: graph._context_menu is None and destroyed.count() == 1, add)

            self.wait('unknown-member menu survives three real backend polls', held, dismiss)

        self.wait('profile-owned group ready for the actual Relay refresh',
                  lambda: identity in page._groups, refresh)

    def add_peer_contact(self) -> None:
        """Connect an additional named pair using their requested real profiles."""
        peer = self.expected_target
        if peer == self.side or peer not in (User.Alice, User.Bob, User.Chuck, User.Charlie, User.David):
            raise AssertionError(f'Invalid additional peer: {peer}')
        if self.expected_profile not in ('main', 'work', 'migrated') or self.expected_method not in ('', 'work', 'migrated'):
            raise AssertionError('Additional contacts require Main, Work, or migrated profile fixtures')
        own_record  = 'address' if self.expected_profile == 'main' else 'ordering_Work'
        peer_record = 'ordering_Work' if self.expected_method == 'work' else 'address'
        if self.expected_profile == 'migrated':
            own_record = 'migration_address'
        if self.expected_method == 'migrated':
            peer_record = 'migration_address'
        record = read_record(self.file(peer, peer_record))
        if record is None:
            raise AssertionError(f'{peer} address was not available')
        self.extra_peer   = peer
        self.other        = peer
        self.own_address  = self.required_record(self.side, own_record)['address']
        self.peer_address = record['address']

        profiles = self.window.transmitter._conversation_page.backend.list_profiles()

        profile_id = next(profile.profile_pub_key for profile in profiles if profile.onion_address == self.own_address)
        self.click_profile(profile_id)
        tabs  = self.window.relay._profile_tabs
        index = tabs.profile_index(self.own_address)
        if index < 0:
            raise AssertionError('Additional contact profile was absent from Relay')
        QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
        own_key = OnionPublicKeyContact.from_onion_address(self.own_address)
        peer_key = OnionPublicKeyContact.from_onion_address(self.peer_address)
        self.responder = not user_uses_ml_kem_public_key(
            own_key.public_bytes_raw, peer_key.public_bytes_raw)
        if self.responder and self.expected_value != 'pause':
            self.wait(f'{peer} contact request delivered', self.contact_request_received,
                      self.add_contact)
        else:
            self.add_contact()

    def enter_contact_details(self) -> None:
        if not self.extra_peer:
            super().enter_contact_details()
            return
        tx = self.window.transmitter._conversation_page
        selection = tx._profile_selection_dialog
        if selection is None or selection.profile_combo.count() < 2:
            raise AssertionError('Existing profile choice did not open')
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        profiles = tx.backend.list_profiles()

        profile_id = next(profile.profile_pub_key for profile in profiles if profile.onion_address == self.own_address)
        index      = selection.profile_combo.findData(profile_id)
        if index < 0:
            raise AssertionError('Contact setup did not offer the requested profile')
        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Additional contact form did not open')
        if form.address or form._nick.text():
            raise AssertionError('New contact form retained the previous address or nickname')
        if self.expected_value in ('compare', 'compare-delete'):
            self.compare_contact_address(form)
            return
        QApplication.clipboard().setText(self.peer_address)
        QTest.keyClick(form._address._fields[0], Qt.Key.Key_V,
                       Qt.KeyboardModifier.ControlModifier)
        nickname = ('Work ' if self.expected_method == 'work' else '') + self.extra_peer.title()
        QTest.keyClicks(form._nick, nickname)
        if form.address != self.peer_address or form._nick.text() != nickname or not form.can_submit:
            raise AssertionError(f'Additional peer was rejected: {form._address_status.text()}')
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('additional hybrid key exchange screen',
                  lambda: tx.active_key_exchange_dialog is not None,
                  self.finish_command if self.expected_value == 'pause' else self.exchange_keys)

    def continue_peer_contact(self) -> None:
        """Continue the same real pending exchange after its peer checks the received request card."""
        if (self.extra_peer != self.expected_target
                or self.window.transmitter._conversation_page.active_key_exchange_dialog is None):
            raise AssertionError('The expected additional peer has no pending exchange to continue')
        self.exchange_keys()

    def compare_contact_address(self, form: AddContactDialog) -> None:
        """Check the current typed input on its real request card before committing this new contact."""
        tx    = self.window.transmitter._conversation_page
        relay = self.window.relay

        owner    = self.own_address
        address  = self.peer_address
        identity = (owner, address)

        relay_tabs = relay._tabs
        tab = relay._scoped_tab_indices[relay.TAB_CONTACT_REQUESTS]
        QTest.mouseClick(relay_tabs.tabBar(), Qt.MouseButton.LeftButton,
                         pos=relay_tabs.tabBar().tabRect(tab).center())

        def received() -> None:
            """Select the actual profile-owned incoming card and type an incomplete account with a typo."""
            card = relay._contact_request_cards_by_address[identity]
            if not card.isVisible() or card.is_existing_contact_notice or form.address:
                raise AssertionError('The repeated-contact comparison requires a fresh form and real incoming request')
            QTest.mouseClick(card, Qt.MouseButton.LeftButton)
            if relay._selected_contact_request_address != identity:
                raise AssertionError('Relay selected the wrong profile/request for address comparison')
            QTest.keyClicks(form._nick, self.extra_peer.title())
            first = form._address._fields[0]
            wrong = 'a' if address[0] != 'a' else 'b'
            typed = wrong + address[1:7]
            QTest.keyClicks(first, typed)
            if form.address != typed or form.can_submit:
                raise AssertionError('The typed incomplete address was changed or accepted for submission')

            def clear() -> None:
                """Clear the current typed chunk and require all stale mismatch coloring to disappear."""
                first.selectAll()
                QTest.keyClick(first, Qt.Key.Key_Backspace)
                self.wait('cleared Source input clears Relay address feedback',
                          lambda: relay._partial_tfc_address_by_profile.get(owner) == ''
                          and [label.text() for label in card._chunk_labels]
                          == [address[start:start + 7] for start in range(0, len(address), 7)], fill)

            def fill() -> None:
                """Type all eight chunks and require the exact new account rather than previous-contact input."""
                for start in range(0, len(address), 7):
                    QTest.keyClicks(form._address._fields[start // 7], address[start:start + 7])
                if form.address != address or not form.can_submit:
                    raise AssertionError('The corrected new contact address did not become submittable')
                self.wait('complete current address comparison on the selected owner card',
                          lambda: relay._partial_tfc_address_by_profile.get(owner) == address
                          and all(INCORRECT_ACCOUNT_MARK not in label.text()
                                  and label.text().count(f'color:{STATUS_ONLINE};') == 7
                                  for label in card._chunk_labels), submit)

            def submit() -> None:
                """Cancel then confirm explicit request deletion, or leave it selected for automatic removal."""
                if self.expected_value == 'compare-delete':
                    for label in ('Cancel', 'Delete'):
                        QTest.mouseClick(card.delete_button, Qt.MouseButton.LeftButton)
                        popover = relay._contact_request_delete_handle.popover
                        if popover is None or not popover.isVisible():
                            raise AssertionError('Contact request deletion did not show its real confirmation')
                        buttons = [button for button in popover.findChildren(QPushButton) if button.text() == label]
                        if len(buttons) != 1:
                            raise AssertionError('The request deletion confirmation had no unique action')
                        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
                        if label == 'Cancel':
                            if (identity not in relay._contact_request_cards_by_address
                                    or relay._selected_contact_request_address != identity
                                    or relay._partial_tfc_address_by_profile.get(owner) != address):
                                raise AssertionError('Canceled request deletion changed selection or comparison input')
                        elif (identity in relay._contact_request_cards_by_address
                              or relay._selected_contact_request_address is not None
                              or owner in relay._partial_tfc_address_by_profile):
                            raise AssertionError('Deleting a selected request retained its cached address input')
                if form.address != address or not form.can_submit:
                    raise AssertionError('Relay request actions changed the Transmitter contact draft')
                QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
                self.wait('compared contact entered its actual hybrid exchange',
                          lambda: tx.active_key_exchange_dialog is not None, self.exchange_keys)

            self.wait('latest partial Source input replaces previous contact comparison',
                      lambda: relay._partial_tfc_address_by_profile.get(owner) == typed
                      and f'{INCORRECT_ACCOUNT_MARK}{address[0]}' in card._chunk_labels[0].text()
                      and card._chunk_labels[0].text().count(f'color:{TEXT_ERROR};') == 1
                      and card._chunk_labels[0].text().count(f'color:{STATUS_ONLINE};') == 6,
                      clear)

        self.wait('real contact request ready for repeated contact entry',
                  lambda: identity in relay._contact_request_cards_by_address, received)

    def check_contact_comparison_cleared(self) -> None:
        """Require selected-request removal to clear its owner cache while the new contact is usable everywhere."""
        owner_record = 'ordering_Work' if self.expected_profile == 'work' else 'address'

        owner   = self.required_record(self.side, owner_record)['address']
        address = self.required_record(self.expected_target, 'address')['address']
        uid     = WindowUID.for_profile_contact(OnionPublicKeyProfile.from_onion_address(owner),
                                                 OnionPublicKeyContact.from_onion_address(address))
        tx    = self.window.transmitter._conversation_page
        rx    = self.window.receiver._conversation_page
        relay = self.window.relay
        if (self.own_address != owner or self.peer_address != address
                or (owner, address) not in relay._known_contact_addresses
                or (owner, address) in relay._contact_request_cards_by_address
                or owner in relay._partial_tfc_address_by_profile
                or relay._selected_contact_request_address is not None):
            raise AssertionError('A completed repeated contact retained stale request selection/address feedback')
        source   = tx.backend.contact_list.get_contact_by_window_uid(uid)
        receiver = rx._backend.contact_list.get_contact_by_window_uid(uid)
        if (source.onion_pub_key != receiver.onion_pub_key or source.profile_pub_key != receiver.profile_pub_key
                or rx._conversation_state.active_uid != uid.raw_bytes.hex() or not self.selected_peer()):
            raise AssertionError('Repeated contact creation bound a Source/Receiver conversation to the wrong profile')
        self.finish_command()

    def receiver_confirmation_ready(self) -> bool:
        if not self.extra_peer:
            return super().receiver_confirmation_ready()
        return bool(self.extra_confirmation())

    def extra_confirmation(self) -> str:
        """Read the Receiver code for this profile's additional contact."""
        message = self.hybrid_confirmation()
        return '' if message is None else message.content.rsplit(':', 1)[1].strip()

    def finish_contact(self) -> None:
        if not self.extra_peer:
            super().finish_contact()
            return
        tx = self.window.transmitter._conversation_page
        dialog = tx.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('Additional exchange dialog closed before confirmation')
        QTest.keyClicks(dialog._receiver_confirmation_code, self.extra_confirmation())
        if not dialog._closing_after_confirm:
            raise AssertionError(f'Additional exchange failed: {dialog._receiver_status.text()}')
        self.wait('additional fingerprint verification control',
                  self.fingerprints_ready, self.publish_fingerprints)

    def publish_fingerprints(self) -> None:
        if not self.extra_peer:
            super().publish_fingerprints()
            return
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        if popover is None or popover._user_fingerprint is None or popover._contact_fingerprint is None:
            raise AssertionError('Additional fingerprints did not appear')
        publish(self.file(self.side, f'{self.extra_peer}_fingerprint'), {
            'address': self.own_address, 'peer': self.peer_address,
            'tx': popover._user_fingerprint.text(),
            'rx': popover._contact_fingerprint.text()})
        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        self.wait('additional peer fingerprint available out of band',
                  self.extra_fingerprint_ready,
                  self.compare_fingerprints)

    def extra_fingerprint_ready(self) -> bool:
        """Wait for this route's fingerprints rather than a previous profile's exchange."""
        record = read_record(self.file(self.extra_peer, f'{self.side}_fingerprint'))
        return (record is not None and record['address'] == self.peer_address
                and record['peer'] == self.own_address)

    def compare_fingerprints(self) -> None:
        if not self.extra_peer:
            super().compare_fingerprints()
            return
        ours = read_record(self.file(self.side, f'{self.extra_peer}_fingerprint'))
        theirs = read_record(self.file(self.extra_peer, f'{self.side}_fingerprint'))
        if (ours is None or theirs is None or ours['peer'] != theirs['address']
                or theirs['peer'] != ours['address'] or ours['tx'] != theirs['rx']
                or ours['rx'] != theirs['tx']):
            raise AssertionError(f'{self.side}/{self.extra_peer} fingerprint mismatch')
        self.wait('additional contact on both endpoints', self.extra_contact_ready,
                  self.finish_command)

    def extra_contact_ready(self) -> bool:
        """Check the additional contact exists in both endpoint views."""
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        return (self.peer_address in tx.contacts_by_address
                and any(entry.kind == 'contact' and entry.identifier == self.peer_address
                        for entry in state.conversations_by_uid.values()))

    def create_group(self) -> None:
        """Open the Friends creation form."""
        self.open_group_form(join=False, continuation=self.fill_create_group)

    def fill_create_group(self) -> None:
        """Name Friends and select Bob as its first member."""
        dialog = self.window.transmitter._conversation_page.active_group_dialog
        QTest.keyClicks(dialog._name, 'Friends')
        address = self.required_record(User.Bob, 'address')['address']
        self.select_member(address, self.submit_group)

    def submit_group(self) -> None:
        """Create Friends and wait for both local endpoint views."""
        tx = self.window.transmitter._conversation_page
        dialog = tx.active_group_dialog
        if not dialog.can_submit or not tx.conversation_pane.group_submit_button.isEnabled():
            raise AssertionError(f'Group form was invalid: {dialog._status.text()}')
        self.submit_group_form()
        self.wait('group created on both endpoints', self.group_ready, self.publish_group)

    def publish_group(self) -> None:
        """Publish the created Friends ID for Bob to join."""
        group = next(group for group in self.window.transmitter._conversation_page.groups_by_id.values()
                     if group.name == 'Friends')
        publish(self.file(User.Alice, 'group'), {'id': group.group_id, 'name': group.name})
        self.finish_command()

    def join_group(self) -> None:
        """Open Friends using Alice’s published group ID."""
        if read_record(self.file(User.Alice, 'group')) is None:
            raise AssertionError('Alice group ID was not available out of band')
        self.open_group_form(join=True, continuation=self.fill_join_group)

    def fill_join_group(self) -> None:
        """Enter Friends identity and select Alice as a member."""
        tx = self.window.transmitter._conversation_page
        dialog = tx.active_group_dialog
        QTest.keyClicks(dialog._name, 'Friends')
        QTest.keyClicks(dialog._group_id, self.required_record(User.Alice, 'group')['id'])
        address = self.required_record(User.Alice, 'address')['address']
        self.select_member(address, self.submit_group)

    def group_ready(self) -> bool:
        """Check Friends identity, membership, and profile on both views."""
        tx = self.window.transmitter._conversation_page
        record = read_record(self.file(User.Alice, 'group'))
        groups = [group for group in tx.groups_by_id.values()
                  if group.name == 'Friends' and (record is None or group.group_id == record['id'])]
        if len(groups) != 1:
            return False
        group = groups[0]
        peer = self.required_record(User.Bob if self.side == User.Alice else User.Alice, 'address')['address']
        if group.member_addresses != (peer,) or tx.selected_address != tx.group_selector(group.group_id):
            return False
        main = next(profile for profile in tx.backend.list_profiles() if profile.active)
        state = self.window.receiver._conversation_page._conversation_state
        matches = [entry for entry in state.conversations_by_uid.values()
                   if entry.kind == 'group' and entry.identifier == group.group_id
                   and entry.name == group.name and entry.profile_pub_key == main.profile_pub_key
                   and '1 member(s)' in entry.detail]
        return len(matches) == 1 and self.window.relay._profile_tabs.profile_index(self.own_address) >= 0

    def check_group(self) -> None:
        """Wait for the Friends group to appear locally."""
        self.wait('group visible in Transmitter and Receiver', self.group_ready,
                  self.finish_command)

    def check_group_absent(self) -> None:
        """Require the selected group and its marked traffic to stay absent for a nonmember."""
        group_id = self.target_group_id()
        tx       = self.window.transmitter._conversation_page
        state    = self.window.receiver._conversation_page._conversation_state
        if (group_id in tx.groups_by_id
                or any(entry.kind == 'group' and entry.identifier == group_id
                       for entry in state.conversations_by_uid.values())
                or any(message.content == self.expected_text for messages
                       in state.live_messages_by_uid.values() for message in messages)):
            raise AssertionError('A nonmember received the group or its marked traffic')
        self.finish_command()

    def group_message_visible(self) -> bool:
        """Require one correctly directed copy in Friends only."""
        state = self.window.receiver._conversation_page._conversation_state
        uid = self.group_uid()
        expected_from_user = self.expected_direction == MsgDir.Outgoing
        matches = [message for message in state.live_messages_by_uid.get(uid, [])
                   if message.content == self.expected_text and not message.system
                   and message.is_from_user == expected_from_user]
        for other_uid, messages in state.live_messages_by_uid.items():
            if other_uid != uid and any(message.content == self.expected_text for message in messages):
                raise AssertionError('Receiver showed the Friends message in another conversation')
        return len(matches) == 1

    def select_group_with_completion(self) -> None:
        """Choose the Friends suggestion by its displayed group ID and submit it."""
        tx       = self.window.transmitter._conversation_page
        group_id = self.target_group_id()
        selected = tx.selected_address
        selector = tx.group_selector(group_id)

        QApplication.setActiveWindow(self.window)
        tx.message_input.setFocus()
        QTest.keyClicks(tx.message_input, '/msg Friends')
        popup = tx.message_completer.popup()
        if popup is None or not popup.isVisible():
            raise AssertionError('The composer did not offer a Friends completion')
        label = popup.model().index(0, 0).data(Qt.ItemDataRole.DisplayRole)
        if popup.model().rowCount() != 1 or label != f'/msg Friends (group {group_id}) ':
            raise AssertionError(f'The Friends completion did not identify the group: {label!r}')
        QTest.keyClick(popup, Qt.Key.Key_Return)
        if tx.message_input.toPlainText() != f'/msg {selector} ' or tx.selected_address != selected:
            raise AssertionError('Accepting the suggestion did not retain the Friends identity for review')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.wait('the completed command selects Friends on both endpoints', self.group_selected, self.finish_command)

    def send_group_message(self) -> None:
        """Queue a Friends message, optionally pasting exact text and counting multicast packets."""
        tx       = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Alice, 'group')['id']
        if tx.selected_address != tx.group_selector(group_id) or not tx.send_button.isEnabled():
            raise AssertionError('Group is not selected for sending')
        previous_packets: dict[str, set[int]] = {}
        if self.expected_count:
            for recipient in tx.groups_by_id[group_id].member_addresses:
                previous_packets[recipient] = self.group_outgoing_packet_ids(recipient)
        if self.expected_method == 'paste':
            if tx.message_input.toPlainText():
                raise AssertionError('Pasting a group message requires an empty composer')
            QApplication.clipboard().setText(self.expected_text)
            QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
            if tx.message_input.toPlainText() != self.expected_text:
                raise AssertionError('Pasting changed the exact group message')
        else:
            QTest.keyClicks(tx.message_input, self.expected_text)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_message_send(self.password_old)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError(f'Group message was not queued: {tx._status.text()}')
        self.expected_direction = MsgDir.Outgoing

        def delivered() -> bool:
            """Require the outgoing row and any requested packet increase for every recipient."""
            if not self.group_message_visible():
                return False
            for address, previous in previous_packets.items():
                if len(self.group_outgoing_packet_ids(address) - previous) < self.expected_count:
                    return False
            return True

        self.wait('outgoing group copy and requested multicast packets in Receiver', delivered, self.finish_command)

    def check_group_message(self) -> None:
        """Wait for the incoming Friends message copy."""
        self.wait('incoming group copy in Receiver', self.group_message_visible,
                  self.finish_command)

    def create_control_group(self) -> None:
        """Open the Side Room creation form."""
        self.open_group_form(join=False, continuation=self.fill_control_group)

    def fill_control_group(self) -> None:
        """Name Side Room and select its requested first member, defaulting to Charlie."""
        dialog = self.window.transmitter._conversation_page.active_group_dialog
        QTest.keyClicks(dialog._name, 'Side Room')
        address = self.required_record(self.expected_target or User.Charlie, 'address')['address']
        self.select_member(address, self.submit_control_group)

    def submit_control_group(self) -> None:
        """Create Side Room and wait for both local views."""
        tx = self.window.transmitter._conversation_page
        if not tx.active_group_dialog.can_submit:
            raise AssertionError('Side Room form was invalid')
        self.submit_group_form()
        self.wait('Side Room created on both endpoints', self.control_group_ready,
                  self.publish_control_group)

    def publish_control_group(self) -> None:
        """Publish Side Room’s ID for Charlie to join."""
        group = next(group for group in self.window.transmitter._conversation_page.groups_by_id.values()
                     if group.name == 'Side Room')
        publish(self.file(User.Bob, 'control_group'), {'id': group.group_id, 'name': group.name})
        self.finish_command()

    def join_control_group(self) -> None:
        """Open Side Room using Bob’s published group ID."""
        if read_record(self.file(User.Bob, 'control_group')) is None:
            raise AssertionError('Side Room ID was not available out of band')
        self.open_group_form(join=True, continuation=self.fill_join_control_group)

    def fill_join_control_group(self) -> None:
        """Enter Side Room identity and select Bob as a member."""
        tx = self.window.transmitter._conversation_page
        dialog = tx.active_group_dialog
        QTest.keyClicks(dialog._name, 'Side Room')
        QTest.keyClicks(dialog._group_id, self.required_record(User.Bob, 'control_group')['id'])
        address = self.required_record(User.Bob, 'address')['address']
        self.select_member(address, self.submit_join_control_group)

    def submit_join_control_group(self) -> None:
        """Join Side Room and wait for both local views."""
        tx = self.window.transmitter._conversation_page
        if not tx.active_group_dialog.can_submit:
            raise AssertionError('Side Room join form was invalid')
        self.submit_group_form()
        self.wait('Side Room joined on both endpoints', self.control_group_ready,
                  self.finish_command)

    def control_group_ready(self) -> bool:
        """Check Side Room identity and membership on both views."""
        tx = self.window.transmitter._conversation_page
        record = read_record(self.file(User.Bob, 'control_group'))
        groups = [group for group in tx.groups_by_id.values()
                  if group.name == 'Side Room' and (record is None or group.group_id == record['id'])]
        if len(groups) != 1:
            return False
        group = groups[0]
        side  = self.expected_target or (User.Charlie if self.side == User.Bob else User.Bob)
        peer  = self.required_record(side, 'address')['address']
        state = self.window.receiver._conversation_page._conversation_state
        return (group.member_addresses == (peer,)
                and tx.selected_address == tx.group_selector(group.group_id)
                and any(entry.kind == 'group' and entry.identifier == group.group_id
                        and entry.name == group.name and '1 member(s)' in entry.detail
                        for entry in state.conversations_by_uid.values()))

    def control_group_message_visible(self) -> bool:
        """Require one correctly directed copy in Side Room only."""
        state = self.window.receiver._conversation_page._conversation_state
        uid = self.control_group_uid()
        matches = [message for message in state.live_messages_by_uid.get(uid, [])
                   if message.content == self.expected_text and not message.system
                   and message.is_from_user == (self.expected_direction == MsgDir.Outgoing)]
        wrong = any(message.content == self.expected_text for other_uid, messages
                    in state.live_messages_by_uid.items() if other_uid != uid
                    for message in messages)
        return len(matches) == 1 and not wrong

    def send_control_group_message(self) -> None:
        """Queue a Side Room message and check its outgoing copy."""
        tx = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Bob, 'control_group')['id']
        if tx.selected_address != tx.group_selector(group_id) or not tx.send_button.isEnabled():
            raise AssertionError('Side Room was not selected')
        QTest.keyClicks(tx.message_input, self.expected_text)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_message_send(self.password_old)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('Side Room message was not queued')
        self.expected_direction = MsgDir.Outgoing
        self.wait('outgoing Side Room copy in Receiver', self.control_group_message_visible,
                  self.finish_command)

    def check_control_group_message(self) -> None:
        """Wait for the incoming Side Room message copy."""
        self.wait('incoming Side Room copy in Receiver', self.control_group_message_visible,
                  self.finish_command)
