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

import time

from collections.abc import Sequence
from pathlib import Path

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QContextMenuEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialogButtonBox, QListWidget, QMenu, QPushButton

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.entities.profile import Profile, ProfileReplica
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverProfileListDelegate
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX
from tests.end_to_end.common.e2e_settings import GUI_RENDER_TIMEOUT_SECONDS
from tests.end_to_end.common.search_steps import SearchSteps
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.statics import User


def navigation_list_matches(
        view     : QListWidget,
        expected : list[str],
        pinned   : set[str],
        pin_role : int,
        ) -> bool:
    """Require complete row identities and the delegate's actual pinned-section markers."""
    identities = [str(view.item(index).data(Qt.ItemDataRole.UserRole)) for index in range(view.count())]
    if identities != expected:
        return False
    for index, identity in enumerate(identities):
        if view.item(index).data(pin_role) is not (identity in pinned):
            return False
    return True


# noinspection PyProtectedMember
class PinningSteps(SearchSteps):
    """Pin and drag navigation rows and check Source and authenticated Receiver state."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        """Keep the requested normal order while a native drop is replicated asynchronously."""
        super().__init__(side, shared, deadline)
        self.expected_normal_order: list[str] = []

    def create_navigation_profile(self) -> None:
        """Create a named profile through + and record its original key before any order changes."""
        tx      = self.window.transmitter._conversation_page
        popover = self.open_create_profile()
        QTest.keyClicks(popover.name_input, self.expected_text)
        QTest.mouseClick(popover.ok_button, Qt.MouseButton.LeftButton)

        def created() -> None:
            """Publish the new profile identity after all local endpoints know it."""
            profiles = tx.backend.list_profiles()
            matches  = [profile for profile in profiles if profile.name == self.expected_text]
            if len(matches) != 1:
                raise AssertionError('The ordering profile did not have a unique ID')
            publish(self.file(self.side, f'ordering_{self.expected_text}'),
                    {'key': matches[0].profile_pub_key, 'address': matches[0].onion_address})
            if self.expected_text == 'Work':
                self.work_profile_id      = matches[0].profile_pub_key
                self.work_profile_address = matches[0].onion_address
            self.finish_command()

        self.wait('ordering profile on Transmitter, Receiver, and Relay',
                  lambda: self.profile_visible_everywhere(self.expected_text), created)

    def navigation_keys(self) -> dict[str, str]:
        """Resolve fixture identities independently of their current positions and pin markers."""
        tx = self.window.transmitter._conversation_page
        if self.expected_setting == 'profiles':
            profiles = tx.backend.list_profiles()
            address  = self.required_record(self.side, 'address')['address']

            keys = {'work': self.required_record(self.side, 'ordering_Work')['key'],
                    'personal': self.required_record(self.side, 'ordering_Personal')['key']}
            for profile in profiles:
                if profile.onion_address == address:
                    keys['main'] = profile.profile_pub_key
            migrated = read_record(self.file(self.side, 'migration_address'))
            if migrated is not None:
                keys['migrated'] = migrated['profile_id']
            archive = read_record(self.file(self.side, 'ordering_Archive'))
            if archive is not None:
                keys['archive'] = archive['key']
            return keys
        if self.expected_setting == 'conversations':
            if self.expected_profile in ('main', 'work'):
                contacts: dict[str, str] = {}
                for peer in (User.Bob, User.Charlie, User.Chuck, User.David):
                    record = read_record(self.file(peer, 'address'))
                    if record is not None:
                        contacts[peer] = record['address']
                for side, kind, label in ((User.Alice, 'group', 'friends'), (User.Bob, 'control_group', 'control')):
                    record = read_record(self.file(side, kind))
                    if record is not None:
                        contacts[label] = GROUP_SELECTOR_PREFIX + record['id']
                return contacts
            peer = User.Bob if self.side == User.Alice else User.Alice
            keys = {'peer': self.required_record(peer, 'address')['address'],
                    'friends': GROUP_SELECTOR_PREFIX + self.required_record(User.Alice, 'group')['id']}
            for side in (User.Charlie, User.Chuck, User.David):
                record = read_record(self.file(side, 'address'))
                if record is not None:
                    keys[side] = record['address']
            work = read_record(self.file(User.Bob, 'ordering_Work'))
            if work is not None:
                keys['bob_work'] = work['address']
            control = read_record(self.file(User.Bob, 'control_group'))
            if control is not None:
                keys['control'] = GROUP_SELECTOR_PREFIX + control['id']
            return keys
        raise AssertionError('Unknown navigation order fixture')

    def select_navigation_contact(self) -> None:
        """Select a full profile/peer identity and check its stable or migrated Receiver UID."""
        if (self.expected_profile not in ('main', 'work', 'old', 'migrated')
                or self.expected_method not in ('', 'work', 'migrated')):
            raise AssertionError('Navigation selection requires an explicit profile fixture')
        own_record = 'address'
        if self.expected_profile == 'work':
            own_record = 'ordering_Work'
        elif self.expected_profile == 'migrated':
            own_record = 'migration_address'

        peer_record = 'ordering_Work' if self.expected_method == 'work' else 'address'
        if self.expected_method == 'migrated':
            peer_record = 'migration_address'
        peer = (User.Bob if self.side == User.Alice else User.Alice) if self.expected_target == 'peer' else self.expected_target

        self.own_address  = self.required_record(self.side, own_record)['address']
        self.peer_address = self.required_record(peer, peer_record)['address']
        self.other        = peer

        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        profiles   = tx.backend.list_profiles()
        profile_id = next(profile.profile_pub_key for profile in profiles if profile.onion_address == self.own_address)

        self.click_profile_to_sync_receiver(profile_id)
        view  = tx.contacts_widget
        items = [view.item(index) for index in range(view.count())
                 if view.item(index).data(Qt.ItemDataRole.UserRole) == self.peer_address]
        if len(items) != 1:
            raise AssertionError('Requested profile did not show a unique full peer address')
        view.scrollToItem(items[0])
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(items[0]).center())

        def selected() -> bool:
            """Require both profile selections and this profile's unique contact UID."""
            tx_profiles = tx.backend.list_profiles()
            rx_profiles = rx._backend.list_profiles()
            state       = rx._conversation_state
            matches     = [uid for uid, row in state.conversations_by_uid.items()
                           if row.kind == 'contact' and row.profile_pub_key == profile_id
                           and row.identifier == self.peer_address]
            return (any(profile.active and profile.profile_pub_key == profile_id for profile in tx_profiles)
                    and any(profile.active and profile.profile_pub_key == profile_id for profile in rx_profiles)
                    and len(matches) == 1 and state.active_uid == matches[0]
                    and tx.selected_address == self.peer_address and tx.send_button.isEnabled())

        def confirmed() -> None:
            """Keep existing identities stable and require a new owning identity after migration."""
            record = {'profile': profile_id, 'peer': self.peer_address, 'uid': str(rx._conversation_state.active_uid)}
            path   = self.file(self.side, f'navigation_{self.expected_profile}_{self.expected_target}_{peer_record}')
            before = read_record(path)
            if before is not None and before != record:
                raise AssertionError('Navigation changed an original profile/contact identity or Receiver UID')
            other_profile = 'work' if self.expected_profile == 'main' else 'main'
            other = read_record(self.file(self.side,
                                          f'navigation_{other_profile}_{self.expected_target}_{peer_record}'))
            if (self.expected_profile in ('main', 'work')
                    and other is not None and other['uid'] == record['uid']):
                raise AssertionError('Overlapping contacts in separate profiles shared a Receiver UID')
            # Work contacts added after migration have no original source conversation.
            if self.expected_profile == 'migrated' and peer_record == 'address':
                original = read_record(self.file(self.side, f'navigation_old_{self.expected_target}_{peer_record}'))
                if original is None or original['profile'] == profile_id or original['uid'] == record['uid']:
                    raise AssertionError('Migration did not replace the original profile-scoped Receiver identity')
            publish(path, record)
            self.finish_command()

        self.wait('requested profile and full peer identity selected on both endpoints', selected, confirmed)

    def rename_navigation_profile(self) -> None:
        """Rename a profile through its settings and retain every original identity and order position."""
        tx = self.window.transmitter._conversation_page
        profile_id = self.navigation_keys()[self.expected_target]
        profile = next(row for row in tx.backend.list_profiles() if row.profile_pub_key == profile_id)
        positions = self.navigation_positions()
        menu = self.open_profile_menu(profile_id)
        action = next(action for action in menu.actions() if action.text() == 'Profile Settings')
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
        dialog = tx._profile_settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Profile settings did not open for the requested original identity')
        dialog.profile_name.selectAll()
        QTest.keyClicks(dialog.profile_name, self.expected_value)
        buttons = dialog.findChild(QDialogButtonBox)
        if buttons is None:
            raise AssertionError('Profile settings had no Save button box')
        QTest.mouseClick(buttons.button(QDialogButtonBox.StandardButton.Save), Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_profile_settings:
            self.authenticate_history_action()

        def renamed() -> None:
            """Require the renamed profile to keep its original account and both stored positions."""
            current = next(row for row in tx.backend.list_profiles() if row.profile_pub_key == profile_id)
            if current.onion_address != profile.onion_address or self.navigation_positions() != positions:
                raise AssertionError('Renaming a profile changed an address, normal order, or pinned position')
            self.finish_command()

        self.wait('renamed profile visible on all programs',
                  lambda: self.profile_visible_everywhere(self.expected_value), renamed)

    def delete_navigation_profile(self) -> None:
        """Cancel or confirm an empty profile's deletion through its actual menu."""
        tx = self.window.transmitter._conversation_page
        profile_id = self.navigation_keys()[self.expected_target]
        profile = next(row for row in tx.backend.list_profiles() if row.profile_pub_key == profile_id)
        positions = self.navigation_positions()
        menu = self.open_profile_menu(profile_id)
        buttons = [button for button in menu.findChildren(QPushButton) if button.text() == 'Delete Profile']
        if len(buttons) != 1:
            raise AssertionError('Profile menu had no unique Delete Profile button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        popover = tx._delete_profile_popover
        if popover is None or popover.delete_button is None:
            raise AssertionError('The selected ordering profile was not empty')
        if self.expected_method == 'cancel':
            QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
            if self.navigation_positions() != positions:
                raise AssertionError('Canceling deletion changed profile identities or saved positions')
            self.finish_command()
            return
        QTest.mouseClick(popover.delete_button, Qt.MouseButton.LeftButton)

        auth = tx._action_authentication_popover
        if auth is not None and auth.isVisible():
            QTest.keyClicks(auth.password_input, self.password_old)
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

        def removed() -> bool:
            """Check that the item is gone from both stores and all three navigation views."""
            rx    = self.window.receiver._conversation_page
            relay = self.window.relay
            return (all(row.profile_pub_key != profile_id for row in tx.backend.list_profiles())
                    and all(row.profile_pub_key != profile_id for row in rx._backend.list_profiles())
                    and all(row.address != profile.onion_address for row in relay._backend.profiles)
                    and relay._profile_tabs.profile_index(profile.onion_address) < 0
                    and all(tx._profiles.item(index).data(Qt.ItemDataRole.UserRole) != profile_id
                            for index in range(tx._profiles.count()))
                    and all(rx._profiles.item(index).data(Qt.ItemDataRole.UserRole) != profile_id
                            for index in range(rx._profiles.count())))

        self.wait('deleted ordering profile absent on all programs', removed, self.finish_command)

    def navigation_order_matches(self, pinned: list[str]) -> bool:
        """Check independent normal/pinned positions and exact lists on both programs."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        keys          = self.navigation_keys()
        expected      = [keys[name] for name in self.expected_order]
        expected_pins = {keys[name]: index + 1 for index, name in enumerate(pinned)}
        if self.expected_setting == 'conversations' and self.expected_profile in ('main', 'work', 'old', 'migrated'):
            record = 'address'
            if self.expected_profile == 'work':
                record = 'ordering_Work'
            elif self.expected_profile == 'migrated':
                record = 'migration_address'

            address = self.required_record(self.side, record)['address']

            scoped_profiles = tx.backend.list_profiles()
            own = next(profile for profile in scoped_profiles if profile.onion_address == address)

            rx_scoped_profiles = rx._backend.list_profiles()
            if not own.active or not any(profile.active and profile.profile_pub_key == own.profile_pub_key
                                         for profile in rx_scoped_profiles):
                return False
        if self.expected_setting == 'profiles':
            normal = [keys[name] for name in self.expected_normal_order or ('main', 'work', 'personal')]
            tx_profiles = list(tx.backend.onion_service.profiles)
            rx_profiles = list(rx._backend.profiles)
            profile_stores: tuple[Sequence[Profile | ProfileReplica], ...] = (tx_profiles, rx_profiles)
            for profiles in profile_stores:
                ordered_profiles = sorted(profiles, key=lambda profile: profile.order_no)
                if [profile.profile_pub_key.public_bytes_raw.hex() for profile in ordered_profiles] != normal:
                    if self.expected_normal_order:
                        return False
                    raise AssertionError('Pinning changed the saved order of unpinned profiles')
                for profile in profiles:
                    key = profile.profile_pub_key.public_bytes_raw.hex()
                    if profile.order_no_pinned != expected_pins.get(key, 0):
                        return False
            tx_profile_rows = tx.backend.list_profiles()
            rx_profile_rows = rx._backend.list_profiles()
            if ([profile.profile_pub_key for profile in tx_profile_rows] != expected
                    or [profile.profile_pub_key for profile in rx_profile_rows] != expected):
                return False
            return (navigation_list_matches(tx._profiles, expected, set(expected_pins), RecipientListDelegate.PINNED_ROLE)
                    and navigation_list_matches(rx._profiles, expected, set(expected_pins),
                                                ReceiverProfileListDelegate.PINNED_ROLE))

        contacts = tx.backend.list_contacts()
        groups = tx.backend.list_groups()
        tx_conversations: dict[str, ContactDisplay | GroupDisplay] = {}
        for contact in contacts:
            tx_conversations[contact.address] = contact
        for group in groups:
            tx_conversations[GROUP_SELECTOR_PREFIX + group.group_id] = group
        rx_rows = rx._backend.list_conversations()
        rx_conversations: dict[str, ConversationDisplay] = {}
        for conversation in rx_rows:
            selector = (GROUP_SELECTOR_PREFIX + conversation.identifier if conversation.kind == 'group'
                        else conversation.identifier)
            rx_conversations[selector] = conversation
        if set(tx_conversations) != set(expected) or set(rx_conversations) != set(expected):
            return False
        normal_names = self.expected_normal_order or ('peer', User.Charlie, 'friends')
        normal       = [keys[name] for name in normal_names]
        for conversations in (tx_conversations, rx_conversations):
            ordered_selectors = sorted(conversations, key=lambda conversation_key: conversations[conversation_key].order_no)
            if ordered_selectors != normal:
                if self.expected_normal_order:
                    return False
                raise AssertionError('Pinning changed the saved order of contacts and groups')
            for selector, row in conversations.items():
                if row.order_no_pinned != expected_pins.get(selector, 0):
                    return False
        expected_rx = [rx_conversations[selector].uid for selector in expected]
        pinned_rx   = {rx_conversations[selector].uid for selector in expected_pins}
        if [conversation.uid for conversation in rx_rows] != expected_rx:
            return False
        return (navigation_list_matches(tx.contacts_widget, expected, set(expected_pins), RecipientListDelegate.PINNED_ROLE)
                and navigation_list_matches(rx._conversations, expected_rx, pinned_rx,
                                            ReceiverProfileListDelegate.PINNED_ROLE))

    def check_navigation_order(self, pinned: list[str]) -> None:
        """Wait for the complete expected normal and pinned navigation sections."""
        self.wait('exact replicated navigation order and pinned sections',
                  lambda: self.navigation_order_matches(pinned), self.finish_command)

    def open_navigation_pin_menu(
            self,
            *,
            pinned  : bool,
            enabled : bool = True,
            ) -> QMenu:
        """Open the clicked row's real menu and require the correct inverse pin action."""
        tx    = self.window.transmitter._conversation_page
        view  = tx._profiles if self.expected_setting == 'profiles' else tx.contacts_widget
        key   = self.navigation_keys()[self.expected_target]
        items = [view.item(index) for index in range(view.count())
                 if view.item(index).data(Qt.ItemDataRole.UserRole) == key]
        if len(items) != 1:
            raise AssertionError('Pin menu target had no unique navigation row')
        view.scrollToItem(items[0])
        position = view.visualItemRect(items[0]).center()
        QApplication.sendEvent(view.viewport(), QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                                                  view.viewport().mapToGlobal(position)))
        noun     = 'Profile' if self.expected_setting == 'profiles' else 'Conversation'
        label    = f'{"Unpin" if pinned else "Pin"} {noun}'
        inverse  = f'{"Pin" if pinned else "Unpin"} {noun}'

        children: list[QMenu] = tx.findChildren(QMenu)
        menus = [menu for menu in children if menu.isVisible()
                 and any(action.text() == label for action in menu.actions())]
        if len(menus) != 1:
            raise AssertionError(f'Navigation row did not offer {label}')
        actions = [action for action in menus[0].actions() if action.text() == label]
        if (len(actions) != 1 or actions[0].isEnabled() != enabled
                or any(action.text() == inverse for action in menus[0].actions())):
            raise AssertionError('Pin menu offered the wrong transition or enabled state')
        return menus[0]

    def check_masked_navigation_pin(self, pinned: list[str]) -> None:
        """Settle the clicked conversation's legitimate selection before testing its disabled action."""
        if self.expected_setting == 'profiles':
            self.click_masked_navigation_pin(pinned)
            return
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        selector = self.navigation_keys()[self.expected_target]
        view     = tx.contacts_widget
        items    = [view.item(index) for index in range(view.count())
                    if view.item(index).data(Qt.ItemDataRole.UserRole) == selector]
        if len(items) != 1:
            raise AssertionError('The masked pin target did not have a unique navigation row')
        lock = tx.backend.traffic_masking_target_uid
        view.scrollToItem(items[0])
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(items[0]).center())

        def selected() -> bool:
            """Require the clicked contact/group on Receiver without changing the masking target."""
            if tx.backend.traffic_masking_target_uid != lock:
                raise AssertionError('Selecting a masked pin row changed the original masking target')
            row = rx._conversation_state.conversations_by_uid.get(rx._conversation_state.active_uid)
            if row is None:
                return False
            rx_selector = GROUP_SELECTOR_PREFIX + row.identifier if row.kind == 'group' else row.identifier
            return bool(tx.selected_address == selector and rx_selector == selector)

        self.wait('masked pin row selected on both endpoints', selected, lambda: self.click_masked_navigation_pin(pinned))

    def click_masked_navigation_pin(self, pinned: list[str]) -> None:
        """Click the disabled pin transition and preserve both orders, identities, lock, and draft."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if not tx.traffic_masking_enabled() or not rx._backend.settings.traffic_masking:
            raise AssertionError('Restricted pin checks require actual masking on both endpoints')

        positions = self.navigation_positions()
        profile   = next(row.profile_pub_key for row in tx.backend.list_profiles() if row.active)
        address   = tx.selected_address
        uid       = rx._conversation_state.active_uid
        lock      = tx.backend.traffic_masking_target_uid
        draft     = tx.message_input.toPlainText()
        if lock is None:
            raise AssertionError('The masked pin check could not find the masking target lock')
        is_pinned = self.expected_target in pinned
        menu      = self.open_navigation_pin_menu(pinned=is_pinned, enabled=False)
        noun      = 'Profile' if self.expected_setting == 'profiles' else 'Conversation'
        label     = f'{"Unpin" if is_pinned else "Pin"} {noun}'
        action    = next(action for action in menu.actions() if action.text() == label)

        triggered = QSignalSpy(action.triggered)
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
        QTest.keyClick(menu, Qt.Key.Key_Escape)

        def confirmed() -> None:
            """Require the disabled input to have no effect after queued Qt events run."""
            active_tx = next(row.profile_pub_key for row in tx.backend.list_profiles() if row.active)
            active_rx = next(row.profile_pub_key for row in rx._backend.list_profiles() if row.active)
            if triggered.count() or self.navigation_positions() != positions or not self.navigation_order_matches(pinned):
                raise AssertionError('Clicking the disabled pin control changed saved order or navigation rows')
            if (active_tx != profile or active_rx != profile or tx.selected_address != address
                    or rx._conversation_state.active_uid != uid or tx.message_input.toPlainText() != draft
                    or tx.backend.traffic_masking_target_uid != lock or not tx.traffic_masking_enabled()
                    or not rx._backend.settings.traffic_masking):
                raise AssertionError('Disabled pin input changed the selected identity, masking lock, or draft')
            self.finish_command()

        self.later(confirmed)

    def pin_navigation_row(self, pinned: list[str]) -> None:
        """Select a conversation when needed, then pin/unpin through the actual context menu."""
        if self.expected_setting == 'profiles':
            self.submit_navigation_pin(pinned)
            return
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        selector = self.navigation_keys()[self.expected_target]
        view     = tx.contacts_widget
        items    = [view.item(index) for index in range(view.count())
                    if view.item(index).data(Qt.ItemDataRole.UserRole) == selector]
        if len(items) != 1:
            raise AssertionError('Pin target conversation was missing')
        view.scrollToItem(items[0])
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(items[0]).center())

        def selected() -> bool:
            """Require the clicked contact/group on Receiver before changing its row position."""
            conversation = rx._conversation_state.conversations_by_uid.get(rx._conversation_state.active_uid)
            if conversation is None:
                return False
            rx_selector = (GROUP_SELECTOR_PREFIX + conversation.identifier if conversation.kind == 'group'
                           else conversation.identifier)
            return bool(tx.selected_address == selector and rx_selector == selector)

        self.wait('pin target selected on both endpoints', selected, lambda: self.submit_navigation_pin(pinned))

    def submit_navigation_pin(self, pinned: list[str]) -> None:
        """Click the pin transition and preserve the selected identities and exact composer draft."""
        tx   = self.window.transmitter._conversation_page
        rx   = self.window.receiver._conversation_page
        menu = self.open_navigation_pin_menu(pinned=not self.expected_enabled)

        selected_profile = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        selected_address = tx.selected_address
        selected_uid     = rx._conversation_state.active_uid

        draft = tx.message_input.toPlainText()

        noun   = 'Profile' if self.expected_setting == 'profiles' else 'Conversation'
        label  = f'{"Pin" if self.expected_enabled else "Unpin"} {noun}'
        action = next(action for action in menu.actions() if action.text() == label)
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())

        def confirmed() -> None:
            """Require the replicated outcome and opposite menu action without changing selection."""
            active_tx = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
            active_rx = next(profile.profile_pub_key for profile in rx._backend.list_profiles() if profile.active)
            if (active_tx != selected_profile or active_rx != selected_profile or tx.selected_address != selected_address
                    or rx._conversation_state.active_uid != selected_uid or tx.message_input.toPlainText() != draft):
                raise AssertionError('Pinning changed a selected identity, conversation, or exact unsent draft')
            opposite = self.open_navigation_pin_menu(pinned=self.expected_enabled)
            QTest.keyClick(opposite, Qt.Key.Key_Escape)
            self.finish_command()

        self.wait('pin transition reflected in both stores and navigation lists',
                  lambda: self.navigation_order_matches(pinned), confirmed)

    def navigation_positions(self) -> dict[str, tuple[int, int]]:
        """Read saved Source positions for pinned and unpinned items independently of the drag preview."""
        tx = self.window.transmitter._conversation_page
        if self.expected_setting == 'profiles':
            profiles = tx.backend.onion_service.profiles
            return {profile.profile_pub_key.public_bytes_raw.hex(): (int(profile.order_no), int(profile.order_no_pinned))
                    for profile in profiles}
        contacts  = tx.backend.list_contacts()
        groups    = tx.backend.list_groups()
        positions = {contact.address: (int(contact.order_no), int(contact.order_no_pinned)) for contact in contacts}
        for group in groups:
            positions[GROUP_SELECTOR_PREFIX + group.group_id] = (int(group.order_no), int(group.order_no_pinned))
        return positions

    def drag_navigation_row(
            self,
            pinned  : list[str],
            *,
            blocked : bool = False,
            ) -> None:
        """Select the real source row and wait for its authenticated identity before dragging."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        selector = self.navigation_keys()[self.expected_target]
        view     = tx._profiles if self.expected_setting == 'profiles' else tx.contacts_widget
        items    = [view.item(index) for index in range(view.count())
                    if view.item(index).data(Qt.ItemDataRole.UserRole) == selector]
        if len(items) != 1:
            raise AssertionError('Drag source had no unique navigation row')
        view.scrollToItem(items[0])
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(items[0]).center())

        def selected() -> bool:
            """Wait for the source profile or conversation on both programs."""
            if self.expected_setting == 'profiles':
                tx_profiles = tx.backend.list_profiles()
                rx_profiles = rx._backend.list_profiles()
                return (any(profile.active and profile.profile_pub_key == selector for profile in tx_profiles)
                        and any(profile.active and profile.profile_pub_key == selector for profile in rx_profiles))
            conversation = rx._conversation_state.conversations_by_uid.get(rx._conversation_state.active_uid)
            if conversation is None:
                return False
            rx_selector = (GROUP_SELECTOR_PREFIX + conversation.identifier if conversation.kind == 'group'
                           else conversation.identifier)
            return bool(tx.selected_address == selector and rx_selector == selector)

        self.wait('drag source selected on both endpoints', selected,
                  lambda: self.drag_selected_navigation_row(pinned, blocked=blocked))

    def drag_selected_navigation_row(
            self,
            pinned  : list[str],
            *,
            blocked : bool = False,
            ) -> None:
        """Drive Qt's native drag loop and require one drop request with the original identity."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        keys = self.navigation_keys()
        selector = keys[self.expected_target]
        neighbor = keys[self.expected_method]
        view = tx._profiles if self.expected_setting == 'profiles' else tx.contacts_widget
        receiver_view = rx._profiles if self.expected_setting == 'profiles' else rx._conversations
        items = {str(view.item(index).data(Qt.ItemDataRole.UserRole)): view.item(index) for index in range(view.count())}
        source = items[selector]
        destination = items[neighbor]
        if source.data(RecipientListDelegate.PINNED_ROLE) != destination.data(RecipientListDelegate.PINNED_ROLE):
            raise AssertionError('Drag fixture crossed a pinned-section boundary')
        view.scrollToItem(source)
        source_point    = view.visualItemRect(source).center()
        target_point    = view.visualItemRect(destination).center()
        before_neighbor = view.row(source) > view.row(destination)
        target_point += QPoint(0, -2 if before_neighbor else 2)
        if not view.viewport().rect().contains(source_point) or not view.viewport().rect().contains(target_point):
            raise AssertionError('Drag source or destination was outside the viewport')
        top    = view.window()
        window = top.windowHandle()
        if window is None:
            raise AssertionError('Native drag had no application window')

        positions      = self.navigation_positions()
        receiver_order = [str(receiver_view.item(index).data(Qt.ItemDataRole.UserRole))
                          for index in range(receiver_view.count())]
        selected_profile = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        selected_address = tx.selected_address
        selected_uid     = rx._conversation_state.active_uid

        draft = tx.message_input.toPlainText()
        moved = QSignalSpy(view.conversation_moved)
        lock  = tx.backend.traffic_masking_target_uid
        if blocked and (not tx.traffic_masking_enabled() or not rx._backend.settings.traffic_masking or lock is None):
            raise AssertionError('The drop rejection test requires active masking and a locked target')
        expected_preview = [keys[name] for name in self.expected_order]
        if blocked:
            expected_preview.pop(view.row(source))
            expected_preview.insert(view.row(destination), selector)

        def release() -> None:
            """Release the held mouse button at the previewed destination through the native window."""
            QTest.mouseRelease(window, Qt.MouseButton.LeftButton, pos=view.viewport().mapTo(top, target_point))

        def check_preview(deadline: float) -> None:
            """Verify the order after Qt delivers the native move to the list."""
            if view._dragged_item is not source:
                raise AssertionError('The native drag ended before the preview was checked')
            receiver_now = [str(receiver_view.item(index).data(Qt.ItemDataRole.UserRole))
                            for index in range(receiver_view.count())]
            if moved.count() or self.navigation_positions() != positions or receiver_now != receiver_order:
                raise AssertionError('Drag preview committed an order before the mouse button was released')

            preview = [str(view.item(index).data(Qt.ItemDataRole.UserRole)) for index in range(view.count())]
            if view._drag_preview.isVisible() and preview == expected_preview:
                self.later(release)
                return
            if time.monotonic() >= deadline:
                names = {key: name for name, key in keys.items()}
                raise AssertionError(f'Native drag preview did not reach the expected gap at {target_point!r}. '
                                     f'Visible: {view._drag_preview.isVisible()}. '
                                     f'Order: {[names[key] for key in preview]} != {[names[key] for key in expected_preview]}')
            self.later(lambda: check_preview(deadline))

        def move_pointer() -> None:
            """Move the pointer after the native drag opens and shifts the rows."""
            nonlocal target_point
            item = view._dragged_item
            if (item is None or item.data(Qt.ItemDataRole.UserRole) != selector
                    or not item.data(RecipientListDelegate.DRAGGING_ROLE) or not view._drag_preview.isVisible()):
                raise AssertionError('Pointer movement did not enter the actual native drag loop')
            # The drag placeholder is taller than the normal row and shifts later neighbors.
            target_point = view.visualItemRect(destination).center() + QPoint(0, -2 if before_neighbor else 2)
            if not view.viewport().rect().contains(target_point):
                raise AssertionError('Native drag destination moved outside the viewport')
            QTest.mouseMove(window, view.viewport().mapTo(top, target_point))
            check_preview(time.monotonic() + GUI_RENDER_TIMEOUT_SECONDS)

        QTest.mouseMove(window, view.viewport().mapTo(top, source_point))
        QTest.mousePress(window, Qt.MouseButton.LeftButton, pos=view.viewport().mapTo(top, source_point))
        if view._drag_position != source_point:
            raise AssertionError(f'Native press missed its source row: {view._drag_position!r} != {source_point!r}')
        self.later(move_pointer)
        QTest.mouseMove(window, view.viewport().mapTo(top, source_point + QPoint(2, 0)))
        threshold = source_point + QPoint(QApplication.startDragDistance() + 2, 0)
        QTest.mouseMove(window, view.viewport().mapTo(top, threshold))
        if self.error is not None:
            return
        if moved.count() != 1 or moved.at(0) != [selector, self.expected_count]:
            commits = [moved.at(index) for index in range(moved.count())]
            raise AssertionError(f'Native drop did not request exactly the original ID and section-relative index: {commits}')
        if (view._dragged_item is not None or view._drag_preview.isVisible()
                or not view._drag_preview.pixmap().isNull()
                or any(view.item(index).data(RecipientListDelegate.DRAGGING_ROLE) for index in range(view.count()))):
            raise AssertionError('Dropping retained a floating row or drag placeholder')

        def confirmed() -> None:
            """Keep the selected identities and draft after the backend accepts or rejects the drop."""
            active_tx = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
            active_rx = next(profile.profile_pub_key for profile in rx._backend.list_profiles() if profile.active)
            if (active_tx != selected_profile or active_rx != selected_profile or tx.selected_address != selected_address
                    or rx._conversation_state.active_uid != selected_uid or tx.message_input.toPlainText() != draft):
                raise AssertionError('Native drop changed the selected source identity, conversation, or draft')
            if blocked:
                if (self.navigation_positions() != positions or tx.backend.traffic_masking_target_uid != lock
                        or not tx.traffic_masking_enabled() or not rx._backend.settings.traffic_masking
                        or tx._status.text() != 'Error: Command is disabled during traffic masking.'):
                    raise AssertionError('The drop changed saved order or the target lock, or showed no refusal')
            self.finish_command()

        self.wait('native drop outcome reflected in Source and Receiver order',
                  lambda: self.navigation_order_matches(pinned), confirmed)
