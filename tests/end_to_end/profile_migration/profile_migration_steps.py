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

import hashlib
import json
import time

from collections.abc import Sequence
from pathlib import Path
from typing import cast, Optional as O

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from src.backend.relay.local_e2e_tor import LocalE2ESession
from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.window_uid import WindowUID
from src.database.db_logs import MessageLog
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.relay.main_window.tabs.contact_requests_tab import ContactRequestCard, ContactRequestDeletePopover
from src.gui.relay.main_window.tabs.groups_tab import GroupsPage
from src.gui.relay.main_window.tabs.migration_responses_tab import MigrationResponseCard
from src.gui.transmitter.complete_migration_popover import CompleteMigrationPopover
from src.gui.transmitter.contact_management.contact_details.change_contact_address_view import ChangeContactAddressView
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE
from src.gui.transmitter.profile_migration_view import ProfileMigrationView
from tests.end_to_end.common.e2e_settings import HTTP_REQUEST_TIMEOUT_SECONDS
from tests.end_to_end.common.forwarding_steps import forwarding_history_snapshot
from tests.end_to_end.common.gui_input import check_action_password, paste_text, reject_overlong_confirmation
from tests.end_to_end.common.statics import User
from tests.end_to_end.group_setup.group_steps import GroupJourney
from tests.end_to_end.common.hybrid_kex_worker import publish


# noinspection PyProtectedMember
class ProfileMigrationJourney(GroupJourney):
    """Use migration controls while retaining the shared contact/group actions."""

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Keep only expectations needed across asynchronous GUI callbacks."""
        super().__init__(side, shared, deadline)
        self.router_port = router_port
        self.migrator = User.Alice
        self.migration_peers: tuple[str, ...] = ()

        self.expected_disclosure = False
        self.group_observation_deadline = 0.0
        self.group_notice_start = 0

    def run_command(self, command: dict[str, str]) -> None:
        """Run migration actions or pass existing contact/group actions through."""
        actions = {
            'check_migration_warning'          : self.check_migration_warning,
            'check_migration_contacts'         : self.check_migration_contacts,
            'request_profile_migration'        : self.request_profile_migration,
            'retry_profile_migration'           : self.retry_profile_migration,
            'select_migration_contact'         : self.select_migration_contact,
            'accept_migration_address'         : self.accept_migration_address,
            'check_migration_request'          : self.check_migration_request,
            'check_migration_response'         : self.check_migration_response,
            'close_migration_card'              : self.close_migration_card,
            'check_migration_cards_closed'     : self.check_migration_cards_closed,
            'complete_profile_migration'       : self.complete_profile_migration,
            'delete_migration_source'          : self.delete_migration_source,
            'probe_address_root'               : self.probe_address_root,
            'check_migration_unseen'           : self.check_migration_unseen,
            'refresh_migration_group'          : self.refresh_migration_group,
            'watch_migration_group_notices'    : self.watch_migration_group_notices,
            'check_migration_group_notices'    : self.check_migration_group_notices,
            'check_migration_group_membership' : self.check_migration_group_membership,
            'capture_migration_history'        : self.capture_migration_history,
            'check_migration_history'          : self.check_migration_history,
            'export_migration_history'         : self.export_migration_history,
            'capture_migration_restart'        : self.capture_migration_restart,
        }
        action = command['action']
        if action not in actions:
            super().run_command(command)
            return

        self.last_command        = command['id']
        self.pending_id          = command['id']
        self.stage               = action
        self.expected_target     = command.get('which', '')
        self.expected_profile    = command.get('profile', 'old')
        self.expected_online     = bool(command.get('online', False))
        self.migrator            = User(command.get('owner', User.Alice))
        self.migration_peers     = tuple(cast(list[str], command.get('peers', [])))
        self.expected_disclosure = bool(command.get('revealed', False))
        self.expected_members    = cast(list[str], command.get('members', []))
        self.expected_order      = cast(list[str], command.get('order', []))
        self.expected_method     = command.get('method', '')
        self.expected_enabled    = bool(command.get('enabled', False))
        self.expected_missing    = command.get('missing', [])

        actions[action]()

    def capture_migration_restart(self) -> None:
        """Record exact profile identities before restarting this migration fixture."""
        profiles   = self.window.transmitter._conversation_page.backend.list_profiles()
        identities = [(profile.profile_pub_key, profile.onion_address, profile.name) for profile in profiles]
        publish(self.file(self.side, 'migration_restart'),
                {'profiles': json.dumps(identities), 'main_profile_id': self.main_profile_id})
        self.finish_command()

    def resume_state(self) -> None:
        """Restore the recorded migration profiles without relaxing the ordinary restart fixture."""
        if not self.file(self.side, 'migration_restart').exists():
            super().resume_state()
            return
        record = self.required_record(self.side, 'migration_restart')
        tx = self.window.transmitter._conversation_page
        profiles = tx.backend.list_profiles()
        identities = [(profile.profile_pub_key, profile.onion_address, profile.name) for profile in profiles]
        if json.dumps(identities) != record['profiles']:
            raise AssertionError('Migration restart changed the exact persisted profile identities or order')
        self.main_profile_id      = record['main_profile_id']
        self.initial_own_address  = self.required_record(self.side, 'address')['address']
        self.initial_peer_address = self.required_record(self.other, 'address')['address']
        self.own_address          = self.initial_own_address
        self.peer_address         = self.initial_peer_address

        original_key = self.required_record(self.side, 'local_key_digest')

        self.initial_key        = original_key['key']
        self.initial_key_digest = original_key['sha256']

        def restored() -> None:
            """Publish readiness after Receiver and Relay also display every original identity."""
            publish(self.file(self.side, 'ready'), {'address': self.own_address})
            self.poll_commands()

        self.wait('exact migration profiles visible after restart',
                  lambda: all(self.profile_visible_everywhere(profile.name) for profile in profiles), restored)

    def migration_history_snapshot(self) -> dict[str, str]:
        """Read the selected contact's real saved packets and original message metadata."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        own  = OnionPublicKeyProfile.from_onion_address(self.own_address)
        peer = OnionPublicKeyContact.from_onion_address(self.peer_address)
        uid  = WindowUID.for_profile_contact(own, peer).raw_bytes.hex()
        if (tx.selected_address != self.peer_address or rx._conversation_state.active_uid != uid
                or not any(profile.active and profile.profile_pub_key == own.public_bytes_raw.hex()
                           for profile in tx.backend.list_profiles())):
            raise AssertionError('Migration history requires the exact selected profile-owned conversation')
        prefix   = own.public_bytes_raw + peer.public_bytes_raw
        snapshot = {'uid': uid, 'prefix': prefix.hex()}
        for name, backend in (('tx', tx.backend), ('rx', rx._backend)):
            packets = [hashlib.sha256(entry[len(prefix):]).hexdigest()
                       for entry in MessageLog(backend.master_key, backend.settings) if entry.startswith(prefix)]
            snapshot[name + '_packets'] = json.dumps(packets)
        histories: dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]] = {
            'tx_saved': tx.backend.load_local_message_history_from(
                MessageLog(tx.backend.master_key, tx.backend.settings), tx.backend.window.message_log_selection, 0),
            'rx_saved': rx._backend.load_message_history(uid),
        }
        for name, history in histories.items():
            rows   = [row for row in history if row.content.startswith('migration-history ')]
            wanted = self.expected_order
            if name == 'tx_saved':
                wanted = [text for text in wanted if text.startswith(f'migration-history {self.side} ')]
            if [row.content for row in rows] != wanted:
                raise AssertionError(f'{name} lost exact migration history content, order, or uniqueness')
            if any(not row.message_id or row.whisper or row.system or row.event for row in rows):
                raise AssertionError('Migration history lost normal-message identities')
            snapshot[name] = forwarding_history_snapshot({'messages': rows})
        return snapshot

    def capture_migration_history(self) -> None:
        """Pin saved packets and immutable message metadata before either migration confirmation."""
        self.wait('all original migration messages saved',
                  lambda: all(any(row.content == text for row in self.persisted_messages())
                              for text in self.expected_order), self.publish_migration_history)

    def publish_migration_history(self) -> None:
        """Publish only test-history snapshots for comparison after identity changes and restarts."""
        snapshot = self.migration_history_snapshot()
        tx       = self.window.transmitter._conversation_page
        rx       = self.window.receiver._conversation_page
        for name, rows in (('tx_live', tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])),
                           ('rx_live', rx._conversation_state.live_messages_by_uid.get(snapshot['uid'], []))):
            messages = [row for row in rows if row.content.startswith('migration-history ')]

            snapshot[name] = forwarding_history_snapshot({'messages': messages})
        publish(self.file(self.side, 'migration_history_' + self.expected_target), snapshot)
        self.finish_command()

    def check_migration_history(self) -> None:
        """Require unchanged saved packets and messages, no retired copies, and exact live/loaded rows."""
        before = self.required_record(self.side, 'migration_history_' + self.expected_target)

        def matches() -> bool:
            """Observe both endpoint caches only after Receiver has applied the identity change."""
            current = self.migration_history_snapshot()
            for key in ('tx_packets', 'rx_packets', 'tx_saved', 'rx_saved'):
                if current[key] != before[key]:
                    raise AssertionError(f'Migration changed original {key} beyond its owning identity')
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page
            if current['prefix'] != before['prefix']:
                prefix = bytes.fromhex(before['prefix'])
                for backend in (tx.backend, rx._backend):
                    if any(entry.startswith(prefix) for entry in MessageLog(backend.master_key, backend.settings)):
                        raise AssertionError('Migration retained duplicate packets under the retired identity')
                # The ordinary loader requires an existing contact. Check the
                # retired identity through stored packet prefixes and caches.
                if (before['uid'] in rx._conversation_state.conversations_by_uid
                        or rx._conversation_state.live_messages_by_uid.get(before['uid'])):
                    raise AssertionError('Migration retained a conversation or live history under the retired UID')
            if self.expected_method == 'live':
                tx_rows = tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
                rx_rows = rx._conversation_state.live_messages_by_uid.get(current['uid'], [])
            elif self.expected_method == 'loaded':
                tx_rows = tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), [])
                rx_rows = rx._conversation_state.rendered_messages
            else:
                raise AssertionError('Migration history requires live or loaded transcript checking')
            suffix = '_live' if self.expected_method == 'live' else '_saved'
            for name, rows in (('tx', tx_rows), ('rx', rx_rows)):
                messages = [row for row in rows if row.content.startswith('migration-history ')]
                if forwarding_history_snapshot({'messages': messages}) != before[name + suffix]:
                    raise AssertionError(f'{self.expected_method} {name} changed original migration message metadata')
            return True

        self.wait('migration history retained under the expected identity', matches, self.finish_command)

    def export_migration_history(self) -> None:
        """Export through authenticated /export and require one ordered copy of each selected marker."""
        export_dir = Path.cwd() / 'exported_logs'
        before     = set(export_dir.glob('*'))
        self.enter_history_command('/export 0')
        self.authenticate_history_action()

        def exported() -> bool:
            """Read both actual plaintext exports and exclude every unrelated conversation marker."""
            files = [path for path in export_dir.glob('*') if path not in before and path.is_file()]
            if len(files) != 2:
                return False
            for path in files:
                text   = path.read_text(encoding='utf-8')
                wanted = self.expected_order
                if path.name.startswith('Transmitter'):
                    wanted = [message for message in wanted if message.startswith(f'migration-history {self.side} ')]

                markers = [message.split('\n', 1)[0] for message in wanted]
                if any(text.count(marker) != 1 for marker in markers):
                    raise AssertionError('A migrated history export lost or duplicated an original message')
                if [text.index(marker) for marker in markers] != sorted(text.index(marker) for marker in markers):
                    raise AssertionError('A migrated history export reordered its messages')
                if any(marker in text for marker in self.missing_texts()):
                    raise AssertionError('A migrated history export included an unrelated contact')
            return True

        self.wait('both migrated history exports written', exported, self.finish_command)

    def select_migration_contact(self) -> None:
        """Select the stored contact under the old or new migrator account."""
        kind = 'migration_address' if self.expected_profile == 'new' else 'address'

        own_kind  = kind if self.side == self.migrator else 'address'
        peer_kind = kind if self.expected_target == self.migrator else 'address'

        self.own_address  = self.required_record(self.side, own_kind)['address']
        self.peer_address = self.required_record(self.expected_target, peer_kind)['address']
        self.other        = self.expected_target

        profiles   = self.window.transmitter._conversation_page.backend.list_profiles()
        profile_id = next(profile.profile_pub_key for profile in profiles if profile.onion_address == self.own_address)
        self.click_profile_to_sync_receiver(profile_id)
        self.click_recipient(self.peer_address)
        self.wait('migration contact selected on both endpoints',
                  lambda: self.receiver_profile_id() == profile_id and self.selected_peer(), self.finish_command)

    def open_profile_migration(self) -> ProfileMigrationView:
        """Open migration for the original profile using its visible menu."""
        tx = self.window.transmitter._conversation_page
        old_address = self.required_record(self.side, 'address')['address']
        self.main_profile_id = next(profile.profile_pub_key for profile in tx.backend.list_profiles()
                                    if profile.onion_address == old_address)
        menu   = self.open_profile_menu(self.main_profile_id)
        action = next(action for action in menu.actions() if action.text() == 'Migrate Profile')
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())

        view: O[ProfileMigrationView] = tx._profile_migration_view
        if view is None:
            raise AssertionError('Profile migration view did not open')
        return view

    def check_migration_warning(self) -> None:
        """Read the actual migration help warning, then cancel without creating a profile."""
        tx       = self.window.transmitter._conversation_page
        profiles = tx.backend.list_profiles()
        contacts = tx.backend.list_contacts()
        view     = self.open_profile_migration()
        QTest.mouseClick(view.help_button, Qt.MouseButton.LeftButton)
        help_popover = tx._help_popover
        if (help_popover is None or not help_popover.isVisible()
                or help_popover.current_page != TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE):
            raise AssertionError('Migration help did not display its own article')
        text = ' '.join(help_popover._help_text.toPlainText().split())
        headings = ("Address migration won't always regain privacy of online-status",
                    "Address migration won't always restore the privacy of your online status")
        if not any(heading in text for heading in headings):
            raise AssertionError('Migration help omitted the warning about online status after migration')
        for warning in ('other group members will automatically reveal your new TFC address',
                        'ask everyone to remove either you or that contact from all groups you and that contact belong to'):
            if warning not in text:
                raise AssertionError(f'Migration help omitted the shared-group advice: {warning}')
        buttons = [button for button in help_popover.findChildren(QPushButton) if button.text() == 'Close']
        if len(buttons) != 1:
            raise AssertionError('Migration help had no unique Close button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        QTest.mouseClick(view.cancel_button, Qt.MouseButton.LeftButton)
        if (tx._profile_migration_view is not None or tx.backend.list_profiles() != profiles
                or tx.backend.list_contacts() != contacts):
            raise AssertionError('Reading and canceling migration help changed profiles or contacts')
        self.finish_command()

    def check_migration_contacts(self) -> None:
        """Require exact source and destination ownership across both endpoints and Relay."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        def matches() -> bool:
            """Check each profile's stored contacts after both confirmations finish."""
            for kind, peers in (('address', self.expected_members), ('migration_address', self.migration_peers)):
                address = self.required_record(self.side, kind)['address']
                profile = OnionPublicKeyProfile.from_onion_address(address)
                wanted  = {self.required_record(peer, 'address')['address'] for peer in peers}
                tx_contacts = tx.backend.contact_list.get_contacts_for_profile(profile)
                rx_contacts = rx._backend.contact_list.get_contacts_for_profile(profile)

                known = {peer for own, peer in self.window.relay._known_contact_addresses if own == address}
                if (set(contact.onion_address for contact in tx_contacts) != wanted
                        or set(contact.onion_address for contact in rx_contacts) != wanted or known != wanted):
                    return False
                if any(contact.profile_pub_key_migration is not None for contact in tx_contacts):
                    raise AssertionError('Completed migration retained a pending contact move')
            return True

        self.wait('exact source and destination contact ownership', matches, self.finish_command)

    def request_profile_migration(self) -> None:
        """Select the requested contacts and create a fresh destination profile."""
        tx        = self.window.transmitter._conversation_page
        view      = self.choose_migration_contacts()
        selection = view._profile_selection
        if selection is None:
            raise AssertionError('Migration destination selection did not open')
        QTest.mouseClick(selection.new_radio, Qt.MouseButton.LeftButton)
        QTest.keyClicks(selection.name_input, 'Migrated')
        if self.expected_method == 'check_password_policy':
            profiles   = tx.backend.list_profiles()
            new_radio  = selection.new_radio
            name_input = selection.name_input

            def migration_is_pending() -> bool:
                """Keep the proposed destination and selected contacts until approval."""
                contacts = {item.data(Qt.ItemDataRole.UserRole) for item in view.contact_list.selectedItems()}
                wanted   = {self.required_record(peer, 'address')['address'] for peer in self.migration_peers}
                return (tx._profile_migration_view is view and contacts == wanted
                        and view._profile_selection is selection and new_radio.isChecked()
                        and name_input.text() == 'Migrated' and tx.backend.list_profiles() == profiles)

            check_action_password(tx, lambda: QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton),
                                  migration_is_pending, self.authenticate_history_action,
                                  self.expected_enabled is True, 'Migrate the selected contacts to another profile.')
        else:
            QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)
            if tx.backend.settings.auth_migrate_profile:
                self.authenticate_history_action()
        if tx._profile_migration_view is not None:
            raise AssertionError(f'Migration request failed: {tx._status.text()}')
        self.wait('destination profile present in all programs',
                  lambda: self.profile_visible_everywhere('Migrated'), self.publish_migration_address)

    def choose_migration_contacts(self) -> ProfileMigrationView:
        """Open the destination chooser for exactly the selected contacts."""
        tx       = self.window.transmitter._conversation_page
        view     = self.open_profile_migration()
        addresses = {self.required_record(peer, 'address')['address'] for peer in self.migration_peers}
        for row in range(view.contact_list.count()):
            item = view.contact_list.item(row)
            if item.data(Qt.ItemDataRole.UserRole) in addresses:
                QTest.mouseClick(view.contact_list.viewport(), Qt.MouseButton.LeftButton,
                                 pos=view.contact_list.visualItemRect(item).center())
        selected = {item.data(Qt.ItemDataRole.UserRole) for item in view.contact_list.selectedItems()}
        if selected != addresses or not addresses:
            raise AssertionError('Migration contact selection did not match the requested peers')
        QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_create_profile:
            self.authenticate_history_action()
        return view

    def retry_profile_migration(self) -> None:
        """Allow the same destination and reject a different destination with a move pending."""
        tx      = self.window.transmitter._conversation_page
        source  = OnionPublicKeyProfile.from_onion_address(self.required_record(self.side, 'address')['address'])
        peer    = OnionPublicKeyContact.from_onion_address(self.required_record(self.expected_target, 'address')['address'])
        contact = tx.backend.contact_list.get_contact_by_pub_key(peer, source)
        before  = (contact.profile_pub_key_migration, contact.migration_confirmation_code)
        if before[0] is None or before[1] is None:
            raise AssertionError('Retry requires an existing migration and its confirmation code')

        view      = self.choose_migration_contacts()
        selection = view._profile_selection
        if selection is None:
            raise AssertionError('Migration destination selection did not open')
        destination = self.profile(self.expected_method)
        index       = selection.profile_combo.findData(destination.profile_pub_key)
        if index < 0:
            raise AssertionError('Migration did not offer the requested destination profile')
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_migrate_profile:
            self.authenticate_history_action()

        if destination.onion_address == before[0].onion_address:
            if tx._profile_migration_view is not None:
                raise AssertionError(f'Migration retry failed: {tx._status.text()}')
        else:
            if (tx._profile_migration_view is not view
                    or 'Finish the pending migration before choosing another destination' not in tx._status.text()):
                raise AssertionError('Changing the destination did not report the pending migration')
            QTest.mouseClick(view.cancel_button, Qt.MouseButton.LeftButton)
        contact = tx.backend.contact_list.get_contact_by_pub_key(peer, source)
        if (contact.profile_pub_key_migration, contact.migration_confirmation_code) != before:
            raise AssertionError('Retrying migration changed the original destination or confirmation code')
        self.finish_command()

    def publish_migration_address(self) -> None:
        """Publish the created identity for assertions, without changing old records."""
        profile = self.profile('Migrated')
        if profile.onion_address == self.required_record(self.side, 'address')['address']:
            raise AssertionError('Migration reused the source onion address')
        publish(self.file(self.side, 'migration_address'),
                {'address': profile.onion_address, 'profile_id': profile.profile_pub_key})
        self.finish_command()

    def accept_migration_address(self) -> None:
        """Wait for the network-delivered new account before opening its change form."""
        self.wait('migration request delivered to recipient Relay',
                  self.migration_request_ready, self.enter_migration_address)

    def check_migration_request(self) -> None:
        """Require exactly one Relay request for the original contact and local profile."""
        self.wait('migration request on Relay', self.migration_request_ready, self.check_migration_request_card)

    def check_migration_request_card(self) -> None:
        """Open the Relay tab and check that the restored request appears once."""
        self.select_migration_relay_profile(self.own_address)
        relay = self.window.relay
        page  = relay._migration_requests_page
        card  = page._cards[(self.own_address, self.peer_address)]
        relay._tabs.setCurrentWidget(page)
        cards = [item for item in page.findChildren(ContactRequestCard) if page._card_layout.indexOf(item) >= 0]
        if cards != [card] or card.isHidden() or relay._tabs.currentWidget() is not page:
            raise AssertionError('Migration Request did not appear once on the original Relay profile')
        self.finish_command()

    def migration_request_ready(self) -> bool:
        """Require a request for this profile and the original migrator account."""
        cards = self.window.relay._migration_requests_page._cards
        card  = cards.get((self.own_address, self.peer_address))
        return card is not None and card.address == self.required_record(self.migrator, 'migration_address')['address']

    def enter_migration_address(self) -> None:
        """Copy the actual Relay notice into the protected Change Account form."""
        relay = self.window.relay
        page  = relay._migration_requests_page
        relay._tabs.setCurrentWidget(page)
        card = page._cards[(self.own_address, self.peer_address)]

        address = card.address
        if self.expected_method == 'work-profile':
            address = self.required_record(self.migrator, 'ordering_Work')['address']
        view = self.open_change_address()
        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_replacement_address(view, address)
        self.submit_replacement_address(view, address)
        self.peer_address = address
        self.wait('Receiver acknowledged the replacement address',
                  lambda: bool(self.receiver_migration_code()), self.confirm_address_receiver)

    def open_change_address(self) -> ChangeContactAddressView:
        """Open Change Account for the selected contact through Contact Settings."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx.active_contact_settings_card
        if popover is None:
            raise AssertionError('Contact Settings did not open')
        QTest.mouseClick(popover.change_address_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is not None and auth.isVisible():
            QTest.keyClicks(auth.password_input, self.password_old)
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        view: O[ChangeContactAddressView] = tx._contact_address_change_view
        if view is None:
            raise AssertionError('Change Address form did not open')
        return view

    @staticmethod
    def submit_replacement_address(view: ChangeContactAddressView, address: str) -> None:
        """Paste an out-of-band account into Change Account and press OK."""
        QApplication.clipboard().setText(address)
        QTest.keyClick(view.address_input._fields[0], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)

    def reject_oversized_replacement_address(self, view: ChangeContactAddressView, address: str) -> None:
        """Keep the account draft and existing contact until the complete replacement is entered."""
        tx       = self.window.transmitter._conversation_page
        contacts = tx.backend.list_contacts()
        field    = view.address_input._fields[0]
        draft    = address[:3]
        QTest.keyClicks(field, draft)
        paste_text(field, address + 'a')
        QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)
        if (view.address != draft or view.ok_button.isEnabled() or not view._status.text()
                or view._pages.currentIndex() != 0 or tx.backend.list_contacts() != contacts):
            raise AssertionError('An oversized replacement address changed the draft or started the address change')

    def retry_address_change(self, view: ChangeContactAddressView) -> ChangeContactAddressView:
        """Reject switching accounts while Receiver awaits confirmation and resume the first attempt."""
        code = self.receiver_migration_code()
        if view._pages.currentIndex() != 1 or not code:
            raise AssertionError('The first address change did not reach Receiver confirmation')
        QTest.mouseClick(view.cancel_button, Qt.MouseButton.LeftButton)
        reopened = self.open_change_address()
        if reopened._confirmation_code.isVisible() and not reopened.address_input.isVisible():
            if reopened._confirmation_label.text() != 'Confirmation Code (from Receiver)':
                raise AssertionError('Reopening Change Address skipped the pending Receiver confirmation')
            return reopened

        alternate = self.required_record(self.migrator, 'ordering_Work')['address']
        self.submit_replacement_address(reopened, alternate)
        if (reopened._pages.currentIndex() != 0
                or 'Confirm the pending address change with Receiver first.' not in reopened._status.text()):
            raise AssertionError('Change Address did not reject replacing the unfinished address change')
        if self.receiver_migration_code() != code:
            raise AssertionError('Trying another address changed the Receiver code for the first attempt')

        reopened.address_input.clear()
        self.submit_replacement_address(reopened, self.peer_address)
        if reopened._pages.currentIndex() != 1:
            raise AssertionError(f'Cannot resume the original Change Address confirmation: {reopened._status.text()}')
        return reopened

    def receiver_migration_code(self) -> str:
        """Read the displayed code only from this contact's Receiver conversation."""
        state = self.window.receiver._conversation_page._conversation_state
        for uid, message in state.confirmation_code_by_uid.items():
            contact = state.conversations_by_uid.get(uid)
            if (contact is not None and contact.kind == 'contact' and contact.identifier == self.peer_address
                    and 'Confirmation code (to Transmitter):' in message.content):
                code: str = message.content.rsplit(':', 1)[1].strip()
                return code
        return ''

    def confirm_address_receiver(self) -> None:
        """Submit Receiver's account-change code before waiting for Relay delivery."""
        view = self.window.transmitter._conversation_page._contact_address_change_view
        if view is None:
            raise AssertionError('Address change form closed before Receiver confirmation')
        if self.expected_method == 'retry-address-change':
            view = self.retry_address_change(view)

        code = self.receiver_migration_code()
        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_address_code(view, code)
        QTest.keyClicks(view._confirmation_code, code)
        if view._confirmation_label.text() != 'Confirmation Code (from Relay)':
            raise AssertionError(f'Receiver address confirmation failed: {view._confirmation_status.text()}')
        self.wait('Relay acknowledged replacement address', self.address_relay_code_ready, self.confirm_address_relay)

    def address_relay_code_ready(self) -> bool:
        """Check the original request card has acquired its Relay delivery code."""
        old_address = self.required_record(self.migrator, 'address')['address']
        card = self.window.relay._migration_requests_page._cards.get((self.own_address, old_address))
        return card is not None and card.address == self.peer_address and card._confirmation_code_label is not None

    def confirm_address_relay(self) -> None:
        """Confirm Relay's account replacement and require both endpoint views."""
        old_address = self.required_record(self.migrator, 'address')['address']
        card = self.window.relay._migration_requests_page._cards[(self.own_address, old_address)]
        view = self.window.transmitter._conversation_page._contact_address_change_view
        if view is None or card._confirmation_code_label is None:
            raise AssertionError('Relay address confirmation controls were missing')
        code = card._confirmation_code_label.text()
        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_address_code(view, code)
        QTest.keyClicks(view._confirmation_code, code)
        if self.window.transmitter._conversation_page._contact_address_change_view is not None:
            raise AssertionError('Relay address confirmation was rejected')
        self.wait('recipient uses the new address on both endpoints', self.selected_peer, self.finish_command)

    def reject_oversized_address_code(self, view: ChangeContactAddressView, code: str) -> None:
        """Keep Change Account on the same confirmation step after an oversized paste."""
        stage = view._confirmation_label.text()
        field = view._confirmation_code
        reject_overlong_confirmation(field, code)
        QTest.keyClick(field, Qt.Key.Key_Return)
        if (self.window.transmitter._conversation_page._contact_address_change_view is not view
                or view._confirmation_label.text() != stage):
            raise AssertionError('An oversized confirmation advanced Change Address')
        field.selectAll()

    def complete_profile_migration(self) -> None:
        """Wait for the peer's response before completing the local contact move."""
        self.wait('migration response delivered to source Relay',
                  self.migration_response_ready, self.confirm_profile_relay)

    def check_migration_response(self) -> None:
        """Check the scoped Relay response and its locally supplied code."""
        relay       = self.window.relay
        page        = relay._migration_responses_page
        key         = (self.own_address, self.peer_address)
        destination = self.required_record(self.migrator, 'migration_address')['address']

        def check_card() -> None:
            """Check the rendered reply, its association, and profile visibility."""
            self.select_migration_relay_profile(self.own_address)
            card    = page._cards[key]
            contact = self.pending_migration_contact()
            code    = contact.migration_confirmation_code
            if code is None or card._code_value.text() != code.hr_code or card._code_value.isHidden():
                raise AssertionError('Migration Response lost the three-digit code supplied by Transmitter')
            record_kind = f'migration_response_{self.other}'
            if self.expected_method == 'restored':
                if card._code_value.text() != self.required_record(self.side, record_kind)['code']:
                    raise AssertionError('Reopening Relay changed the code on the Migration Response')
            else:
                publish(self.file(self.side, record_kind), {'code': card._code_value.text()})

            relay._tabs.setCurrentWidget(page)
            matches = [item for item in page.findChildren(MigrationResponseCard)
                       if page._card_layout.indexOf(item) >= 0 and item.response.contact_address == self.peer_address]
            if (matches != [card] or card.isHidden() or card.response.profile_address != self.own_address
                    or relay._tabs.currentWidget() is not page):
                raise AssertionError('Migration Response did not appear once for this contact on the source profile')

            self.select_migration_relay_profile(destination)
            if not card.isHidden() or relay._tabs.isTabVisible(relay._tabs.indexOf(page)):
                raise AssertionError('The destination profile displayed a source Migration Response')
            self.select_migration_relay_profile(self.own_address)
            self.finish_command()

        self.wait('Migration Response on the original Relay profile',
                  lambda: self.migration_response_card() is not None, check_card)

    def pending_migration_contact(self) -> Contact:
        """Require the source contact to keep its intended destination and await Relay's code."""
        tx = self.window.transmitter._conversation_page
        contact: Contact = tx.backend.contact_list.get_contact_by_address_or_nick(self.peer_address)

        pending     = contact.profile_pub_key_migration
        destination = self.required_record(self.migrator, 'migration_address')['address']
        if (pending is None or pending.onion_address != destination or contact.receiver_migration_code is not None
                or not tx.conversation_pane.header.complete_migration_button.isVisible()):
            raise AssertionError('The contact no longer awaits Relay confirmation for its original migration')
        return contact

    def select_migration_relay_profile(self, address: str) -> None:
        """Select the account on Relay before inspecting its Migration tabs."""
        relay    = self.window.relay
        profiles = relay._profile_tabs
        index    = profiles.profile_index(address)
        if index < 0:
            raise AssertionError('Relay did not display the migration profile')
        QTest.mouseClick(profiles, Qt.MouseButton.LeftButton, pos=profiles.tabRect(index).center())
        if relay._active_relay_profile_address() != address:
            raise AssertionError('Relay did not switch to the selected migration profile')

    def close_migration_card(self) -> None:
        """Dismiss the selected contact's Migration Request or Response on Relay."""
        relay = self.window.relay
        key   = (self.own_address, self.peer_address)
        if self.expected_method == 'request':
            requests = relay._migration_requests_page
            relay._tabs.setCurrentWidget(requests)
            QTest.mouseClick(requests._cards[key].delete_button, Qt.MouseButton.LeftButton)
            popover = requests._delete_handle.popover
        else:
            responses = relay._migration_responses_page
            relay._tabs.setCurrentWidget(responses)
            QTest.mouseClick(responses._cards[key].close_button, Qt.MouseButton.LeftButton)
            popover = responses._close_handle.popover
        if not isinstance(popover, ContactRequestDeletePopover):
            raise AssertionError('Relay did not ask for confirmation before closing the migration card')
        delete = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Delete')
        QTest.mouseClick(delete, Qt.MouseButton.LeftButton)
        self.check_migration_cards_closed()

    def check_migration_cards_closed(self) -> None:
        """Require Relay to keep closed cards and their tabs out of view."""
        if self.expected_method == 'work-profile':
            self.pending_migration_contact()

        relay   = self.window.relay
        pages   = (relay._migration_requests_page, relay._migration_responses_page)
        started = time.monotonic()

        def still_closed() -> bool:
            """Allow startup and GUI events to settle before accepting absence."""
            for page in pages:
                if page._cards or relay._tabs.isTabVisible(relay._tabs.indexOf(page)):
                    raise AssertionError('A closed migration card or tab reappeared on Relay')
            return time.monotonic() - started >= 1

        self.wait('closed migration cards stay closed on Relay', still_closed, self.finish_command)

    def migration_response_ready(self) -> bool:
        """Wait until the selected peer's response has a Relay confirmation code."""
        card = self.migration_response_card()
        return card is not None and bool(card._code_value.text())

    def migration_response_card(self) -> O[MigrationResponseCard]:
        """Find the selected peer's response for this source and destination."""
        card        = self.window.relay._migration_responses_page._cards.get((self.own_address, self.peer_address))
        new_address = self.required_record(self.migrator, 'migration_address')['address']
        return card if card is not None and card.response.new_address == new_address else None

    def confirm_profile_relay(self) -> None:
        """Enter the peer-specific response code into Complete Migration."""
        relay = self.window.relay
        page  = relay._migration_responses_page
        relay._tabs.setCurrentWidget(page)
        card = page._cards[(self.own_address, self.peer_address)]
        tx   = self.window.transmitter._conversation_page
        button = tx.conversation_pane.header.complete_migration_button
        if self.expected_method == 'check_password_policy':
            profile = tx.backend.onion_service.profiles.active_profile_pub_key

            def completion_is_pending() -> bool:
                """Keep the same friendship and pending Relay response until approval."""
                return (tx._complete_migration_handle.popover is None
                        and tx.selected_address == self.peer_address
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile
                        and page._cards.get((self.own_address, self.peer_address)) is card)

            check_action_password(tx, lambda: QTest.mouseClick(button, Qt.MouseButton.LeftButton),
                                  completion_is_pending, self.authenticate_history_action,
                                  self.expected_enabled is True, "Complete this contact's profile migration.")
        else:
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            if tx.backend.settings.auth_migrate_profile:
                self.authenticate_history_action()
        popover = tx._complete_migration_handle.popover
        if not isinstance(popover, CompleteMigrationPopover):
            raise AssertionError('Complete Migration popover did not open')
        code = card._code_value.text()
        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_migration_code(popover, code)
        if self.expected_method == 'wrong-codes':
            other_address = self.required_record(self.expected_target, 'address')['address']
            other_code    = page._cards[(self.own_address, other_address)]._code_value.text()
            self.reject_wrong_migration_code(popover, other_code, code)
        QTest.keyClicks(popover._confirmation_code, code)
        if not popover._closing_after_confirm:
            raise AssertionError(f'Relay migration confirmation failed: {popover._status.text()}')
        self.wait('Receiver code and second migration confirmation popover',
                  self.profile_receiver_ready, self.confirm_profile_receiver)

    def profile_receiver_ready(self) -> bool:
        """Wait for the separate Receiver stage after the Relay popover closes."""
        popover = self.window.transmitter._conversation_page._complete_migration_handle.popover
        return (isinstance(popover, CompleteMigrationPopover) and not popover._closing_after_confirm
                and bool(self.receiver_migration_code()))

    def confirm_profile_receiver(self) -> None:
        """Submit Receiver's move code and wait for profile ownership everywhere."""
        popover = self.window.transmitter._conversation_page._complete_migration_handle.popover
        if not isinstance(popover, CompleteMigrationPopover):
            raise AssertionError('Receiver migration confirmation popover was missing')
        code = self.receiver_migration_code()
        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_migration_code(popover, code)
        if self.expected_method == 'wrong-codes':
            wrong_code = ('1' if code[0] == '0' else '0') + code[1:]
            self.reject_wrong_migration_code(popover, wrong_code, code)
        QTest.keyClicks(popover._confirmation_code, code)
        if not popover._closing_after_confirm:
            raise AssertionError(f'Receiver migration confirmation failed: {popover._status.text()}')
        self.own_address = self.required_record(self.migrator, 'migration_address')['address']
        self.wait('migrated contact owned by destination on all programs',
                  self.migrated_contact_ready, self.finish_command)

    def reject_oversized_migration_code(self, popover: CompleteMigrationPopover, code: str) -> None:
        """Keep Complete Migration open at the current stage until the exact code is entered."""
        field = popover._confirmation_code
        reject_overlong_confirmation(field, code, code_length=ConfirmationCodeMigration.HEX_LENGTH)
        QTest.keyClick(field, Qt.Key.Key_Return)
        handle = self.window.transmitter._conversation_page._complete_migration_handle
        if handle.popover is not popover or popover._closing_after_confirm:
            raise AssertionError('An oversized confirmation advanced Complete Migration')
        field.selectAll()

    def reject_wrong_migration_code(self,
                                    popover      : CompleteMigrationPopover,
                                    wrong_code   : str,
                                    correct_code : str,
                                    ) -> None:
        """Type a different three-digit hex code and keep the same confirmation open."""
        for code in (wrong_code, correct_code):
            if len(code) != 3 or any(digit not in '0123456789abcdef' for digit in code):
                raise AssertionError('A migration confirmation was not three hexadecimal digits')
        if wrong_code == correct_code:
            raise AssertionError('The rejection check requires a different migration code')
        field = popover._confirmation_code
        QTest.keyClicks(field, wrong_code)
        handle = self.window.transmitter._conversation_page._complete_migration_handle
        if (handle.popover is not popover or popover._closing_after_confirm
                or popover._status.text() != 'Incorrect confirmation code'):
            raise AssertionError('An incorrect code advanced Complete Migration')
        field.selectAll()

    def migrated_contact_ready(self) -> bool:
        """Check destination selection, Receiver ownership, and Relay contact routes."""
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        profile_id = self.required_record(self.migrator, 'migration_address')['profile_id']
        old_address = self.required_record(self.migrator, 'address')['address']
        known = self.window.relay._known_contact_addresses

        destination_selected = any(profile.active and profile.profile_pub_key == profile_id
                                   for profile in tx.backend.list_profiles())

        # The accepted popover switches Transmitter profiles after its success flash.
        # Wait for that callback before allowing the next action to select a contact.
        return (tx._complete_migration_handle.popover is None
                and destination_selected
                and self.selected_peer() and self.receiver_profile_id() == profile_id
                and any(contact.identifier == self.peer_address and contact.profile_pub_key == profile_id
                        for contact in state.conversations_by_uid.values() if contact.kind == 'contact')
                and self.peer_address in tx.contacts_by_address
                and (self.own_address, self.peer_address) in known
                and (old_address, self.peer_address) not in known)

    def delete_migration_source(self) -> None:
        """Delete the emptied source profile through its normal profile menu."""
        tx          = self.window.transmitter._conversation_page
        old_address = self.required_record(self.migrator, 'address')['address']
        profiles    = tx.backend.list_profiles()
        profile_id  = next(profile.profile_pub_key for profile in profiles if profile.onion_address == old_address)

        menu = self.open_profile_menu(profile_id)
        buttons = [button for button in menu.findChildren(QPushButton) if button.text() == 'Delete Profile']
        if len(buttons) != 1:
            raise AssertionError('Delete Profile action was missing')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        popover = tx._delete_profile_popover
        if popover is None or popover.delete_button is None:
            raise AssertionError('Source profile still owned contacts or groups')
        QTest.mouseClick(popover.delete_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_delete_profile:
            self.authenticate_history_action()
        self.wait('source profile deleted in all programs', self.migration_source_removed, self.finish_command)

    def migration_source_removed(self) -> bool:
        """Require source-profile removal from both endpoints and Relay tabs."""
        old_address = self.required_record(self.migrator, 'address')['address']
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        relay = self.window.relay
        old_id = self.main_profile_id
        return (all(profile.onion_address != old_address for profile in tx.backend.list_profiles())
                and all(rx._profiles.item(row).data(Qt.ItemDataRole.UserRole) != old_id
                        for row in range(rx._profiles.count()))
                and all(profile.address != old_address for profile in relay._backend.profiles)
                and relay._profile_tabs.profile_index(old_address) < 0)

    def probe_address_root(self) -> None:
        """Fetch an onion root without contact keys through the E2E Tor transport."""
        self.wait('unauthenticated onion root reachability', self.address_root_matches, self.finish_command)

    def address_root_matches(self) -> bool:
        """Validate a public URL-token key or the transport's offline response."""
        kind    = 'migration_address' if self.expected_profile == 'new' else 'address'
        address = self.required_record(self.expected_target, kind)['address']
        with LocalE2ESession(self.router_port) as session:
            # noinspection HttpUrlsUsage
            response = session.get(f'http://{address}.onion/', timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
        if response.status_code == 200:
            X448PubKey.validate_public_bytes(bytes.fromhex(response.text))
            return self.expected_online
        if response.status_code != 503:
            raise AssertionError(f'Unexpected onion root status: {response.status_code}')
        if response.reason == 'Onion Address is offline':
            return not self.expected_online

        # Relay stops the profile server before withdrawing its route.
        if self.expected_online or response.reason == 'Profile server is unavailable':
            return False
        raise AssertionError(f'Root probe failed without retiring the onion service: {response.reason}')

    def check_migration_unseen(self) -> None:
        """Require the excluded contact to retain only the old migrator identity."""
        old_address = self.required_record(self.migrator, 'address')['address']
        new_address = self.required_record(self.migrator, 'migration_address')['address']
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        cards = self.window.relay._migration_requests_page._cards
        if ((self.own_address, old_address) in cards
                or new_address in tx.contacts_by_address
                or old_address not in tx.contacts_by_address
                or any(contact.identifier == new_address for contact in state.conversations_by_uid.values())):
            raise AssertionError('Excluded contact learned the migration address or lost the old contact')
        self.finish_command()

    def refresh_migration_group(self) -> None:
        """Wait for Charlie's Relay group before fetching the peers' current claims."""
        self.wait('shared migration group visible in Relay',
                  self.migration_group_ready, self.fetch_migration_group)

    def check_migration_group_membership(self) -> None:
        """Require the peer's retained group to contain exactly the expected accounts."""
        self.wait('post-migration group membership in Transmitter and Relay',
                  self.migration_group_membership_matches, self.finish_command)

    def migration_group_membership_matches(self) -> bool:
        """Check local group state after the migrating contact's account replacement."""
        wanted: set[str] = set()
        for member in self.expected_members:
            kind = 'migration_address' if member == self.migrator else 'address'
            wanted.add(self.required_record(member, kind)['address'])

        kind     = 'migration_address' if self.side == self.migrator else 'address'
        group_id = self.required_record(User.Alice, 'group')['id']
        address  = self.required_record(self.side, kind)['address']
        group    = self.window.transmitter._conversation_page.groups_by_id.get(group_id)
        relay    = self.window.relay._groups_page._groups.get((address, group_id))
        return (group is not None and set(group.member_addresses) == wanted
                and relay is not None and relay.local_members == wanted)

    def migration_group_ready(self) -> bool:
        """Require the shared group and the retained peers as known refresh targets."""
        page     = self.window.relay._groups_page
        group_id = self.required_record(User.Alice, 'group')['id']
        identity = (self.own_address, group_id)
        group    = page._groups.get(identity)
        peers    = {self.required_record(peer, 'address')['address'] for peer in self.migration_peers}
        return group is not None and peers <= group.members and peers <= page._known_addresses

    def fetch_migration_group(self) -> None:
        """Select the shared Relay group and press its real Refresh control."""
        relay = self.window.relay
        page  = relay._groups_page
        relay._tabs.setCurrentWidget(page)
        group_id = self.required_record(User.Alice, 'group')['id']
        identity = (self.own_address, group_id)
        items    = [page._group_list.item(row) for row in range(page._group_list.count())
                    if page._group_list.item(row).data(Qt.ItemDataRole.UserRole) == identity]
        if len(items) != 1:
            raise AssertionError('Shared Relay group row was missing')
        QTest.mouseClick(page._group_list.viewport(), Qt.MouseButton.LeftButton,
                         pos=page._group_list.visualItemRect(items[0]).center())

        def refresh() -> None:
            """Start a new fetch batch after all attempts from the preceding batch have finished."""
            QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
            if identity not in page._refresh_progress_by_group:
                raise AssertionError('Relay group Refresh did not start a fetch batch')
            self.wait('retained peers completed their Relay group member fetches',
                      self.migration_peer_refresh_complete,
                      self.observe_group_disclosure)

        self.wait('Relay group Refresh control available', lambda: page._refresh_button.isEnabled(), refresh)

    def migration_peer_refresh_complete(self) -> bool:
        """Wait for Bob/David without requiring the retired Alice client to reply."""
        page     = self.window.relay._groups_page
        group_id = self.required_record(User.Alice, 'group')['id']
        progress = page._refresh_progress_by_group.get((self.own_address, group_id))
        peers    = {self.required_record(peer, 'address')['address'] for peer in self.migration_peers}
        return progress is None or peers <= progress.completed

    def observe_group_disclosure(self) -> None:
        """Check disclosure after retained peers reply and observe negative results."""
        self.group_observation_deadline = time.monotonic() + 3
        self.wait('migration disclosure in Relay Groups graph',
                  self.group_disclosure_matches, self.finish_group_disclosure)

    def group_disclosure_matches(self) -> bool:
        """Check the actual peer claims and accounts rendered by Charlie's graph."""
        kind    = 'migration_address' if self.expected_profile == 'new' else 'address'
        address = self.required_record(self.migrator, kind)['address']

        page     = self.window.relay._groups_page
        group_id = self.required_record(User.Alice, 'group')['id']
        group    = page._groups[(self.own_address, group_id)]
        peers    = [self.required_record(peer, 'address')['address'] for peer in self.migration_peers]
        if self.expected_disclosure:
            return (all(address in group.claims.get(peer, set()) for peer in peers)
                    and address in page._graph._addresses())

        if any(address in state.members for state in page._groups.values()):
            raise AssertionError('Relay group consensus revealed the migrated address')
        if address in page._graph._addresses():
            raise AssertionError('Relay group graph rendered the migrated address')
        return time.monotonic() >= self.group_observation_deadline

    def finish_group_disclosure(self) -> None:
        """Keep group disclosure distinct from a direct migration notification."""
        if self.expected_profile == 'new':
            self.check_migration_unseen()
        else:
            self.finish_command()

    def watch_migration_group_notices(self) -> None:
        """Wait for initial announcements before watching Chuck's Relay group activity."""
        self.wait('initial migration group announcements received',
                  self.initial_migration_group_notices_received,
                  self.record_migration_group_notice_start)

    def migration_group_notices(self) -> list[str]:
        """Read the activity cards for this user's exact Relay group."""
        page: GroupsPage = self.window.relay._groups_page

        group_id = self.required_record(User.Alice, 'group')['id']
        identity = (self.address_for(self.side), group_id)
        return page._messages_by_group.get(identity, [])

    def initial_migration_group_notices_received(self) -> bool:
        """Require Alice's expansion and Bob/David's joins to arrive before exclusion."""
        cards = self.migration_group_notices()
        for side, action in ((User.Alice, 'added contacts to group'),
                             (User.Bob, 'joined group'), (User.David, 'joined group')):
            actor  = self.address_for(side)
            notice = f'href="whois:{actor}">?</a> {action}'
            if not any(notice in card for card in cards):
                return False
        return True

    def record_migration_group_notice_start(self) -> None:
        """Record Chuck's activity position after all initial announcements arrive."""
        self.group_notice_start = len(self.migration_group_notices())
        self.finish_command()

    def check_migration_group_notices(self) -> None:
        """Reject post-exclusion group announcements except a possible exit notice."""
        cards = self.migration_group_notices()[self.group_notice_start:]
        for card in cards:
            if 'has left the group.' not in card:
                raise AssertionError(f'Chuck received a group announcement after exclusion: {card}')
        self.check_migration_unseen()
