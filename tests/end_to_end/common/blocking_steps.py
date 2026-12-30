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

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Callable, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtGui import QContextMenuEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QMenu, QPushButton

from src.backend.receiver import process_output
from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.queue_packet.outbound_delivery import OutboundDeliveryBackend
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverProfileListDelegate
from src.gui.relay.main_window.tabs.contact_requests_tab import contact_request_key
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard
from src.gui.transmitter.contact_management.contact_sharing.share_contact_dialog import ShareContactDialog
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.statics import BLOCKED_CONTACT_PLACEHOLDER, GROUP_SELECTOR_PREFIX
from tests.end_to_end.common.file_steps import FILE_BYTES, is_stored_file_name
from tests.end_to_end.common.gui_input import reject_action_password
from tests.end_to_end.common.statics import User
from tests.end_to_end.pinning.pinning_steps import PinningSteps


@contextmanager
def pause_receiver_contact_traffic(pause_messages: Path, pause_files: Path) -> Iterator[None]:
    """Hold incoming traffic in Receiver's queues while commands keep running."""
    def hold(handler: Callable[..., None], pause_file: Path) -> Callable[..., None]:
        """Delay this queue consumer whenever the controller pauses delivery."""
        def receive(*args: object, **kwargs: object) -> None:
            """Leave queued datagrams alone until the controller resumes delivery."""
            if not pause_file.exists():
                handler(*args, **kwargs)

        return receive

    with patch.object(process_output, 'handle_queued_message_datagram',
                      hold(process_output.handle_queued_message_datagram, pause_messages)), \
         patch.object(process_output, 'handle_queued_mc_file_datagram',
                      hold(process_output.handle_queued_mc_file_datagram, pause_files)):
        yield


# noinspection PyProtectedMember
class ContactBlockingSteps(PinningSteps):
    """Use the blocking controls and verify both stored copies and fresh Relay acknowledgements."""

    def reject_blocked_group_delivery(self, members: list[str]) -> None:
        """Refuse group sends, edits, and picked attachments without removing the blocked member."""
        tx       = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Alice, 'group')['id']
        group    = tx.groups_by_id[group_id]
        expected = {self.required_record(side, 'address')['address'] for side in members}
        if (tx.selected_address != GROUP_SELECTOR_PREFIX + group_id
                or set(group.member_addresses) != expected or self.peer_address not in expected):
            raise AssertionError('The blocked group must retain both its blocked and eligible members')
        contact = tx.backend.contact_list.get_contact_by_window_uid(self.blocking_contact_uid())
        if not contact.is_blocked or not tx.send_button.isEnabled() or tx.message_input.toPlainText():
            raise AssertionError('The group refusal must start with a real blocked member and an empty composer')
        before  = self.forwarding_state()
        missing = self.expected_missing
        if not isinstance(missing, str) or not missing:
            raise AssertionError('The group refusal probe must be nonempty text')
        refused: str = missing
        QTest.keyClicks(tx.message_input, refused)
        for use_enter in (False, True):
            if use_enter:
                QTest.keyClick(tx.message_input, Qt.Key.Key_Return)
            else:
                QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            if tx.status_text != BLOCKED_CONTACT_PLACEHOLDER or tx.message_input.toPlainText() != refused:
                raise AssertionError('A blocked group message was queued or its refused draft was discarded')
        tx.message_input.clear()
        self.click_message_action('Edit')
        if not tx.is_editing_message or tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('The group original was unavailable for a real edit attempt')
        tx.message_input.selectAll()
        QApplication.clipboard().setText(self.expected_keep)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        QTest.mouseClick(tx.conversation_pane.composer.submit_edit_button, Qt.MouseButton.LeftButton)
        if tx.status_text != BLOCKED_CONTACT_PLACEHOLDER or not tx.is_editing_message:
            raise AssertionError('The group editor bypassed a blocked member')
        QTest.mouseClick(tx.conversation_pane.composer.cancel_edit_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText():
            raise AssertionError('Canceling the refused group edit failed to restore the empty prior draft')

        path = Path.cwd() / self.expected_file_name
        path.write_bytes(FILE_BYTES)
        backend: OutboundDeliveryBackend = tx.backend

        recipient = tx.backend_recipient(tx.selected_address)
        uid       = tx.message_history_uid(tx.selected_address)
        original  = tx.sent_message(tx.selected_address,
                                   next(row.message_id for row in tx._message_history_by_uid[uid]
                                        if row.content == self.expected_text))
        if original is None:
            raise AssertionError('The group edit target disappeared')
        attempts: tuple[tuple[str, Callable[[], object]], ...] = (
            ('message', lambda: backend.send_message(recipient, refused)),
            ('whisper', lambda: backend.send_message(recipient, refused, whisper=True)),
            ('edit', lambda: backend.edit_message(recipient, original, self.expected_keep)),
            ('file', lambda: backend.send_file(recipient, str(path))),
        )
        for kind, submit in attempts:
            try:
                submit()
            except RuntimeError as error:
                if str(error) != BLOCKED_CONTACT_PLACEHOLDER:
                    raise AssertionError(f'Blocked group {kind} failed for an unrelated reason') from error
            else:
                raise AssertionError(f'The backend accepted a group {kind} containing a blocked member')

        def refused_file() -> None:
            """Require the real picker submission to fail without live rows or physical log writes."""
            if tx.status_text != BLOCKED_CONTACT_PLACEHOLDER or self.forwarding_state() != before:
                raise AssertionError('A blocked group operation changed messages or authenticated history')
            self.finish_command()

        def choose_file() -> None:
            """Accept the normal attachment picker and inspect its backend-confirmed refusal."""
            dialogs: list[QFileDialog] = []
            for widget in QApplication.topLevelWidgets():
                if isinstance(widget, QFileDialog) and widget.isVisible():
                    dialogs.append(widget)
            if len(dialogs) != 1:
                raise AssertionError('The group attachment picker was not unique')
            dialog = dialogs[0]
            dialog.selectFile(str(path))
            dialog.accept()
            if tx.backend.settings.auth_send_file:
                self.authenticate_history_action()
            self.later(refused_file)

        QTest.mouseClick(tx.file_button, Qt.MouseButton.LeftButton)
        self.wait('real group attachment picker',
                  lambda: any(isinstance(widget, QFileDialog) and widget.isVisible()
                              for widget in QApplication.topLevelWidgets()), choose_file)

    def reject_blocked_group_forward(self) -> None:
        """Keep a confirmed group forwarding copy unsent when its normal Send path refuses a blocked member."""
        tx       = self.window.transmitter._conversation_page
        selector = GROUP_SELECTOR_PREFIX + self.required_record(User.Alice, 'group')['id']
        if tx.selected_address != selector or tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('The forwarding confirmation did not leave the exact unsent group copy')
        for use_enter in (False, True):
            if use_enter:
                QTest.keyClick(tx.message_input, Qt.Key.Key_Return)
            else:
                QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
            if tx.status_text != BLOCKED_CONTACT_PLACEHOLDER or tx.message_input.toPlainText() != self.expected_text:
                raise AssertionError('Forwarding bypassed the group blocked-member send refusal')
        tx.message_input.clear()
        self.check_forwarding_unsent()

    def check_rejected_group_delivery(self) -> None:
        """Check the original once and refused plaintext/files absent after a fresh delivered group probe."""
        rx       = self.window.receiver._conversation_page
        own      = OnionPublicKeyProfile.from_onion_address(self.required_record(self.side, 'address')['address'])
        group_id = GroupID.from_string(self.required_record(User.Alice, 'group')['id'])
        uid      = WindowUID.for_profile_group(own, group_id).raw_bytes.hex()
        state    = rx._conversation_state
        if not isinstance(self.expected_missing, list) or not self.expected_missing:
            raise AssertionError('Group absence checks require the refused plaintext markers')

        def received() -> bool:
            """Wait for the fresh probe's GUI event as well as its earlier physical log write."""
            sources = (state.live_messages_by_uid.get(uid, []), state.rendered_messages,
                       rx._backend.load_message_history(uid))
            if state.active_uid != uid:
                raise AssertionError('Group delivery changed the original profile/group selection')
            if not all(any(row.content == self.expected_keep for row in rows) for rows in sources):
                return False
            for rows in sources:
                original = [row for row in rows if row.content == self.expected_text]
                if len(original) != 1 or original[0].revisions:
                    raise AssertionError('Blocked group forwarding or edits changed the original message')
                if any(row.content in self.expected_missing for row in rows):
                    raise AssertionError('A blocked group send or edit reached live or saved history')
            return True

        self.wait('fresh group probe in live, rendered, and encrypted saved history', received, self.check_file_cancelled)

    def share_with_blocked_destinations(self) -> None:
        """Reject blocked backend recipients and inspect the real contact/group sharing choices."""
        tx = self.window.transmitter._conversation_page
        shared_side = self.expected_keep or User.David
        shared   = self.required_record(shared_side, 'address')['address']
        bob      = self.required_record(User.Bob, 'address')['address']
        eligible = self.required_record(self.expected_target or User.Charlie, 'address')['address']
        blocked  = bool(tx.backend.contact_list.get_contact_by_window_uid(self.blocking_contact_uid()).is_blocked)
        if blocked != self.expected_enabled:
            raise AssertionError('Sharing test did not start with the requested blocking state in storage')
        if self.expected_method == 'backend':
            if not blocked:
                raise AssertionError('The stale-recipient probe requires a blocked destination')
            recipient_count = tx.backend.share_contact_card(shared, [bob, eligible])
            if recipient_count != 1:
                raise AssertionError('The backend did not exclude the blocked recipient from a stale mixed selection')
            self.finish_command()
            return
        if self.expected_method == 'direct' and blocked:
            try:
                tx.backend.share_contact_card(shared, [bob])
            except RuntimeError as error:
                if str(error) != 'No eligible recipients selected.':
                    raise AssertionError('Blocked sharing failed for an unrelated reason') from error
            else:
                raise AssertionError('The backend queued a contact card for a blocked destination')

        self._click_settings_recipient(shared)
        view  = tx.contacts_widget
        item  = view.currentItem()
        point = view.visualItemRect(item).center()
        QApplication.sendEvent(view.viewport(), QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                                                  view.viewport().mapToGlobal(point)))
        menu: O[QMenu] = tx.contact_context_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Contact-sharing context menu did not open')
        buttons = [button for button in menu.findChildren(QPushButton) if button.text() == 'Share this contact to...']
        if len(buttons) != 1 or not buttons[0].isEnabled():
            raise AssertionError('The real contact-sharing action was unavailable')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        picker: O[ShareContactDialog] = tx._share_contact_popover
        if picker is None or not picker.isVisible() or picker._share_button.isEnabled():
            raise AssertionError('Sharing did not require explicit recipient selection')
        if self.expected_method == 'group':
            selector = ShareContactDialog.GROUP_SELECTOR_PREFIX + self.required_record(User.Alice, 'group')['id']
        else:
            selector = ShareContactDialog.CONTACT_SELECTOR_PREFIX + bob
        items = [picker._recipient_list.item(index) for index in range(picker._recipient_list.count())
                 if picker._recipient_list.item(index).data(Qt.ItemDataRole.UserRole) == selector]
        if blocked and self.expected_method == 'direct':
            if items:
                raise AssertionError('The sharing picker offered a blocked contact destination')
            QTest.mouseClick(picker._share_button, Qt.MouseButton.LeftButton)
            if not picker.isVisible() or picker.recipient_addresses:
                raise AssertionError('An unavailable contact selection confirmed sharing')
            QTest.keyClick(picker, Qt.Key.Key_Escape)
        else:
            if len(items) != 1:
                raise AssertionError('The expected sharing destination was missing')
            picker._recipient_list.scrollToItem(items[0])
            QTest.mouseClick(picker._recipient_list.viewport(), Qt.MouseButton.LeftButton,
                             pos=picker._recipient_list.visualItemRect(items[0]).center())
            wanted: tuple[str, ...] = (bob,)
            if self.expected_method == 'group':
                wanted = (eligible,) if blocked else (bob, eligible)
            if set(picker.recipient_addresses) != set(wanted) or not picker._share_button.isEnabled():
                raise AssertionError('Group sharing retained a blocked member or lost an eligible recipient')
            if self.expected_value in ('cancel', 'cancel_button'):
                accepted = QSignalSpy(picker.accepted)
                rejected = QSignalSpy(picker.rejected)
                if self.expected_value == 'cancel':
                    QTest.keyClick(picker, Qt.Key.Key_Escape)
                else:
                    buttons = [button for button in picker.findChildren(QPushButton) if button.text() == 'Cancel']
                    if len(buttons) != 1:
                        raise AssertionError('Contact sharing had no unique Cancel button')
                    QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
                if accepted.count() != 0 or rejected.count() != 1:
                    raise AssertionError('Cancel did not reject contact sharing exactly once without confirmation')
            else:
                title = picker.selected_target_title
                nick = shared_side.title()
                profile = tx.backend.onion_service.profiles.active_profile_pub_key
                QTest.mouseClick(picker._share_button, Qt.MouseButton.LeftButton)
                if self.expected_method == 'reject_share_password':
                    def share_is_pending() -> bool:
                        """Keep the current profile and shared account throughout rejection."""
                        return (tx.backend.onion_service.profiles.active_profile_pub_key == profile
                                and tx.selected_address == shared and picker is not None
                                and tuple(picker.recipient_addresses) == wanted
                                and not tx.status_text.startswith(f'Shared {nick} with'))

                    reject_action_password(tx, share_is_pending, f'Share {nick} with {title}.')
                else:
                    if self.expected_method == 'share_without_password':
                        if tx._action_authentication_popover is not None:
                            raise AssertionError('Sharing asked for a password after Share contact was turned off')
                    elif self.expected_method == 'approve_share_password' or tx.backend.settings.auth_share_contact:
                        self.authenticate_history_action()
                    suffix = '' if len(wanted) == 1 else 's'
                    if tx.status_text != f'Shared {nick} with {title} ({len(wanted)} recipient{suffix}).':
                        raise AssertionError('Contact-card sharing did not confirm the eligible recipient count')
        if tx._share_contact_popover is not None:
            raise AssertionError('Contact sharing did not close after confirmation/cancellation')
        self.finish_command()

    def check_shared_contact_card(self) -> None:
        """Verify actual Relay card ownership, sender attribution, and exact receipt count."""
        relay  = self.window.relay
        own    = self.required_record(self.side, 'address')['address']
        sender = self.required_record(User.Alice, 'address')['address']
        shared = self.required_record(self.expected_keep or User.David, 'address')['address']

        identity = contact_request_key(shared, own)

        def received() -> bool:
            """Require matching Relay log events and a correctly attributed full-account card."""
            suffix = f'{sender[:FieldLength.ONION_ADDRESS_TRUNC]} shared contact {shared[:FieldLength.ONION_ADDRESS_TRUNC]}'
            count  = sum(line.endswith(suffix) for line in relay._log.toPlainText().splitlines())
            if count > self.expected_count:
                raise AssertionError('A contact card reached a blocked destination or arrived more than requested')
            card = relay._contact_request_cards_by_address.get(identity)
            if self.expected_count == 0:
                if card is not None:
                    raise AssertionError('A rejected or canceled contact share reached Relay')
                return True
            return bool(count == self.expected_count and card is not None
                        and card.profile_address == own and card.source_address == sender and card.address == shared)

        self.later(lambda: self.wait('exact shared-contact events in the real owning Relay', received, self.finish_command))

    def check_profile_blocking_isolation(self) -> None:
        """Check separate blocking state for Main/Bob, Work/Bob, and another Main contact."""
        if self.side != User.Alice:
            raise AssertionError('Cross-profile blocking isolation requires Alice owning Main and Work')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        rows: list[ConversationDisplay] = rx._backend.list_all_conversations()
        for profile_record, peer, blocked in (('address', User.Bob, self.expected_enabled),
                                               ('ordering_Work', User.Bob, False),
                                               ('address', self.expected_target or User.Charlie, False)):
            own     = self.required_record(self.side, profile_record)['address']
            address = self.required_record(peer, 'address')['address']
            profile = OnionPublicKeyProfile.from_onion_address(own)
            uid     = WindowUID.for_profile_contact(profile, OnionPublicKeyContact.from_onion_address(address))
            source  = tx.backend.contact_list.get_contact_by_window_uid(uid)
            target  = rx._backend.contact_list.get_contact_by_window_uid(uid)

            displays: list[ContactDisplay] = tx.backend.list_contacts(profile)

            display = next(contact for contact in displays if contact.address == address)
            matches = [row for row in rows if row.uid == uid.raw_bytes.hex()]
            if (bool(source.is_blocked) != blocked or bool(target.is_blocked) != blocked
                    or display.is_blocked != blocked or len(matches) != 1 or matches[0].is_blocked != blocked
                    or matches[0].identifier != address or matches[0].profile_pub_key != profile.public_bytes_raw.hex()):
                raise AssertionError('Blocking leaked across profile/contact identities or their display replicas')
            if self.own_address == own and self.peer_address == address:
                if tx.contacts_by_address[address] != display:
                    raise AssertionError('The selected profile displayed another route to the shared peer')
                if (tx.send_button.isEnabled() != (not blocked)
                        or tx.message_input.isEnabled() != (not blocked)
                        or tx.file_button.isEnabled() != (not blocked)
                        or rx._conversation_state.active_uid != uid.raw_bytes.hex()):
                    raise AssertionError("The selected route inherited another profile's composer or Receiver identity")
        self.finish_command()

    def check_unrelated_blocking(self) -> None:
        """Keep the blocked peer's restrictions independent of the other contact's settings."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        own     = self.required_record(self.side, 'address')['address']
        profile = OnionPublicKeyProfile.from_onion_address(own)

        rows: list[ConversationDisplay] = rx._backend.list_conversations()
        if self.side != User.Alice or self.expected_target not in (User.Charlie, User.Chuck, User.David):
            raise AssertionError('Blocking isolation requires Alice and an unrelated named peer')
        for peer, blocked in ((User.Bob, self.expected_enabled), (self.expected_target, False)):
            address = self.required_record(peer, 'address')['address']
            uid     = WindowUID.for_profile_contact(profile, OnionPublicKeyContact.from_onion_address(address))
            source  = tx.backend.contact_list.get_contact_by_window_uid(uid)
            target  = rx._backend.contact_list.get_contact_by_window_uid(uid)
            matches = [row for row in rows if row.uid == uid.raw_bytes.hex()]
            if (bool(source.is_blocked) != blocked or bool(target.is_blocked) != blocked
                    or tx.contacts_by_address[address].is_blocked != blocked
                    or len(matches) != 1 or matches[0].is_blocked != blocked
                    or matches[0].identifier != address or matches[0].profile_pub_key != profile.public_bytes_raw.hex()):
                raise AssertionError('Blocking leaked between the original peer and an unrelated contact')
        if not tx.message_input.isEnabled() or not tx.file_button.isEnabled() or not tx.send_button.isEnabled():
            raise AssertionError('The unrelated contact lost its writable composer or attachments')
        self.finish_command()

    def check_restored_blocking(self) -> None:
        """Reselect the blocked contact and check that its saved restrictions still apply."""
        tx      = self.window.transmitter._conversation_page
        contact = tx.backend.contact_list.get_contact_by_window_uid(self.blocking_contact_uid())

        self.own_address  = contact.profile_pub_key.onion_address
        self.peer_address = contact.onion_pub_key.onion_address
        self.click_profile(contact.profile_pub_key.public_bytes_raw.hex())
        self._click_settings_recipient(contact.onion_pub_key.onion_address)

        def wait_for_blocking() -> None:
            """Check saved restrictions after Receiver acknowledges the explicit conversation selection."""
            self.wait('persisted blocking on Source, Receiver, and the actual Relay scheduler',
                      lambda: self.contact_blocking_matches(True) and self.blocking_relay_events() == ['Blocked'],
                      confirmed)

        def confirmed() -> None:
            """Reopen the real settings and inverse menu after all three programs confirm blocking."""
            if tx.file_button.isEnabled() or tx.message_input.toPlainText() or tx.is_editing_message:
                raise AssertionError('The blocked contact became writable again')
            popover = self.open_blocking_settings()
            self.close_blocking_settings(popover)
            menu = self.open_blocking_menu()
            QTest.keyClick(menu, Qt.Key.Key_Escape)
            self.finish_command()

        uid = self.blocking_contact_uid().raw_bytes.hex()
        self.wait('original blocked conversation selected on both endpoints',
                  lambda: tx.selected_address == contact.onion_pub_key.onion_address
                  and self.window.receiver._conversation_page._conversation_state.active_uid == uid,
                  wait_for_blocking)

    def reject_blocked_delivery(self) -> None:
        """Attempt real composer input and reject direct backend message, edit, and file submissions."""
        tx = self.window.transmitter._conversation_page
        if not self.contact_blocking_matches(True):
            raise AssertionError('Delivery refusal requires synchronized blocking')
        if tx.is_editing_message or tx.file_button.isEnabled():
            raise AssertionError('Blocking retained the active editor or enabled attachments')
        if tx.conversation_pane.composer.cancel_edit_button.isVisible():
            raise AssertionError('Blocking left the canceled editor visible')
        before   = {name: tuple(rows) for name, rows in self.direct_edit_rows().items()}
        original = tx.sent_message(tx.selected_address,
                                   next(row.message_id for row in before['tx_live']
                                        if row.content == self.expected_text))
        if original is None:
            raise AssertionError('The previously delivered edit target disappeared')

        QTest.keyClicks(tx.message_input, 'blocked keyboard input')
        QTest.keyClick(tx.message_input, Qt.Key.Key_Return)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        QTest.mouseClick(tx.file_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText() or any(isinstance(widget, QFileDialog) and widget.isVisible()
                                          for widget in QApplication.topLevelWidgets()):
            raise AssertionError('Blocked controls accepted input or opened an attachment picker')
        self.click_message_action('Edit')
        if tx.is_editing_message or tx.message_input.toPlainText():
            raise AssertionError('A blocked conversation reopened an editable composer')

        path = Path.cwd() / self.expected_file_name
        path.write_bytes(FILE_BYTES)
        backend: OutboundDeliveryBackend = tx.backend

        recipient = tx.backend_recipient(tx.selected_address)
        missing   = self.expected_missing
        if not isinstance(missing, str) or not missing:
            raise AssertionError('The blocked message probe must contain nonempty plaintext')
        refused: str = missing
        attempts: tuple[tuple[str, Callable[[], object]], ...] = (
            ('message', lambda: backend.send_message(recipient, refused)),
            ('edit', lambda: backend.edit_message(recipient, original, self.expected_keep)),
            ('file', lambda: backend.send_file(recipient, str(path))),
        )
        for kind, submit in attempts:
            try:
                submit()
            except RuntimeError as error:
                if str(error) != BLOCKED_CONTACT_PLACEHOLDER:
                    raise AssertionError(f'Blocked {kind} failed for an unrelated reason') from error
            else:
                raise AssertionError(f'The backend accepted a blocked {kind}')
        if any(tuple(rows) != before[name] for name, rows in self.direct_edit_rows().items()):
            raise AssertionError('Rejected delivery changed live or encrypted message history')
        self.finish_command()

    def check_blocked_incoming(self) -> None:
        """Keep queued peer messages, edits, and files out of every Receiver history while blocked."""
        if not self.contact_blocking_matches(True):
            raise AssertionError('Incoming refusal requires synchronized blocking')
        rx      = self.window.receiver._conversation_page
        sources = (rx._conversation_state.live_messages_by_uid.get(self.contact_uid(), []),
                   rx._conversation_state.rendered_messages, self.persisted_messages())
        for rows in sources:
            original = [row for row in rows if row.content == self.expected_text]
            if len(original) != 1 or original[0].revisions:
                raise AssertionError('A blocked peer edit replaced the original message')
            if any(row.content in (self.expected_missing, self.expected_keep) for row in rows):
                raise AssertionError('A blocked peer message or edit reached Receiver history')
            if any(row.file_name and is_stored_file_name(row.file_name, self.expected_file_name) for row in rows):
                raise AssertionError('A blocked peer file reached Receiver history')
        if any(is_stored_file_name(path.name, self.expected_file_name)
               for path in Path.cwd().rglob(f'{self.expected_file_name}.*')):
            raise AssertionError('Receiver stored a blocked peer file')
        self.finish_command()

    def check_receiver_contact_traffic_queued(self) -> None:
        """Wait for both Receiver queues to fill or to drain after delivery resumes."""
        queues = self.window.receiver._conversation_page._backend.queues

        def queues_match() -> bool:
            """Require the selected Receiver queues to agree with the expected state."""
            messages_match = bool(queues.datagram_messages.qsize()) == self.expected_enabled
            files_match    = bool(queues.datagram_mc_files.qsize()) == self.expected_enabled
            return files_match and (self.expected_setting == 'files' or messages_match)

        self.wait('Receiver message and file queues reach the expected state', queues_match, self.finish_command)

    def blocking_contact_uid(self) -> WindowUID:
        """Resolve the original full profile/contact identity independently of visible labels."""
        peer    = User.Bob if self.side == User.Alice else User.Alice
        own     = self.required_record(self.side, 'address')['address']
        address = self.required_record(peer, 'address')['address']
        return WindowUID.for_profile_contact(OnionPublicKeyProfile.from_onion_address(own),
                                             OnionPublicKeyContact.from_onion_address(address))

    def blocking_relay_events(self) -> list[str]:
        """Read only this contact's completed block/unblock acknowledgements from the actual scheduler."""
        uid = self.blocking_contact_uid()
        contact = self.window.transmitter._conversation_page.backend.contact_list.get_contact_by_window_uid(uid)
        short = contact.onion_pub_key.short_address
        events: list[str] = []
        for line in self.window.relay._log.toPlainText().splitlines():
            for action in ('Blocked', 'Unblocked'):
                if line.endswith(f' - {action} {short}'):
                    events.append(action)
        return events

    def contact_blocking_matches(self, blocked: bool) -> bool:
        """Check Source and Receiver stores, display replicas, selected identities, and visible controls."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        uid      = self.blocking_contact_uid()
        source   = tx.backend.contact_list.get_contact_by_window_uid(uid)
        receiver = rx._backend.contact_list.get_contact_by_window_uid(uid)
        address  = source.onion_pub_key.onion_address
        profile  = source.profile_pub_key.public_bytes_raw.hex()
        if (bool(source.is_blocked) != blocked or bool(receiver.is_blocked) != blocked
                or tx.contacts_by_address[address].is_blocked != blocked):
            return False
        rows: list[ConversationDisplay] = rx._backend.list_conversations()

        matches = [row for row in rows if row.uid == uid.raw_bytes.hex()]
        if (len(matches) != 1 or matches[0].is_blocked != blocked
                or matches[0].identifier != address or matches[0].profile_pub_key != profile):
            return False
        if (tx.selected_address != address or rx._conversation_state.active_uid != uid.raw_bytes.hex()
                or not any(row.active and row.profile_pub_key == profile for row in tx.backend.list_profiles())
                or not any(row.active and row.profile_pub_key == profile for row in rx._backend.list_profiles())):
            raise AssertionError('Blocking changed the original owning profile or selected Receiver contact UID')
        tx_items = [tx.contacts_widget.item(index) for index in range(tx.contacts_widget.count())
                    if tx.contacts_widget.item(index).data(Qt.ItemDataRole.UserRole) == address]
        rx_items = [rx._conversations.item(index) for index in range(rx._conversations.count())
                    if rx._conversations.item(index).data(Qt.ItemDataRole.UserRole) == uid.raw_bytes.hex()]
        title = ('🛇 ' if blocked else '') + source.nick.value
        if (len(tx_items) != 1 or len(rx_items) != 1
                or tx_items[0].data(RecipientListDelegate.TITLE_ROLE) != title
                or rx_items[0].data(ReceiverProfileListDelegate.TITLE_ROLE) != title
                or tx.conversation_title.text() != title or rx._conversation_title.text() != title):
            return False
        placeholder = BLOCKED_CONTACT_PLACEHOLDER if blocked else ('Editing message' if tx.is_editing_message else 'Message')
        return bool(tx.send_button.isEnabled() == (not blocked)
                    and tx.message_input.isEnabled() == (not blocked and tx.active_contact_settings_card is None)
                    and tx.message_input.placeholderText() == placeholder)

    def open_blocking_settings(self) -> ContactSettingsCard:
        """Open the selected contact's actual settings and require the confirmed blocking state."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover: O[ContactSettingsCard] = tx._contact_settings_card
        if popover is None or not popover.isVisible() or popover.contact_address != tx.selected_address:
            raise AssertionError('Contact Settings did not open for the original contact')
        current = tx.contacts_by_address[tx.selected_address].is_blocked
        if popover._block_contact_toggle.isChecked() != current:
            raise AssertionError('Reopened Contact Settings displayed an unconfirmed blocking draft')
        return popover

    @staticmethod
    def close_blocking_settings(popover: ContactSettingsCard) -> None:
        """Cancel the actual settings form through its visible button."""
        buttons = [button for button in popover.findChildren(QPushButton) if button.text() == 'Cancel']
        if len(buttons) != 1:
            raise AssertionError('Contact Settings had no unique Cancel button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        confirmation = popover._cancel_popover
        if confirmation is not None:
            if not confirmation.isVisible():
                raise AssertionError('Contact settings discard confirmation was not visible')
            QTest.mouseClick(confirmation.yes_button, Qt.MouseButton.LeftButton)

    def open_blocking_menu(self) -> QMenu:
        """Open the exact account's conversation menu and require the enabled inverse transition."""
        tx      = self.window.transmitter._conversation_page
        address = tx.selected_address
        items   = [tx.contacts_widget.item(index) for index in range(tx.contacts_widget.count())
                   if tx.contacts_widget.item(index).data(Qt.ItemDataRole.UserRole) == address]
        if len(items) != 1:
            raise AssertionError('Blocking context menu target had no unique address row')
        view = tx.contacts_widget
        view.scrollToItem(items[0])
        point = view.visualItemRect(items[0]).center()
        QApplication.sendEvent(view.viewport(), QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                                                  view.viewport().mapToGlobal(point)))
        blocked = tx.contacts_by_address[address].is_blocked
        label   = 'Unblock Contact' if blocked else 'Block Contact'
        inverse = 'Block Contact' if blocked else 'Unblock Contact'

        child_menus: list[QMenu] = tx.findChildren(QMenu)
        menus = [menu for menu in child_menus if menu.isVisible()
                 and any(action.text() == label for action in menu.actions())]
        if len(menus) != 1:
            raise AssertionError('Conversation context menu had no inverse blocking action')
        actions = [action for action in menus[0].actions() if action.text() == label]
        if len(actions) != 1 or not actions[0].isEnabled() or any(a.text() == inverse for a in menus[0].actions()):
            raise AssertionError('Conversation context menu offered the wrong blocking transition')
        return menus[0]

    def reject_blocking_authentication(self) -> None:
        """Deny and cancel a real block or unblock without changing any delivery policy."""
        tx      = self.window.transmitter._conversation_page
        before  = bool(tx.contacts_by_address[tx.selected_address].is_blocked)
        events  = self.blocking_relay_events()

        popover : O[ContactSettingsCard] = None
        if not tx.backend.settings.auth_block_contact or before == self.expected_enabled:
            raise AssertionError('Blocking authentication requires an enabled policy and an inverse transition')

        def unchanged() -> None:
            """Check the stored blocking settings and the Relay scheduler before authorization."""
            if not self.contact_blocking_matches(before) or self.blocking_relay_events() != events:
                raise AssertionError('Blocking or unblocking changed delivery policy before authorization')
            if before:
                try:
                    tx.backend.send_message(self.peer_address, 'refused while unblocking is unauthorized')
                except RuntimeError as error:
                    if str(error) != BLOCKED_CONTACT_PLACEHOLDER:
                        raise AssertionError('Blocked delivery failed for an unrelated reason') from error
                else:
                    raise AssertionError('Pending unblock authentication enabled backend message delivery')

        if self.expected_method == 'settings':
            settings_card = self.open_blocking_settings()
            popover       = settings_card
            settings_card._scroll.ensureWidgetVisible(settings_card._block_contact_toggle)
            QTest.mouseClick(settings_card._block_contact_toggle, Qt.MouseButton.LeftButton)
            unchanged()
            QTest.mouseClick(settings_card.save_button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'menu':
            menu   = self.open_blocking_menu()
            label  = 'Block Contact' if self.expected_enabled else 'Unblock Contact'
            action = next(action for action in menu.actions() if action.text() == label)
            QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
        else:
            raise AssertionError('Blocking authentication requires a Settings or menu action')
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Blocking or unblocking did not request the required password')
        if [label.text() for label in auth.change_names] != ['Block contact']:
            raise AssertionError('The password prompt did not identify the blocking change')
        unchanged()
        QTest.keyClicks(auth.password_input, 'incorrect-block-contact-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not auth or not auth.status_label.text():
            raise AssertionError('The wrong blocking password was accepted or its error was hidden')
        unchanged()
        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        unchanged()
        if popover is not None:
            if not popover.isVisible() or popover.is_blocked != self.expected_enabled:
                raise AssertionError('Canceling authentication lost the unsaved blocking draft')
            self.close_blocking_settings(popover)
        self.wait('canceled blocking authentication leaves every program unchanged',
                  lambda: self.contact_blocking_matches(before) and self.blocking_relay_events() == events,
                  self.finish_command)

    def change_contact_blocking(self) -> None:
        """Cancel or commit settings/menu changes and wait for independently confirmed state on all programs."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        address = tx.selected_address

        before: ContactDisplay = tx.contacts_by_address[address]

        uid = self.blocking_contact_uid().raw_bytes.hex()

        conversations: list[ConversationDisplay] = rx._backend.list_conversations()

        rx_before = next(row for row in conversations if row.uid == uid)
        events    = self.blocking_relay_events()
        draft     = tx.message_input.toPlainText()
        if before.is_blocked == self.expected_enabled or not self.contact_blocking_matches(before.is_blocked):
            raise AssertionError('Blocking transition did not start from the opposite synchronized state')
        cancel   = self.expected_value in ('cancel', 'dismiss')
        expected = before.is_blocked if cancel else self.expected_enabled

        def confirmed() -> None:
            """Preserve unrelated preferences and verify both UI entry points show the stored settings."""
            current: ContactDisplay = tx.contacts_by_address[address]

            current_conversations: list[ConversationDisplay] = rx._backend.list_conversations()

            rx_current = next(row for row in current_conversations if row.uid == uid)
            if current != replace(before, is_blocked=expected) or rx_current != replace(rx_before, is_blocked=expected):
                raise AssertionError('Blocking changed contact identity, ordering, keys, or an unrelated preference')
            expected_draft = '' if expected else draft
            if tx.message_input.toPlainText() != expected_draft:
                raise AssertionError('Canceled blocking changed the draft, or a blocked composer retained writable text')
            reopened_settings = self.open_blocking_settings()
            self.close_blocking_settings(reopened_settings)
            reopened_menu = self.open_blocking_menu()
            QTest.keyClick(reopened_menu, Qt.Key.Key_Escape)
            self.finish_command()

        def wait_for_state() -> None:
            """Require a fresh scheduler acknowledgement for commits and no acknowledgement for cancellations."""
            wanted_events = events if cancel else events + ['Blocked' if expected else 'Unblocked']
            self.wait('blocking synchronized on Source, Receiver, and actual Relay scheduler',
                      lambda: self.contact_blocking_matches(expected) and self.blocking_relay_events() == wanted_events,
                      confirmed)

        if self.expected_method == 'settings' and self.expected_value in ('cancel', 'save'):
            popover = self.open_blocking_settings()
            saved   = QSignalSpy(popover.save_requested)
            popover._scroll.ensureWidgetVisible(popover._block_contact_toggle)
            QTest.mouseClick(popover._block_contact_toggle, Qt.MouseButton.LeftButton)
            changes = [(change.name, change.previous, change.new) for change in popover.protected_setting_changes()]
            expected_change = ('Block contact', 'On' if before.is_blocked else 'Off',
                               'On' if self.expected_enabled else 'Off')
            if popover.is_blocked != self.expected_enabled or changes != [expected_change]:
                raise AssertionError('Blocking toggle did not remain an isolated settings draft')

            def submit_settings() -> None:
                """Require draft-only state before clicking Save or Cancel."""
                if (saved.count() or not self.contact_blocking_matches(before.is_blocked)
                        or self.blocking_relay_events() != events):
                    raise AssertionError('Changing the settings toggle committed blocking before Save')
                if cancel:
                    self.close_blocking_settings(popover)
                else:
                    QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
                    if tx.backend.settings.auth_block_contact:
                        self.authenticate_history_action()
                if saved.count() != (0 if cancel else 1) or tx._contact_settings_card is not None:
                    raise AssertionError('Contact Settings did not cancel or save exactly once and close')
                self.later(wait_for_state)

            self.later(submit_settings)
        elif self.expected_method == 'menu' and self.expected_value in ('dismiss', 'apply'):
            menu   = self.open_blocking_menu()
            label  = 'Block Contact' if self.expected_enabled else 'Unblock Contact'
            action = next(action for action in menu.actions() if action.text() == label)

            triggered = QSignalSpy(action.triggered)
            if cancel:
                QTest.keyClick(menu, Qt.Key.Key_Escape)
            else:
                QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
            if triggered.count() != (0 if cancel else 1):
                raise AssertionError('Conversation menu did not dismiss or apply its blocking action exactly once')
            if not cancel and tx.backend.settings.auth_block_contact:
                self.authenticate_history_action()
            self.later(wait_for_state)
        else:
            raise AssertionError('Unknown contact-blocking UI transition')
