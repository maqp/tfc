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

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.statics import KexStatus, KexMethod
from src.database.db_logs import MessageLog
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX, PSK_IMPORT_PENDING_PLACEHOLDER
from tests.end_to_end.common.settings_steps import SettingsSteps
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import MsgDir, User


def forwarding_history_snapshot(histories: Mapping[str, Sequence[MessageHistoryDisplay | MessageDisplay]]) -> str:
    """Pin all populated conversations without depending on the selected transcript."""
    snapshot = {}
    for selector, rows in sorted(histories.items()):
        if not rows:
            continue
        messages = []
        for row in rows:
            revisions = [(revision.content, revision.timestamp.isoformat()) for revision in row.revisions]
            messages.append((row.message_id.hex(), row.timestamp.isoformat(), row.content,
                             row.whisper, row.delete_at, row.is_from_user, revisions))
        snapshot[selector] = messages
    return json.dumps(snapshot)


# noinspection PyProtectedMember
class ForwardingSteps(SettingsSteps):
    """Drive forwarding selection and verify the boundary between copying and sending."""

    def create_pending_forwarding_contact(self) -> None:
        """Start a real exchange without completing the peer's key installation."""
        if self.expected_method not in ('hybrid', 'psk'):
            raise AssertionError('Pending forwarding contact requires Hybrid or PSK')
        self.open_contact_setup(continuation=self.enter_pending_forwarding_contact)

    def enter_pending_forwarding_contact(self) -> None:
        """Choose the requested profile and peer account through the contact form."""
        tx = self.window.transmitter._conversation_page
        profile_id, address = self.forwarding_destination()

        owner       = next(profile for profile in tx.backend.list_profiles() if profile.profile_pub_key == profile_id)
        profile_key = OnionPublicKeyProfile.from_onion_address(owner.onion_address)
        selection   = tx._profile_selection_dialog
        if selection is None:
            raise AssertionError('Pending contact profile choice was missing')
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        index = selection.profile_combo.findData(profile_id)
        if index < 0:
            raise AssertionError('Requested profile was missing from pending contact choices')
        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Pending contact address form was missing')
        QApplication.clipboard().setText(address)
        QTest.keyClick(form._address._fields[0], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(form._nick, self.expected_target.title())
        form._kex_type.setCurrentText(KexMethod.PSK if self.expected_method == 'psk' else KexMethod.MLKEM1024_X448)
        if not form.can_submit:
            raise AssertionError('Pending contact form rejected the peer address')
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        if self.expected_method == 'psk':
            self.wait('PSK disclaimer for the pending destination',
                      lambda: tx.active_key_exchange_dialog is not None
                      and tx.active_key_exchange_dialog.windowTitle() == 'PSK Disclaimer',
                      self.export_pending_forwarding_psk)
        else:
            self.wait('unfinished hybrid destination in the stored contact list',
                      lambda: tx.active_key_exchange_dialog is not None
                      and any(contact.address == address and contact.kex_status == KexStatus.PUB_KEY_PENDING
                              for contact in tx.backend.list_contacts(profile_key)), self.finish_command)

    def export_pending_forwarding_psk(self) -> None:
        """Export the real PSK file and deliver its local key to Receiver."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx._psk_disclaimer_proceed_button, Qt.MouseButton.LeftButton)
        dialog = tx.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('Pending PSK export form was missing')
        QTest.mouseClick(dialog._file_export_radio, Qt.MouseButton.LeftButton)
        if not dialog._file_export_radio.isChecked():
            raise AssertionError('Pending PSK export did not select Removable media')
        export_dir = self.shared / f'{self.side}-forwarding-psk-media'
        export_dir.mkdir()
        password = 'test-only-pending-forwarding-PSK-password'
        QTest.keyClicks(dialog._password, password)
        QTest.keyClicks(dialog._password_confirm, password)
        dialog._directory.setText(str(export_dir))
        if not dialog._generate_psk_button.isEnabled():
            raise AssertionError('Pending PSK export was unavailable')
        QTest.mouseClick(dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        if dialog._psk_display is None or not Path(dialog._psk_display.file_path).is_file():
            raise AssertionError('Pending PSK did not export its encrypted media file')

        def confirmation_ready() -> bool:
            """Wait for the confirmation belonging to this profile and destination."""
            state = self.window.receiver._conversation_page._conversation_state

            _, address = self.forwarding_destination()
            return any(row.identifier == address and uid in state.confirmation_code_by_uid
                       and 'Confirmation code (to Transmitter):' in state.confirmation_code_by_uid[uid].content
                       for uid, row in state.conversations_by_uid.items())

        self.wait('local Receiver confirmation for the exported pending PSK',
                  confirmation_ready, self.confirm_pending_forwarding_psk)

    def confirm_pending_forwarding_psk(self) -> None:
        """Confirm local export while deliberately leaving the peer PSK unimported."""
        tx      = self.window.transmitter._conversation_page
        state   = self.window.receiver._conversation_page._conversation_state
        message = state.confirmation_code_by_uid[self.forwarding_uid()]
        dialog  = tx.active_key_exchange_dialog
        QTest.keyClicks(dialog._receiver_confirmation_code, message.content.rsplit(':', 1)[1].strip())
        if dialog.result() != QDialog.DialogCode.Accepted:
            raise AssertionError('Pending PSK export did not accept its own Receiver confirmation')
        _, address = self.forwarding_destination()
        self.wait('destination awaiting the peer Receiver PSK import',
                  lambda: tx.contact_waiting_for_receiver_psk(address), self.finish_command)

    def set_forwarding_contact_blocked(self) -> None:
        """Save and synchronize contact blocking through its ordinary settings popover."""
        tx = self.window.transmitter._conversation_page
        profile_id, address = self.forwarding_destination()

        owner       = next(profile for profile in tx.backend.list_profiles() if profile.profile_pub_key == profile_id)
        profile_key = OnionPublicKeyProfile.from_onion_address(owner.onion_address)

        self.click_profile(profile_id)
        self._click_settings_recipient(address)
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx.active_contact_settings_card
        if popover is None or not popover.isVisible():
            raise AssertionError('Contact blocking settings were missing')
        if popover._block_contact_toggle.isChecked() != self.expected_enabled:
            QTest.mouseClick(popover._block_contact_toggle, Qt.MouseButton.LeftButton)
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            self.authenticate_history_action()

        def synchronized() -> bool:
            """Read the blocking setting from the contact records on both endpoints."""
            rx      = self.window.receiver._conversation_page
            contact = rx._backend.contact_list.get_contact_by_address_or_nick(address, profile_key)
            return bool(tx.contacts_by_address[address].is_blocked == self.expected_enabled
                        and contact.is_blocked == self.expected_enabled)

        self.wait('forwarding destination blocking saved on both endpoints', synchronized, self.finish_command)

    def check_unavailable_forwarding(self) -> None:
        """Try the real chooser and send controls without bypassing destination policy."""
        tx    = self.window.transmitter._conversation_page
        panel = tx._forward_message_panel
        if panel is None or not panel.isVisible() or panel.message_text != self.expected_text:
            raise AssertionError('Unavailable-destination check requires the exact open forwarding source')
        profile_id, address = self.forwarding_destination()
        profiles = [panel.profiles.item(row) for row in range(panel.profiles.count())
                    if panel.profiles.item(row).data(Qt.ItemDataRole.UserRole) == profile_id]
        if len(profiles) != 1:
            raise AssertionError('Unavailable forwarding profile was missing')
        QTest.mouseClick(panel.profiles.viewport(), Qt.MouseButton.LeftButton,
                         pos=panel.profiles.visualItemRect(profiles[0]).center())
        owner       = next(profile for profile in tx.backend.list_profiles() if profile.profile_pub_key == profile_id)
        profile_key = OnionPublicKeyProfile.from_onion_address(owner.onion_address)

        contacts = [contact for contact in tx.backend.list_contacts(profile_key) if contact.address == address]
        items    = [panel.contacts.item(row) for row in range(panel.contacts.count())
                    if panel.contacts.item(row).data(Qt.ItemDataRole.UserRole) == address]
        source = self.required_record(self.side, 'forward_source')
        lock   = tx.backend.traffic_masking_target_uid
        if self.expected_setting == 'deleted':
            if contacts or items or panel.ok_button.isEnabled():
                raise AssertionError('Deleted recipient remained available in the forwarding chooser')
            QTest.mouseClick(panel.ok_button, Qt.MouseButton.LeftButton)
        elif self.expected_setting == 'hybrid':
            if len(contacts) != 1 or contacts[0].kex_status != KexStatus.PUB_KEY_PENDING or len(items) != 1:
                raise AssertionError('Expected a stored contact with an unfinished hybrid exchange')
            if Qt.ItemFlag.ItemIsEnabled in items[0].flags():
                raise AssertionError('Pending hybrid forwarding destination was selectable')
            QTest.mouseClick(panel.contacts.viewport(), Qt.MouseButton.LeftButton,
                             pos=panel.contacts.visualItemRect(items[0]).center())
            QTest.mouseClick(panel.ok_button, Qt.MouseButton.LeftButton)
            if panel.ok_button.isEnabled():
                raise AssertionError('Pending hybrid selection enabled forwarding confirmation')
        elif self.expected_setting in ('blocked', 'masking', 'psk'):
            if self.expected_setting == 'masking' and address.startswith(GROUP_SELECTOR_PREFIX):
                if address[len(GROUP_SELECTOR_PREFIX):] not in tx.groups_by_id or len(items) != 1:
                    raise AssertionError('Restricted forwarding group was missing')
            elif len(contacts) != 1 or len(items) != 1:
                raise AssertionError('Restricted forwarding destination was missing')
            if self.expected_setting == 'blocked' and not contacts[0].is_blocked:
                raise AssertionError('Forwarding destination was not actually blocked')
            if self.expected_setting == 'masking' and (lock is None or not tx.traffic_masking_blocks_recipient(address)):
                raise AssertionError('Traffic masking did not restrict this forwarding destination')
            if self.expected_setting == 'psk' and (not contacts[0].uses_psk or contacts[0].psk_available):
                raise AssertionError('Forwarding destination was not awaiting PSK import')
            QTest.mouseClick(panel.contacts.viewport(), Qt.MouseButton.LeftButton,
                             pos=panel.contacts.visualItemRect(items[0]).center())
            if not panel.ok_button.isEnabled():
                raise AssertionError('Expected a chooser selection before the normal write-policy check')
            QTest.mouseClick(panel.ok_button, Qt.MouseButton.LeftButton)
            if self.expected_setting == 'psk':
                if (tx._forward_message_panel is not panel or not panel.notice.isVisible()
                        or panel.notice.text() != 'The selected conversation is currently unavailable for messages.'
                        or tx.message_input.isEnabled() or tx.message_input.toPlainText() == self.expected_text
                        or tx.message_input.placeholderText() != PSK_IMPORT_PENDING_PLACEHOLDER):
                    raise AssertionError('Forwarding bypassed the pending PSK import composer restriction')
                draft = tx.message_input.toPlainText()
                QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
                QTest.keyClick(tx.message_input, Qt.Key.Key_Return)
                if tx.message_input.toPlainText() != draft or not tx.contact_waiting_for_receiver_psk(address):
                    raise AssertionError('Forwarding bypassed the normal PSK import requirement on Send or Enter')
            else:
                if (tx._forward_message_panel is not panel or not panel.notice.isVisible()
                        or panel.notice.text() != 'The selected conversation is currently unavailable for messages.'
                        or tx.message_input.isEnabled() or tx.send_button.isEnabled()
                        or tx.message_input.toPlainText() == self.expected_text):
                    raise AssertionError('Forwarding bypassed blocked or masking-restricted composer controls')
                QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
                if tx.backend.traffic_masking_target_uid != lock:
                    raise AssertionError('Forwarding moved the active traffic masking lock')
        else:
            raise AssertionError('Unknown unavailable forwarding destination')
        if self.forwarding_state() != self.required_record(self.side, 'forwarding_baseline'):
            raise AssertionError('An unavailable forwarding attempt changed live or saved messages')
        if tx._forward_message_panel is panel:
            QTest.mouseClick(panel.cancel_button, Qt.MouseButton.LeftButton)
        if panel.message_text:
            raise AssertionError('Closing an unavailable forwarding choice retained its captured source')
        self.click_profile(source['profile_id'])
        self._click_settings_recipient(source['selector'])
        tx.message_input.selectAll()
        QTest.keyClick(tx.message_input, Qt.Key.Key_Backspace)
        if tx.message_input.toPlainText():
            raise AssertionError('Discarding the restricted draft left text in the normal composer')
        self.check_forwarding_unsent()

    def forwarding_destination(self) -> tuple[str, str]:
        """Find the profile and recipient IDs for the established test accounts."""
        tx = self.window.transmitter._conversation_page
        if self.expected_profile == 'main':
            address  = self.required_record(self.side, 'address')['address']
            profiles = [profile for profile in tx.backend.list_profiles() if profile.onion_address == address]
            if len(profiles) != 1:
                raise AssertionError('Main forwarding profile was missing')
            profile_id = profiles[0].profile_pub_key
            record     = 'address'
        elif self.expected_profile == 'private':
            profile_id = self.required_record(self.side, 'dedicated_address')['profile_id']
            record     = 'dedicated_address'
        else:
            raise AssertionError('Forwarding requires an explicit Main or Private profile')
        if self.expected_target == 'group':
            selector = GROUP_SELECTOR_PREFIX + self.required_record(User.Alice, 'group')['id']
        elif self.expected_target == 'control':
            selector = GROUP_SELECTOR_PREFIX + self.required_record(User.Bob, 'control_group')['id']
        else:
            selector = self.required_record(self.expected_target, record)['address']
        return profile_id, selector

    def forwarding_uid(self) -> str:
        """Find the destination Receiver conversation under the exact owning profile."""
        profile_id, selector = self.forwarding_destination()

        group      = selector.startswith(GROUP_SELECTOR_PREFIX)
        identifier = selector[len(GROUP_SELECTOR_PREFIX):] if group else selector
        state      = self.window.receiver._conversation_page._conversation_state
        matches    = [uid for uid, row in state.conversations_by_uid.items()
                      if row.profile_pub_key == profile_id and row.identifier == identifier
                      and row.kind == ('group' if group else 'contact')]
        if len(matches) != 1:
            raise AssertionError('Forwarding destination had no unique Receiver conversation')
        return str(matches[0])

    def forwarding_state(self) -> dict[str, str]:
        """Read all live conversations and authenticated logs before explicit sending."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_histories = {str(uid): rows for uid, rows in tx._message_history_by_uid.items()}
        state = {'tx_messages': forwarding_history_snapshot(tx_histories),
                 'rx_messages': forwarding_history_snapshot(rx._conversation_state.live_messages_by_uid)}
        for name, backend in (('tx_log', tx.backend), ('rx_log', rx._backend)):
            entries = list(MessageLog(backend.master_key, backend.settings))
            state[name] = json.dumps([hashlib.sha256(entry).hexdigest() for entry in entries])
            state[name + '_deadlines'] = json.dumps([MessageLog.get_delete_at(entry) for entry in entries])
        return state

    def capture_forwarding_baseline(self) -> None:
        """Wait for the source delivery before pinning the no-send baseline on each installation."""
        def capture() -> bool:
            """Require the source in live and saved Receiver rows before taking snapshots."""
            rx      = self.window.receiver._conversation_page
            matches = [row for rows in rx._conversation_state.live_messages_by_uid.values()
                       for row in rows if row.content == self.expected_text]
            if len(matches) != self.expected_count:
                return False
            if self.expected_count:
                saved = rx._backend.load_message_history(self.forwarding_uid())
                if sum(row.content == self.expected_text for row in saved) != self.expected_count:
                    return False
                if self.expected_direction == MsgDir.Outgoing:
                    tx   = self.window.transmitter._conversation_page
                    log  = MessageLog(tx.backend.master_key, tx.backend.settings)
                    rows = tx.backend.load_local_message_history_from(log, tx.backend.window.message_log_selection, 0)
                    if sum(row.content == self.expected_text for row in rows) != self.expected_count:
                        return False
            publish(self.file(self.side, 'forwarding_baseline'), self.forwarding_state())
            return True

        self.wait('forwarding source delivered before the no-send snapshot', capture, self.finish_command)

    def check_forwarding_unsent(self) -> None:
        """Require every live row and physical log record to match the pre-selection baseline."""
        if self.forwarding_state() != self.required_record(self.side, 'forwarding_baseline'):
            raise AssertionError('Browsing or confirming forwarding sent a message or changed stored/live history')
        self.finish_command()

    def send_forwarding_source(self) -> None:
        """Paste exact Unicode/multiline source text and explicitly send it to the peer."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address or not tx.send_button.isEnabled() or tx.message_input.toPlainText():
            raise AssertionError('Forwarding source contact was not ready with an empty composer')
        QApplication.clipboard().setText(self.expected_text)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Pasting changed the exact forwarding source text')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_message_send(self.password_old)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('Explicit source send did not queue the exact pasted text')
        self.finish_command()

    def open_forwarding(self) -> None:
        """Open Forward through the real source menu with a previous composer draft."""
        tx = self.window.transmitter._conversation_page
        if tx.message_input.toPlainText():
            raise AssertionError('Forwarding source composer was not empty')
        QApplication.clipboard().setText(self.expected_keep)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        if tx.message_input.toPlainText() != self.expected_keep:
            raise AssertionError('Pasting changed the previous forwarding draft')
        sources = [row for row in tx._message_history_by_uid.get(tx.message_history_uid(tx.selected_address), [])
                   if row.content == self.expected_text]
        if len(sources) != 1:
            raise AssertionError('Expected one original forwarding source')
        source     = sources[0]
        profile_id = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        publish(self.file(self.side, 'forward_source'),
                {'selector': str(tx.selected_address), 'profile_id': profile_id, 'draft': self.expected_keep,
                 'message_id': source.message_id.hex(), 'timestamp': source.timestamp.isoformat(), 'content': source.content,
                 'delete_at': str(source.delete_at), 'whisper': str(source.whisper),
                 'revisions': json.dumps([(revision.content, revision.timestamp.isoformat()) for revision in source.revisions])})
        self.click_message_action('Forward')
        panel = tx._forward_message_panel
        if (panel is None or not panel.isVisible() or panel.message_text != self.expected_text
                or panel.delete_at != source.delete_at):
            raise AssertionError('Forward did not open with the exact source text')
        if panel.ok_button.isEnabled() or panel.contacts.currentItem() is not None:
            raise AssertionError('Forwarding did not require an explicit destination choice')
        self.finish_command()

    def choose_forwarding_destination(self) -> None:
        """Browse profile/contact rows, then confirm an exact unsent copy in its composer."""
        tx    = self.window.transmitter._conversation_page
        panel = tx._forward_message_panel
        if panel is None or not panel.isVisible():
            raise AssertionError('Forwarding chooser was not open')
        profile_id, selector = self.forwarding_destination()
        profile_items = [panel.profiles.item(row) for row in range(panel.profiles.count())
                         if panel.profiles.item(row).data(Qt.ItemDataRole.UserRole) == profile_id]
        if len(profile_items) != 1:
            raise AssertionError('Forwarding profile row was missing')
        QTest.mouseClick(panel.profiles.viewport(), Qt.MouseButton.LeftButton,
                         pos=panel.profiles.visualItemRect(profile_items[0]).center())
        if panel.contacts.currentItem() is not None or panel.ok_button.isEnabled():
            raise AssertionError('Browsing a profile preselected a forwarding destination')
        recipients = [panel.contacts.item(row) for row in range(panel.contacts.count())
                      if panel.contacts.item(row).data(Qt.ItemDataRole.UserRole) == selector]
        if len(recipients) != 1 or Qt.ItemFlag.ItemIsEnabled not in recipients[0].flags():
            raise AssertionError('Forwarding destination was missing or unavailable')
        QTest.mouseClick(panel.contacts.viewport(), Qt.MouseButton.LeftButton,
                         pos=panel.contacts.visualItemRect(recipients[0]).center())
        source = self.required_record(self.side, 'forward_source')
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if (not panel.ok_button.isEnabled() or active != source['profile_id']
                or tx.selected_address != source['selector'] or tx.message_input.toPlainText() != source['draft']):
            raise AssertionError('Browsing forwarding destinations changed the current conversation or draft')
        if self.forwarding_state() != self.required_record(self.side, 'forwarding_baseline'):
            raise AssertionError('Browsing forwarding destinations changed live or saved messages')
        QTest.mouseClick(panel.ok_button, Qt.MouseButton.LeftButton)
        # Offscreen Qt can have no active window; its remembered focus still identifies the review composer.
        if (tx._forward_message_panel is not None or panel.message_text
                or tx.selected_address != selector or not tx.selected_contact_ready
                or tx.message_input.toPlainText() != self.expected_text or self.window.focusWidget() is not tx.message_input):
            raise AssertionError('OK did not select the ready destination and copy exact text for review: '
                                 f'panel={tx._forward_message_panel!r}, captured={panel.message_text!r}, '
                                 f'selected={tx.selected_address!r}, ready={tx.selected_contact_ready!r}, '
                                 f'text={tx.message_input.toPlainText()!r}, focus={self.window.focusWidget()!r}')
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if active != profile_id:
            raise AssertionError('Forwarding activated the wrong destination profile')

        def receiver_selected() -> bool:
            """Wait for asynchronous profile selection to publish its Receiver catalogue."""
            state = self.window.receiver._conversation_page._conversation_state
            row   = state.conversations_by_uid.get(state.active_uid)
            group = selector.startswith(GROUP_SELECTOR_PREFIX)

            identifier = selector[len(GROUP_SELECTOR_PREFIX):] if group else selector
            return bool(row is not None and row.profile_pub_key == profile_id and row.identifier == identifier
                        and row.kind == ('group' if group else 'contact'))

        self.wait('confirmed forwarding destination selected on Receiver',
                  receiver_selected, self.check_forwarding_unsent)

    def cancel_forwarding(self) -> None:
        """Select a chooser destination, then dismiss it without confirming the copy."""
        tx    = self.window.transmitter._conversation_page
        panel = tx._forward_message_panel
        if panel is None or not panel.isVisible() or panel.message_text != self.expected_text:
            raise AssertionError('Expected the exact source in an open forwarding chooser')
        profile_id, selector = self.forwarding_destination()
        recipients = [panel.contacts.item(row) for row in range(panel.contacts.count())
                      if panel.contacts.item(row).data(Qt.ItemDataRole.UserRole) == selector]
        if len(recipients) != 1:
            raise AssertionError('Cancellation destination was missing from the chooser')
        QTest.mouseClick(panel.contacts.viewport(), Qt.MouseButton.LeftButton,
                         pos=panel.contacts.visualItemRect(recipients[0]).center())
        source = self.required_record(self.side, 'forward_source')
        if (not panel.ok_button.isEnabled() or tx.selected_address != source['selector']
                or tx.message_input.toPlainText() != source['draft']):
            raise AssertionError('Browsing before cancellation changed the source or draft')
        expected_selector: O[str] = source['selector']
        if self.expected_method == 'button':
            if not panel.cancel_button.isVisible() or not panel.cancel_button.isEnabled():
                raise AssertionError('Forwarding did not expose an available Cancel control')
            QTest.mouseClick(panel.cancel_button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'escape':
            QTest.keyClick(panel.contacts, Qt.Key.Key_Escape)
        elif self.expected_method == 'contact':
            self._click_settings_recipient(selector)
            expected_selector = selector
        elif self.expected_method == 'profile':
            self.click_profile(self.work_profile_id)
            profile_id        = self.work_profile_id
            expected_selector = None
        else:
            raise AssertionError('Unknown forwarding cancellation gesture')
        if (tx._forward_message_panel is not None or panel.isVisible() or panel.message_text
                or panel._expiry_timer.isActive() or tx._right_pane.currentWidget() is not tx.conversation_pane):
            raise AssertionError('Canceling or leaving forwarding retained its chooser or captured source text')
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if active != profile_id or tx.selected_address != expected_selector or tx.message_input.toPlainText() != source['draft']:
            raise AssertionError('Dismissing forwarding changed the prior draft or selected an unintended destination')
        self.check_forwarding_unsent()

    def send_preserved_forwarding_draft(self) -> None:
        """Explicitly send only the unchanged previous draft after abandoning forwarding."""
        tx = self.window.transmitter._conversation_page
        profile_id, selector = self.forwarding_destination()
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if (tx._forward_message_panel is not None or active != profile_id or tx.selected_address != selector
                or not tx.selected_contact_ready or tx.message_input.toPlainText() != self.expected_keep):
            raise AssertionError('Abandoned forwarding replaced or misrouted the previous draft')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('Explicit send did not queue the preserved previous draft')
        self.finish_command()

    def check_canceled_forward_copy_absent(self) -> None:
        """Keep the original identities across every Receiver conversation after the draft probe arrives."""
        baseline = json.loads(self.required_record(self.side, 'forwarding_baseline')['rx_messages'])
        rx       = self.window.receiver._conversation_page
        state    = rx._conversation_state

        expected : list[tuple[str, str]] = []
        live     : list[tuple[str, str]] = []
        saved    : list[tuple[str, str]] = []
        for uid, rows in baseline.items():
            expected.extend((uid, row[0]) for row in rows if row[2] == self.expected_text)
        for uid, messages in state.live_messages_by_uid.items():
            live.extend((uid, row.message_id.hex()) for row in messages if row.content == self.expected_text)
        for uid in state.conversations_by_uid:
            messages = rx._backend.load_message_history(uid)
            saved.extend((uid, row.message_id.hex()) for row in messages if row.content == self.expected_text)
        if sorted(live) != sorted(expected) or sorted(saved) != sorted(expected):
            raise AssertionError('Canceled forwarding delivered or saved its captured text in another message')
        self.check_forwarding_history()

    def send_forwarded_draft(self) -> None:
        """Send the already copied draft only through an explicit click on Send."""
        tx = self.window.transmitter._conversation_page
        profile_id, selector = self.forwarding_destination()
        active = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        if active != profile_id or tx.selected_address != selector or tx.message_input.toPlainText() != self.expected_text:
            raise AssertionError('Explicit send did not target the confirmed forwarding draft')
        if self.expected_value:
            tx.message_input.selectAll()
            QApplication.clipboard().setText(self.expected_value)
            QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
            if tx.message_input.toPlainText() != self.expected_value:
                raise AssertionError('Pasting changed the edited forwarding draft')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_message_send(self.password_old)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError(f'Explicit forwarding send did not queue the copied text: {tx._status.text()}')
        self.finish_command()

    def check_forwarded_delivery(self) -> None:
        """Require exact copies in the intended conversation and a fresh identity for the forward."""
        def matches() -> bool:
            """Check live/saved routing and exact multiplicity after the explicit send."""
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page
            _, selector = self.forwarding_destination()
            uid = self.forwarding_uid()

            sources  = [rx._conversation_state.live_messages_by_uid.get(uid, []), rx._backend.load_message_history(uid)]
            outgoing = self.expected_direction == MsgDir.Outgoing

            baseline = json.loads(self.required_record(self.side, 'forwarding_baseline')['rx_messages'])
            previous = sum(row[2] == self.expected_text for rows in baseline.values() for row in rows)
            total    = sum(row.content == self.expected_text
                           for rows in rx._conversation_state.live_messages_by_uid.values() for row in rows)
            if total > previous + 1:
                raise AssertionError('Forwarding delivered extra copies or leaked to another conversation/profile')
            if total != previous + 1:
                return False
            if outgoing:
                sources.append(tx._message_history_by_uid.get(tx.message_history_uid(selector), []))
            source = self.required_record(User.Alice, 'forward_source')
            for rows in sources:
                copies = [row for row in rows if row.content == self.expected_text and row.is_from_user == outgoing]
                if len(copies) > self.expected_count:
                    raise AssertionError('Forwarding delivered more than the explicitly sent copy')
                if len(copies) != self.expected_count:
                    return False
                if any(row.whisper or row.delete_at or row.revisions for row in copies):
                    raise AssertionError('Forwarded copy inherited private flags, expiry, or source revisions')
                if len({row.message_id for row in copies}) != self.expected_count:
                    raise AssertionError('Forwarded copy reused its original message identity')
                if self.expected_count == 1 and copies[0].message_id.hex() == source['message_id']:
                    raise AssertionError('Forwarding reused its original identity in another conversation')
            return True

        self.wait('explicitly sent forwarding copy delivered and logged in its destination', matches, self.finish_command)

    def check_forward_source(self) -> None:
        """Keep the original source row's content, identity, timestamp, and revision state unchanged."""
        source = self.required_record(self.side, 'forward_source')
        tx     = self.window.transmitter._conversation_page
        rows   = [row for row in tx._message_history_by_uid.get(tx.message_history_uid(source['selector']), [])
                if row.message_id.hex() == source['message_id']]
        if len(rows) != 1:
            raise AssertionError('Forwarding changed the original source identity or row count')
        message   = rows[0]
        revisions = json.dumps([(revision.content, revision.timestamp.isoformat()) for revision in message.revisions])
        if (message.timestamp.isoformat() != source['timestamp'] or message.content != source['content']
                or message.delete_at != int(source['delete_at']) or str(message.whisper) != source['whisper']
                or revisions != source['revisions']):
            raise AssertionError('Forwarding modified the original source message')
        self.finish_command()

    def check_forwarding_destination_policy(self) -> None:
        """Require a fresh normal copy using the destination's timer and logging policy."""
        def delivered() -> bool:
            """Read exact copies from live views and the destination's encrypted histories."""
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page
            _, selector = self.forwarding_destination()
            uid = self.forwarding_uid()

            source   = self.required_record(User.Alice, 'forward_source')
            outgoing = self.expected_direction == MsgDir.Outgoing
            live     = [row for row in rx._conversation_state.live_messages_by_uid.get(uid, [])
                        if row.content == self.expected_text and row.is_from_user == outgoing]
            if len(live) > 1:
                raise AssertionError('Forwarding delivered more than one explicit copy in the destination')
            if len(live) != 1:
                return False
            message  = live[0]
            baseline = self.required_record(self.side, 'forwarding_baseline')
            before   = json.loads(baseline['rx_messages'])
            now      = int(time.time())
            previous = sum(row[2] == self.expected_text and (not row[4] or row[4] > now)
                           for rows in before.values() for row in rows)
            total = sum(row.content == self.expected_text
                        for rows in rx._conversation_state.live_messages_by_uid.values() for row in rows)
            if total != previous + 1:
                raise AssertionError('Forwarding added extra copies or routed text to another conversation')
            if message.message_id.hex() == source['message_id'] or message.whisper or message.revisions:
                raise AssertionError('Forwarded copy inherited its source identity, whisper flag, or revisions')
            if outgoing:
                sent = [row for row in tx._message_history_by_uid.get(tx.message_history_uid(selector), [])
                        if row.message_id == message.message_id]
                if len(sent) != 1:
                    return False
                seconds  = int(self.expected_value)
                deadline = int(sent[0].timestamp.timestamp()) + seconds if seconds else 0
                if sent[0].delete_at != deadline or message.delete_at != deadline:
                    raise AssertionError('Forwarding did not use the destination timer at explicit send time')
                publish(self.file(self.side, 'forward_copy'),
                        {'message_id': message.message_id.hex(), 'delete_at': str(deadline), 'content': message.content})
            copy = self.required_record(User.Alice, 'forward_copy')
            if message.message_id.hex() != copy['message_id'] or message.delete_at != int(copy['delete_at']):
                raise AssertionError('Peer copy changed the forwarded identity or destination deadline')
            if message.delete_at == int(source['delete_at']):
                raise AssertionError('Forwarded copy reused the different source deadline')

            saved = [rx._backend.load_message_history(uid)]
            if outgoing:
                log = MessageLog(tx.backend.master_key, tx.backend.settings)
                saved.append(tx.backend.load_local_message_history_from(log, tx.backend.window.message_log_selection, 0))
            for rows in saved:
                copies = [row for row in rows if row.content == self.expected_text]
                if self.expected_enabled:
                    if len(copies) != 1:
                        return False
                    if (copies[0].message_id != message.message_id or copies[0].delete_at != message.delete_at
                            or copies[0].whisper or copies[0].revisions):
                        raise AssertionError('Saved copy inherited source history or lost its destination deadline')
                elif copies:
                    raise AssertionError('Forwarding bypassed the destination logging-disabled policy')
            if not self.expected_enabled:
                baseline = self.required_record(self.side, 'forwarding_baseline')
                current  = self.forwarding_state()
                now      = int(time.time())
                for key in ('tx_log', 'rx_log'):
                    entries   = json.loads(baseline[key])
                    deadlines = json.loads(baseline[key + '_deadlines'])
                    expected  = [entry for entry, deadline in zip(entries, deadlines, strict=True)
                                 if not deadline or deadline > now]
                    if json.loads(current[key]) != expected:
                        raise AssertionError('Unlogged forwarded copy added authenticated packet records')
            return True

        self.wait('forwarded copy delivered with destination timer, logging, and fresh history',
                  delivered, self.finish_command)

    def wait_forwarding_message_expired(self) -> None:
        """Wait for source or copy expiry while retaining unrelated histories and records."""
        if self.expected_method not in ('source', 'copy'):
            raise AssertionError('Forwarding expiry check requires a source or copy')
        record   = self.required_record(User.Alice, 'forward_source' if self.expected_method == 'source' else 'forward_copy')
        deadline = int(record['delete_at'])
        if not deadline:
            raise AssertionError('Cannot wait for expiry of an untimed forwarding message')

        def removed() -> bool:
            """Inspect every cached conversation and raw authenticated packet deadline."""
            now = int(time.time())
            if now < deadline:
                return False
            tx = self.window.transmitter._conversation_page
            rx = self.window.receiver._conversation_page

            histories = [*tx._message_history_by_uid.values(), *tx._stored_message_history_by_uid.values(),
                         *rx._conversation_state.live_messages_by_uid.values(), rx._conversation_state.rendered_messages]
            if any(row.message_id.hex() == record['message_id'] for rows in histories for row in rows):
                return False
            missing = self.missing_texts()
            for rows in histories:
                for row in rows:
                    if row.content in missing or any(revision.content in missing for revision in row.revisions):
                        raise AssertionError('Expired forwarding confirmation delivered a retained source copy')
            baseline = self.required_record(self.side, 'forwarding_baseline')
            current  = self.forwarding_state()
            for key in ('tx_messages', 'rx_messages'):
                before = json.loads(baseline[key])
                after  = json.loads(current[key])
                for selector, rows in before.items():
                    survivors = [row for row in rows if not row[4] or row[4] > now]
                    if after.get(selector, [])[:len(survivors)] != survivors:
                        raise AssertionError('Forwarding expiry changed another message or its revisions')
            for key in ('tx_log', 'rx_log'):
                if deadline in json.loads(current[key + '_deadlines']):
                    return False
                entries   = json.loads(baseline[key])
                deadlines = json.loads(baseline[key + '_deadlines'])
                survivors = [entry for entry, expiry in zip(entries, deadlines, strict=True) if not expiry or expiry > now]
                if json.loads(current[key])[:len(survivors)] != survivors:
                    raise AssertionError('Forwarding expiry rewrote or removed unrelated authenticated records')
            return True

        self.wait('forwarding message removed from all caches and physical logs on its own deadline',
                  removed, self.finish_command)

    def confirm_forwarding_after_expiry(self) -> None:
        """Leave a ready choice open and cross its real deadline before clicking OK."""
        tx     = self.window.transmitter._conversation_page
        panel  = tx._forward_message_panel
        source = self.required_record(self.side, 'forward_source')
        if panel is None or panel.delete_at != int(source['delete_at']) or not panel.delete_at:
            raise AssertionError('Expiry confirmation requires an open timed forwarding source')
        _, selector = self.forwarding_destination()

        items = [panel.contacts.item(row) for row in range(panel.contacts.count())
                 if panel.contacts.item(row).data(Qt.ItemDataRole.UserRole) == selector]
        if len(items) != 1:
            raise AssertionError('Timed forwarding destination was missing')
        QTest.mouseClick(panel.contacts.viewport(), Qt.MouseButton.LeftButton,
                         pos=panel.contacts.visualItemRect(items[0]).center())
        if not panel.ok_button.isEnabled() or self.forwarding_state() != self.required_record(self.side, 'forwarding_baseline'):
            raise AssertionError('Preparing the timed forwarding choice sent or changed a message')
        deadline = panel.delete_at
        timer    = QTimer(self.window)
        timer.setSingleShot(True)
        timer.setTimerType(Qt.TimerType.PreciseTimer)

        def confirm_expired() -> None:
            """Exercise OK's expiry guard before queued GUI expiry callbacks run."""
            # Cross the real deadline inside one Qt callback; no production timer or clock is changed.
            time.sleep(max(0.0, deadline - time.time()))
            if tx._forward_message_panel is panel:
                QTest.mouseClick(panel.ok_button, Qt.MouseButton.LeftButton, delay=0)
            if (tx._forward_message_panel is not None or panel.message_text
                    or tx.selected_address != source['selector'] or tx.message_input.toPlainText() != source['draft']
                    or tx.status_text != 'The message to forward has expired.'):
                raise AssertionError('Confirming an expired source copied text, changed drafts, or retained its chooser')
            timer.deleteLater()
            self.finish_command()

        timer.timeout.connect(lambda: self.guarded(confirm_expired))
        timer.start(max(1, int((deadline - time.time() - 0.25) * 1000)))

    def check_forwarding_history(self) -> None:
        """Keep every original live/log record unchanged while appending the sent copy."""
        def preserved() -> bool:
            """Wait for both log writers and require real multipart records when requested."""
            baseline = self.required_record(self.side, 'forwarding_baseline')
            current  = self.forwarding_state()

            for key in ('tx_messages', 'rx_messages'):
                before = json.loads(baseline[key])
                after  = json.loads(current[key])
                for selector, rows in before.items():
                    if after.get(selector, [])[:len(rows)] != rows:
                        raise AssertionError('Forwarding changed original content, identity, timestamps, or order')
            for key in ('tx_log', 'rx_log'):
                before = json.loads(baseline[key])
                after  = json.loads(current[key])
                if after[:len(before)] != before:
                    raise AssertionError('Forwarding rewrote an authenticated original log record')
                # Only Alice sent the copy; Bob appends its received packets solely to the Receiver log.
                if key == 'tx_log' and self.side != User.Alice:
                    continue
                if len(after) - len(before) < self.expected_count:
                    return False
            return True

        self.wait('forwarding preserved originals and appended the requested message packets',
                  preserved, self.finish_command)
