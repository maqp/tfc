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

import json
import time

from datetime import datetime
from pathlib import Path
from textwrap import TextWrapper
from typing import Sequence

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.backend.transmitter.queue_packet.queue_packet import MessageRequest, queue_message
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.packet_tracking import PacketStatus, PacketTrafficDirection, PacketType
from src.common.types_custom import StrPlaintextMessage
from src.database.db_logs import MessageLog
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID
from tests.end_to_end.common.e2e_settings import GUI_RENDER_TIMEOUT_SECONDS
from tests.end_to_end.common.functionality_worker import FunctionalityJourney
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import MsgDir, User


def export_contains_message(content: str, message: str) -> bool:
    """Match exact exported text, including the export's indented line wrapping."""
    if message in content:
        return True
    for line in content.splitlines():
        prefix, separator, _ = line.partition(': ')
        if not separator or not line[:2].isdigit():
            continue
        handle  = prefix + separator
        wrapper = TextWrapper(width=120, initial_indent=handle, subsequent_indent=len(handle) * ' ')
        if wrapper.fill(message) in content:
            return True
    return False


# Mixed into GroupJourney to drive visible controls and authenticated packet cases.
# noinspection PyProtectedMember
class GroupHistorySteps(FunctionalityJourney):
    """Shared group selection, settings, and history checks."""

    def group_uid(self) -> str:
        """Return the Receiver conversation UID for Friends."""
        state = self.window.receiver._conversation_page._conversation_state
        group_id = self.required_record(User.Alice, 'group')['id']
        matches = [uid for uid, entry in state.conversations_by_uid.items()
                   if entry.kind == 'group' and entry.identifier == group_id]
        if len(matches) != 1:
            raise AssertionError(f'Expected one Receiver group, found {len(matches)}')
        return matches[0]

    def control_group_uid(self) -> str:
        """Return the Receiver conversation UID for Side Room."""
        state = self.window.receiver._conversation_page._conversation_state
        group_id = self.required_record(User.Bob, 'control_group')['id']
        matches = [uid for uid, entry in state.conversations_by_uid.items()
                   if entry.kind == 'group' and entry.identifier == group_id]
        if len(matches) != 1:
            raise AssertionError('Side Room Receiver conversation was missing')
        return matches[0]

    def target_group_id(self) -> str:
        """Return the shared ID for Friends or the selected control group."""
        side, kind = (User.Bob, 'control_group') if self.expected_target == 'control' else (User.Alice, 'group')
        return self.required_record(side, kind)['id']

    def target_group_uid(self) -> str:
        """Find the Receiver conversation for the selected group."""
        group_id = self.target_group_id()
        state = self.window.receiver._conversation_page._conversation_state
        matches = [uid for uid, entry in state.conversations_by_uid.items()
                   if entry.kind == 'group' and entry.identifier == group_id]
        if len(matches) != 1:
            raise AssertionError(f'Expected one Receiver group for {group_id}')
        return matches[0]

    def group_selector_value(self) -> str:
        """Return the Transmitter recipient key for Friends."""
        tx = self.window.transmitter._conversation_page
        return tx.group_selector(self.required_record(User.Alice, 'group')['id'])

    def click_recipient(self, selector: str) -> None:
        """Choose a recipient through its visible list row."""
        tx = self.window.transmitter._conversation_page
        rows = [row for row in range(tx.contacts_widget.count())
                if str(tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole)) == selector]
        if len(rows) != 1:
            raise AssertionError(f'Expected one recipient row for {selector[:12]}')
        item = tx.contacts_widget.item(rows[0])
        QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                         pos=tx.contacts_widget.visualItemRect(item).center())

    def select_group(self) -> None:
        """Select Friends on both endpoint views."""
        self.click_recipient(self.group_selector_value())
        self.wait('group selected on both endpoints', self.group_selected, self.finish_command)

    def select_control_group(self) -> None:
        """Select Side Room on both endpoint views."""
        tx = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Bob, 'control_group')['id']
        self.click_recipient(tx.group_selector(group_id))
        self.wait('Side Room selected on both endpoints',
                  lambda: tx.selected_address == tx.group_selector(group_id)
                  and self.window.receiver._conversation_page._conversation_state.active_uid
                  == self.control_group_uid(), self.finish_command)

    def group_selected(self) -> bool:
        """Check that both endpoint views have Friends active."""
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        return tx.selected_address == self.group_selector_value() and state.active_uid == self.group_uid()

    def select_group_contact(self) -> None:
        """Select a direct contact as an independent view control."""
        address = self.required_record(self.expected_target, 'address')['address']
        self.click_recipient(address)
        self.wait('direct contact selected on both endpoints',
                  lambda: self.window.transmitter._conversation_page.selected_address == address
                  and self.window.receiver._conversation_page._conversation_state.active_uid
                  == self.contact_uid(), self.finish_command)

    def open_group_details(self):
        """Open details for the group selected in Transmitter."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != tx.group_selector(self.target_group_id()):
            raise AssertionError('Group was not selected')
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popover = tx._group_details_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Group Details did not open')
        return popover

    def save_group_option(self) -> None:
        """Save one group setting through its details popover."""
        tx = self.window.transmitter._conversation_page
        popover = self.open_group_details()
        if self.expected_setting == 'logging':
            toggle = popover._log_messages
            attribute = 'log_messages'
        elif self.expected_setting == 'unread':
            toggle = popover._notifications
            attribute = 'notifications'
        else:
            raise AssertionError(f'Unknown group setting: {self.expected_setting}')
        if toggle.isChecked() != self.expected_enabled:
            QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
        if toggle.isChecked() != self.expected_enabled:
            raise AssertionError('Group setting toggle did not change')
        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            self.authenticate_history_action()
        self.wait('group option saved on both endpoints',
                  lambda: self.group_option_saved(attribute), self.finish_command)

    def group_option_saved(self, attribute: str) -> bool:
        """Check the saved setting in Transmitter and Receiver."""
        tx = self.window.transmitter._conversation_page
        group_id = self.target_group_id()
        group = tx.groups_by_id.get(group_id)
        if group is None:
            return False
        actual_tx = getattr(group, attribute)
        if attribute == 'log_messages':
            # Receiver's encrypted-log behavior is checked by marked messages below.
            return actual_tx == self.expected_enabled
        rx = self.window.receiver._conversation_page
        entry = rx._conversation_state.conversations_by_uid.get(self.target_group_uid())
        if entry is None:
            return False
        actual_receiver = entry.show_unread_counter
        return actual_tx == self.expected_enabled and actual_receiver == self.expected_enabled

    def check_group_option(self) -> None:
        """Check the direct contact retained its own setting after a group edit."""
        tx = self.window.transmitter._conversation_page
        contact = tx.contacts_by_address[self.peer_address]
        state = self.window.receiver._conversation_page._conversation_state
        if (contact.log_messages != self.expected_enabled
                or contact.notifications != self.expected_enabled
                or state.conversations_by_uid[self.contact_uid()].show_unread_counter
                != self.expected_enabled):
            raise AssertionError('Direct contact inherited a group option')
        self.finish_command()

    def check_control_group_option(self) -> None:
        """Ensure Friends edits did not alter Side Room options."""
        tx = self.window.transmitter._conversation_page
        group = tx.groups_by_id[self.required_record(User.Bob, 'control_group')['id']]
        state = self.window.receiver._conversation_page._conversation_state
        entry = state.conversations_by_uid[self.control_group_uid()]
        if not group.log_messages or not group.notifications or not entry.show_unread_counter:
            raise AssertionError('Side Room inherited a Friends group setting')
        self.finish_command()

    def check_control_group_saved(self) -> None:
        """Require a saved Side Room message in Receiver history."""
        self.wait('Side Room message saved with Friends logging disabled',
                  lambda: sum(message.content == self.expected_text for message
                              in self.window.receiver._conversation_page._backend.load_message_history(
                                  self.control_group_uid())) == 1,
                  self.finish_command)

    def persisted_group_messages(self) -> list:
        """Load Friends messages from the encrypted Receiver log."""
        return self.window.receiver._conversation_page._backend.load_message_history(self.group_uid())

    def check_group_saved(self) -> None:
        """Require exactly one marked message in Friends history."""
        self.wait('marked group message saved in Receiver log',
                  lambda: sum(message.content == self.expected_text
                              for message in self.persisted_group_messages()) == 1,
                  self.finish_command)

    def group_edit_rows(self) -> dict[str, Sequence[MessageHistoryDisplay | MessageDisplay]]:
        """Collect the active group's live, loaded/rendered, and saved rows on both endpoints."""
        tx       = self.window.transmitter._conversation_page
        rx       = self.window.receiver._conversation_page
        selector = self.group_selector_value()
        if tx.selected_address != selector or rx._conversation_state.active_uid != self.group_uid():
            raise AssertionError('Group edit history check ran in the wrong conversation')
        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        saved  = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)
        return {
            'tx_live': tx._message_history_by_uid.get(tx.message_history_uid(selector), []),
            'tx_loaded': tx._stored_message_history_by_uid.get(tx.message_history_uid(selector), []),
            'tx_saved': saved,
            'rx_live': rx._conversation_state.live_messages_by_uid.get(self.group_uid(), []),
            'rx_rendered': rx._conversation_state.rendered_messages,
            'rx_saved': self.persisted_group_messages(),
        }

    def check_group_privacy_message(self) -> None:
        """Check each member's independent whisper or expiry policy in the active group."""
        def matches() -> bool:
            """Inspect group history, excluding unsupported timed-group composer rows."""
            sources = self.group_edit_rows()
            if self.expected_setting == 'expiry':
                sources = {name: rows for name, rows in sources.items() if name.startswith('rx_')}
            return self.privacy_message_matches(sources)

        self.wait('group message follows this author’s recipient privacy choice', matches, self.finish_command)

    def send_timed_group_message(self) -> None:
        """Deliver an authenticated timed group original and edit through real queues."""
        tx      = self.window.transmitter._conversation_page
        backend = tx.backend
        backend._prepare_outbound_recipient(tx.backend_recipient(tx.selected_address))
        timestamp = datetime.now()
        deadline  = int(timestamp.timestamp()) + 60
        original  = MessageRequest(StrPlaintextMessage(self.expected_text), timestamp=timestamp, delete_at=deadline)
        edit      = MessageRequest(StrPlaintextMessage(self.expected_keep), timestamp=timestamp,
                                   delete_at=deadline, message_id=original.message_id, is_edit=True)
        queue_message(backend.settings, backend.queues, backend.window, original)
        queue_message(backend.settings, backend.queues, backend.window, edit)
        publish(self.file(self.side, 'privacy_message'),
                {'message_id': original.message_id.hex(), 'delete_at': str(deadline)})
        self.finish_command()

    def check_retained_group_message(self) -> None:
        """Require an ignored deletion to retain the received group message and history."""
        self.wait('ignored deletion retains the received group message',
                  lambda: self.retained_message_matches(self.group_edit_rows()), self.finish_command)

    def check_deleted_group_message(self) -> None:
        """Require deletion from group displays and every member's saved history."""
        self.wait('deleted group message absent from all history sources',
                  lambda: self.message_deletion_matches(self.group_edit_rows()), self.finish_command)

    def group_outgoing_packet_ids(self, address: str) -> set[int]:
        """Read actual outgoing message copies decrypted by this sender's Receiver."""
        short_address = OnionPublicKeyContact.from_onion_address(address).short_address

        packet_ids: set[int] = set()
        for table in self.window.receiver._packet_tracking_page._tables:
            for index in range(table._model.rowCount()):
                row       = table._model.row_at(index)
                packet_id = row.packet_id
                if (packet_id is not None and row.packet_type == PacketType.MESSAGE
                        and row.direction == PacketTrafficDirection.TO and row.status == PacketStatus.RECEIVED
                        and row.src_dst == short_address):
                    packet_ids.add(packet_id)
        return packet_ids

    def capture_group_edit(self) -> None:
        """Pin every group row's metadata and the sender's multicast packet history."""
        def capture() -> bool:
            """Wait for the marked baseline in all six sources before saving it."""
            sources = self.group_edit_rows()
            matches = [row for row in sources['tx_live'] if row.content == self.expected_text]
            if len(matches) != 1:
                return False
            record = {'message_id': matches[0].message_id.hex(), 'content': self.expected_text}
            for name, rows in sources.items():
                expected = [text for text in self.expected_order
                            if not name.startswith('tx_') or text.startswith(self.side)]
                if [row.content for row in rows if row.content in self.expected_order] != expected:
                    return False
                record[name] = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                           for row in rows if row.message_id])
                text_and_revisions = []
                for row in rows:
                    if row.message_id:
                        revisions = [(revision.timestamp.isoformat(), revision.content) for revision in row.revisions]
                        text_and_revisions.append((row.message_id.hex(), row.content, revisions))
                record[f'{name}_text'] = json.dumps(text_and_revisions)
            tx = self.window.transmitter._conversation_page
            record['tx_packet_count'] = str(sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings)))
            for address in tx.groups_by_id[self.target_group_id()].member_addresses:
                record[f'to_{address}'] = json.dumps(sorted(self.group_outgoing_packet_ids(address)))
            rx = self.window.receiver._conversation_page._backend
            record['packet_count'] = str(sum(1 for _ in MessageLog(rx.master_key, rx.settings)))
            publish(self.file(self.side, 'group_edit'), record)
            return True

        self.wait('complete group edit baseline saved on all endpoints', capture, self.finish_command)

    def check_group_edit(self) -> None:
        """Wait for one edited group row after every multicast copy reaches the sender."""
        self.wait('group edit delivered once to sender and every recipient',
                  self.group_edit_matches, self.finish_command)

    def check_group_revision_view(self) -> None:
        """Open the exact group message's live or loaded revision history."""
        target = self.required_record(self.expected_target, 'group_edit')
        if self.expected_method == 'transmitter':
            # Live rows can replace stored rows when rendering the transcript.
            tx       = self.window.transmitter._conversation_page
            messages = tx.loaded_message_history(self.group_selector_value())
        else:
            source   = 'rx_rendered' if self.expected_setting == 'history' else 'rx_live'
            messages = self.group_edit_rows()[source]

        rows = [row for row in messages if row.message_id.hex() == target['message_id']]
        if len(rows) != 1:
            raise AssertionError('Group revision viewer source did not contain exactly one target message')
        self.check_message_revision_view(rows[0])

    def check_unsubmitted_group_edit(self) -> None:
        """Require unchanged group histories and encrypted logs after canceling an edit."""
        baseline = self.required_record(self.side, 'group_edit')
        for name, rows in self.group_edit_rows().items():
            metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                   for row in rows if row.message_id])
            if metadata != baseline[name]:
                raise AssertionError(f'An unsubmitted group edit changed message metadata in {name}')
            text_and_revisions = []
            for row in rows:
                if row.message_id:
                    revisions = [(revision.timestamp.isoformat(), revision.content) for revision in row.revisions]
                    text_and_revisions.append((row.message_id.hex(), row.content, revisions))
            if json.dumps(text_and_revisions) != baseline[f'{name}_text']:
                raise AssertionError(f'An unsubmitted group edit changed text or revisions in {name}')
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        tx_count = sum(1 for _ in MessageLog(tx.backend.master_key, tx.backend.settings))
        rx_count = sum(1 for _ in MessageLog(rx._backend.master_key, rx._backend.settings))
        if tx_count != int(baseline['tx_packet_count']) or rx_count != int(baseline['packet_count']):
            raise AssertionError('An unsubmitted group edit added encrypted log packets')
        for address in tx.groups_by_id[self.target_group_id()].member_addresses:
            previous: list[int] = json.loads(baseline[f'to_{address}'])
            if self.group_outgoing_packet_ids(address) != set(previous):
                raise AssertionError('An unsubmitted group edit sent a multicast copy')
        if not isinstance(self.expected_missing, str) or not self.expected_missing:
            raise AssertionError('Expected the nonempty discarded group replacement text')
        for view in (tx.message_view, rx._messages):
            if self.expected_missing in view.toPlainText() or 'Edited' in view.toPlainText():
                raise AssertionError('An unsubmitted group edit appeared in a transcript')
        self.finish_command()

    def group_edit_matches(self) -> bool:
        """Compare row/revision identity, packet delivery, and rendered/logged replacement text."""
        baseline = self.required_record(self.side, 'group_edit')
        target   = self.required_record(self.expected_target, 'group_edit')
        outgoing = self.expected_direction == MsgDir.Outgoing
        for name, rows in self.group_edit_rows().items():
            metadata = json.dumps([(row.message_id.hex(), row.timestamp.isoformat())
                                   for row in rows if row.message_id])
            if metadata != baseline[name]:
                raise AssertionError(f'Group edit changed row identities, positions, or timestamps in {name}')
            expected = [text for text in self.expected_order
                        if not name.startswith('tx_') or text.startswith(self.side)]
            if [row.content for row in rows if row.content in self.expected_order] != expected:
                return False
            matches = [row for row in rows if row.message_id.hex() == target['message_id']]
            if name.startswith('tx_') and not outgoing:
                if matches:
                    raise AssertionError('Incoming group edit leaked into Transmitter outgoing history')
                continue
            if len(matches) != 1 or matches[0].content != self.expected_text:
                return False
            message = matches[0]
            if message.is_from_user != outgoing or message.delete_at:
                raise AssertionError('Group edit changed the original direction or untimed privacy metadata')
            if [revision.content for revision in message.revisions] != [target['content'], self.expected_text]:
                raise AssertionError('Group edit omitted or duplicated its original/edit revisions')
        if outgoing:
            tx = self.window.transmitter._conversation_page
            for address in tx.groups_by_id[self.target_group_id()].member_addresses:
                previous: list[int] = json.loads(baseline[f'to_{address}'])
                if not self.group_outgoing_packet_ids(address) - set(previous):
                    return False
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        packet_count = sum(1 for _ in MessageLog(rx._backend.master_key, rx._backend.settings))
        if packet_count < int(baseline['packet_count']) + self.expected_count:
            return False
        for view, expected in ((tx.message_view, [text for text in self.expected_order if text.startswith(self.side)]),
                               (rx._messages, self.expected_order)):
            displayed = view.toPlainText()
            if target['content'] in displayed or any(displayed.count(text) != 1 for text in expected):
                return False
            positions = [displayed.index(text) for text in expected]
            if positions != sorted(positions):
                raise AssertionError('Group edit moved a row in the displayed transcript')
        return True

    def check_group_timer_isolation(self) -> None:
        """Check that contact timers never expire group rows or their saved history."""
        self.wait('untimed group messages retained through direct-message expiry',
                  self.group_timer_isolation_matches, self.finish_command)

    def group_timer_isolation_matches(self) -> bool:
        """Inspect group caches/logs and inactive direct caches without filtering expiry."""
        deadline = int(self.expected_value)
        now      = int(time.time())
        if deadline and now < deadline:
            return False
        if not self.self_destruct_timer_matches(60):
            raise AssertionError('Direct contact timers changed during the group isolation check')
        tx    = self.window.transmitter._conversation_page
        rx    = self.window.receiver._conversation_page
        state = rx._conversation_state

        selector = self.group_selector_value()
        if tx.selected_address != selector or state.active_uid != self.group_uid():
            raise AssertionError('Group was not active during direct-message expiry')
        tx_log = MessageLog(tx.backend.master_key, tx.backend.settings)
        rx_log = MessageLog(rx._backend.master_key, rx._backend.settings)
        saved  = tx.backend.load_local_message_history_from(tx_log, tx.backend.window.message_log_selection, 0)

        tx_histories = (tx._message_history_by_uid.get(tx.message_history_uid(selector), []),
                        tx._stored_message_history_by_uid.get(tx.message_history_uid(selector), []), saved)
        rx_histories = (state.live_messages_by_uid.get(self.group_uid(), []),
                        state.rendered_messages, self.persisted_group_messages())
        own_text = self.expected_keep or self.expected_order[0 if self.side == User.Alice else 1]
        for histories, texts in ((tx_histories, [own_text]), (rx_histories, self.expected_order)):
            for messages in histories:
                for text in texts:
                    matches = [row for row in messages if row.content == text]
                    if len(matches) != 1:
                        return False
                    message = matches[0]
                    if message.delete_at or message.is_from_user != (text == own_text):
                        raise AssertionError('Group message inherited a direct timer or the wrong direction')
                    if deadline and int(message.timestamp.timestamp()) + 60 > now:
                        raise AssertionError('Group retention was checked before a full contact TTL elapsed')
        if own_text not in tx.message_view.toPlainText():
            return False
        if any(text not in rx._messages.toPlainText() for text in self.expected_order):
            return False
        if not deadline:
            return True

        # Keep Friends active so this checks automatic cleanup of inactive direct caches.
        missing = self.missing_texts()
        direct_histories = (tx._message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                            tx._stored_message_history_by_uid.get(tx.message_history_uid(self.peer_address), []),
                            state.live_messages_by_uid.get(self.contact_uid(), []), self.persisted_messages())
        for messages in direct_histories:
            if any(row.content in missing for row in messages):
                return False
        for log in (tx_log, rx_log):
            if any(MessageLog.get_delete_at(entry) for entry in log):
                return False
        return True

    def check_group_unsaved(self) -> None:
        """Ensure the marked message was excluded from Friends history."""
        if any(message.content == self.expected_text for message in self.persisted_group_messages()):
            raise AssertionError('Group message was saved while group logging was off')
        self.finish_command()

    def check_group_unread(self) -> None:
        """Wait for the expected Friends unread count."""
        state = self.window.receiver._conversation_page._conversation_state
        self.wait('group unread count',
                  lambda: state.unread_by_uid.get(self.group_uid(), 0) == self.expected_count,
                  self.finish_command)

    def check_group_view(self) -> None:
        """Require the active pane to show its own marker and exclude the others."""
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        tx_text = tx.message_view.toPlainText()
        rx_text = '\n'.join(row.content for row in state.rendered_messages)
        missing = self.expected_missing if isinstance(self.expected_missing, list) else [self.expected_missing]
        if (self.expected_keep not in tx_text or self.expected_keep not in rx_text
                or any(marker and (marker in tx_text or marker in rx_text) for marker in missing)):
            raise AssertionError(f'Wrong conversation content: TX={tx_text[-300:]!r}, RX={rx_text[-300:]!r}')
        self.finish_command()

    def write_group_draft(self) -> None:
        """Paste an exact unsent message into the selected group's empty composer."""
        tx = self.window.transmitter._conversation_page
        if tx.message_input.toPlainText():
            raise AssertionError('Group draft preparation requires an empty composer')
        QApplication.clipboard().setText(self.expected_text)
        QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.check_group_draft()

    def check_group_draft(self) -> None:
        """Check the exact unsent message and the group ID on both endpoints."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if (tx.selected_address != tx.group_selector(self.target_group_id())
                or rx._conversation_state.active_uid != self.target_group_uid()
                or tx.message_input.toPlainText() != self.expected_text or not tx.send_button.isEnabled()
                or tx.is_editing_message):
            raise AssertionError('Switching groups lost the draft or selected a different conversation')
        self.finish_command()

    def check_group_system_log(self) -> None:
        """Keep group and contact messages out of System Log."""
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        contents = tx.message_view.toPlainText() + '\n' + '\n'.join(
            row.content for row in state.rendered_messages)
        if state.active_uid != SYSTEM_LOG_UID or any(marker in contents for marker in self.expected_missing):
            raise AssertionError('System Log displayed a group or direct-contact message')
        self.finish_command()

    def check_group_scroll(self) -> None:
        """Check that Friends scroll position survives view switches."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        tx_scroll = tx.message_view.verticalScrollBar()
        rx_scroll = rx._messages.verticalScrollBar()
        if tx_scroll.maximum() == 0 or rx_scroll.maximum() == 0:
            raise AssertionError(f'Group transcript was too short to check scrolling: '
                                 f'TX={tx_scroll.maximum()}, RX={rx_scroll.maximum()}')
        QTest.keyClick(tx_scroll, Qt.Key.Key_Home)
        QTest.keyClick(rx_scroll, Qt.Key.Key_Home)
        if tx_scroll.value() != 0 or rx_scroll.value() != 0:
            raise AssertionError('Home did not scroll the group to the top')
        self.click_recipient(self.peer_address)
        self.wait('contact selected during group scroll check',
                  lambda: tx.selected_address == self.peer_address
                  and rx._conversation_state.active_uid == self.contact_uid(),
                  self._scroll_via_system_log)

    def _scroll_via_system_log(self) -> None:
        self.click_system_log()
        self.wait('System Log selected during group scroll check',
                  lambda: self.window.receiver._conversation_page._conversation_state.active_uid
                  == SYSTEM_LOG_UID, self._return_to_group_scroll)

    def _return_to_group_scroll(self) -> None:
        self.click_recipient(self.group_selector_value())
        self.scroll_check_deadline = time.monotonic() + GUI_RENDER_TIMEOUT_SECONDS
        self.wait('group scroll position restored', self._group_scroll_restored,
                  self.finish_command)

    def _group_scroll_restored(self) -> bool:
        if not self.group_selected():
            return False
        tx_value = self.window.transmitter._conversation_page.message_view.verticalScrollBar().value()
        rx_value = self.window.receiver._conversation_page._messages.verticalScrollBar().value()
        if tx_value == 0 and rx_value == 0:
            return True
        if time.monotonic() >= self.scroll_check_deadline:
            raise AssertionError(f'Group scroll position changed after switching: TX={tx_value}, RX={rx_value}')
        return False

    def enter_group_command(self, command: str) -> None:
        """Submit a slash command in the selected group composer."""
        tx = self.window.transmitter._conversation_page
        tx.message_input.clear()
        QTest.keyClicks(tx.message_input, command)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)

    def reset_group_view(self) -> None:
        """Reset Friends and wait for its live cache and rendered rows to clear."""
        uid   = self.group_uid()
        state = self.window.receiver._conversation_page._conversation_state
        self.enter_group_command('/reset')
        self.wait('Receiver cleared group display',
                  lambda: not state.live_messages_by_uid.get(uid) and not state.rendered_messages,
                  self.finish_command)

    def clear_group_selection(self) -> None:
        """Deselect Friends through the clear command."""
        self.enter_group_command('/clear')
        self.wait('group deselected on both endpoints',
                  lambda: self.window.transmitter._conversation_page.selected_address is None
                  and self.window.receiver._conversation_page._conversation_state.active_uid is None,
                  self.finish_command)

    def load_group_history(self) -> None:
        """Restore Friends history through a button or slash command."""
        tx = self.window.transmitter._conversation_page
        if self.expected_method == 'button':
            tx.conversation_pane.header.conversation_menu_button.click()
            button = tx.conversation_pane.header.load_history_button
            if not button.isVisible():
                raise AssertionError('Group Load history button was not visible')
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        elif self.expected_method == 'command':
            self.enter_group_command('/history 0')
        else:
            raise AssertionError(f'Unknown group history method: {self.expected_method}')
        if self.expected_method == 'button':
            self.submit_history_calendar()
        self.authenticate_history_action()
        self.wait('ordered group rows loaded on both endpoints', self.group_history_matches,
                  self.finish_command)

    def check_group_log_access(self) -> None:
        """Reject a wrong password and Cancel before authenticating saved group history."""
        tx    = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state

        if not tx.backend.settings.ask_password_for_log_access or tx.backend.settings.load_message_log_automatically:
            raise AssertionError('Group history requires protected manual loading in this fixture')

        def unloaded() -> None:
            """Keep saved-only group rows absent from caches and visible transcripts before approval."""
            selector = self.group_selector_value()
            uid      = self.group_uid()
            if (not self.group_selected() or tx.message_history_uid(selector) in tx._stored_message_history_by_uid
                    or uid in state.history_load_count_by_uid):
                raise AssertionError('Unauthenticated group history changed selection or loaded stored rows')
            sources = (tx._message_history_by_uid.get(tx.message_history_uid(selector), []),
                       state.live_messages_by_uid.get(uid, []), state.rendered_messages)
            for text in self.expected_order:
                if (any(row.content == text for rows in sources for row in rows)
                        or text in tx.message_view.toPlainText()
                        or text in self.window.receiver._conversation_page._messages.toPlainText()):
                    raise AssertionError('Unauthenticated group history exposed saved plaintext')

        unloaded()
        tx.conversation_pane.header.conversation_menu_button.click()
        button = tx.conversation_pane.header.load_history_button
        if not button.isVisible() or not button.isEnabled():
            raise AssertionError('Protected group history had no available Load history button')
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.submit_history_calendar()
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Group history loading bypassed password authentication')
        QTest.keyClicks(auth.password_input, 'incorrect-group-history-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not auth or auth.status_label.text() != 'Invalid master password.':
            raise AssertionError('Wrong group-history password did not retain the rejected action')
        unloaded()
        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None or auth.isVisible():
            raise AssertionError('Cancel retained the group-history authentication prompt')
        unloaded()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.submit_history_calendar()
        self.authenticate_history_action()
        self.wait('authenticated group history loaded on both endpoints', self.group_history_matches, self.finish_command)

    def group_history_matches(self) -> bool:
        """Wait for saved history on both endpoints, including Receiver's load event."""
        tx = self.window.transmitter._conversation_page
        state = self.window.receiver._conversation_page._conversation_state
        rows = tx._stored_message_history_by_uid.get(tx.message_history_uid(self.group_selector_value()), [])
        rx_rows = state.rendered_messages
        rx_contents = [row.content for row in rx_rows]
        missing = self.expected_missing if isinstance(self.expected_missing, list) else [self.expected_missing]
        positions = [rx_contents.index(marker) for marker in self.expected_order if marker in rx_contents]
        matches = (self.group_selected()
                   and self.group_uid() in state.history_load_count_by_uid
                   and any(row.content == self.expected_keep for row in rows)
                   and any(row.content == self.expected_keep for row in rx_rows)
                   and all(not marker or (all(row.content != marker for row in rows)
                                          and marker not in rx_contents) for marker in missing)
                   and len(positions) == len(self.expected_order)
                   and positions == sorted(positions))
        if not matches:
            publish(self.file(self.side, 'history_check'), {'group_selected': str(self.group_selected()),
                                                           'transmitter': repr([row.content for row in rows]),
                                                           'receiver': repr(rx_contents),
                                                           'expected_order': repr(self.expected_order),
                                                           'keep': self.expected_keep,
                                                           'missing': repr(missing),
                                                           'status': tx._status.text()})
        return matches

    def export_group_history(self) -> None:
        """Export Friends logs through the group command."""
        export_dir = Path.cwd() / 'exported_logs'
        before = set(export_dir.glob('*')) if export_dir.exists() else set()
        self.enter_group_command('/export 0')
        self.authenticate_history_action()
        self.wait('scoped group logs exported from both endpoints',
                  lambda: self.group_exports_match(export_dir, before), self.finish_command)

    def group_exports_match(self, export_dir: Path, before: set[Path]) -> bool:
        """Check scoped exports and optional ordered messages with sender-prefixed first lines."""
        files = [path for path in export_dir.glob('*') if path not in before and path.is_file()]
        if len(files) != 2:
            return False
        contents = [path.read_text(encoding='utf-8') for path in files]
        missing = self.expected_missing if isinstance(self.expected_missing, list) else [self.expected_missing]
        if (not all(self.expected_keep in content for content in contents)
                or any(any(marker and marker in content for marker in missing) for content in contents)):
            return False
        if self.expected_method != 'ordered':
            return all(all(export_contains_message(content, marker) for marker in self.expected_order)
                       for content in contents)
        if sorted(path.name.split(' - ', 1)[0] for path in files) != ['Receiver', 'Transmitter']:
            raise AssertionError('Group export did not produce one file for each endpoint')
        for path, content in zip(files, contents, strict=True):
            expected = [text for text in self.expected_order
                        if not path.name.startswith('Transmitter') or text.startswith(f'{self.side} ')]
            if not all(export_contains_message(content, text) for text in expected):
                return False
            markers = [text.split('\n', 1)[0] for text in expected]
            if len(set(markers)) != len(markers) or any(not marker for marker in markers):
                raise AssertionError('Ordered group export requires unique nonempty first-line markers')
            if any(content.count(marker) != 1 for marker in markers):
                raise AssertionError('Group export omitted or duplicated a selected message')
            positions = [content.index(marker) for marker in markers]
            if positions != sorted(positions):
                raise AssertionError('Group export changed the selected message order')
            if path.name.startswith('Transmitter'):
                incoming = [text for text in self.expected_order if not text.startswith(f'{self.side} ')]
                if any(export_contains_message(content, text) for text in incoming):
                    raise AssertionError('Group export placed incoming plaintext in Transmitter history')
        return True

    def remove_group_logs(self) -> None:
        """Cancel once, then confirm removal through the group /rmlogs command."""
        group_id = self.required_record(User.Alice, 'group')['id']
        command = f'/rmlogs {group_id}'
        self.enter_group_command(command)
        tx = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        confirmation = tx._action_confirmation_popover
        if auth is not None:
            QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        elif confirmation is not None:
            QTest.mouseClick(confirmation.cancel_button, Qt.MouseButton.LeftButton)
        else:
            raise AssertionError('Group log removal had no confirmation')
        if not any(row.content == self.expected_keep for row in self.persisted_group_messages()):
            raise AssertionError('Canceled group log removal deleted history')
        self.enter_group_command(command)
        auth = tx._action_authentication_popover
        confirmation = tx._action_confirmation_popover
        if auth is not None:
            self.authenticate_history_action()
        elif confirmation is not None:
            QTest.mouseClick(confirmation.confirm_button, Qt.MouseButton.LeftButton)
        else:
            raise AssertionError('Second group log removal lacked confirmation')
        self.wait('group logs removed without removing group',
                  self.group_logs_removed, self.finish_command)

    def group_logs_removed(self) -> bool:
        """Check Friends logs are gone while the group remains."""
        tx = self.window.transmitter._conversation_page
        group_id = self.required_record(User.Alice, 'group')['id']
        return (group_id in tx.groups_by_id
                and self.group_uid() in self.window.receiver._conversation_page
                ._conversation_state.conversations_by_uid
                and not self.persisted_group_messages()
                and not tx._stored_message_history_by_uid.get(tx.message_history_uid(self.group_selector_value())))
