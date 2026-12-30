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

from typing import TYPE_CHECKING

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QHelpEvent, QTextDocument
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QToolTip

from src.common.entities.window_uid import WindowUID
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX


if TYPE_CHECKING:
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


def check_title_tooltip(label: QLabel, name: str) -> None:
    """Hover over a shortened title and read every character from its rendered tooltip."""
    position = label.rect().center()
    event    = QHelpEvent(QEvent.Type.ToolTip, position, label.mapToGlobal(position))
    QToolTip.hideText()
    QApplication.sendEvent(label, event)
    document = QTextDocument()
    document.setHtml(QToolTip.text())
    lines = document.toPlainText().splitlines()
    if ''.join(lines) != name or any(len(line) > 50 for line in lines):
        raise AssertionError('The shortened title tooltip lost name characters or exceeded 50 characters per line')
    QToolTip.hideText()


# noinspection PyProtectedMember
def select_named_recipient(journey: 'PreparedUsersJourney') -> None:
    """Click the recipient row and check the full name behind both endpoint labels."""
    window: LocalTestMainWindow = journey.window

    tx = window.transmitter._conversation_page
    rx = window.receiver._conversation_page

    profile, selector = journey.forwarding_destination()
    group             = selector.startswith(GROUP_SELECTOR_PREFIX)
    identifier        = selector[len(GROUP_SELECTOR_PREFIX):] if group else selector
    name              = journey.expected_value
    title             = name[:50] + '…' if len(name) > 50 else name

    if not group:
        journey.other        = journey.expected_target
        journey.peer_address = selector

    rows = [tx.contacts_widget.item(row) for row in range(tx.contacts_widget.count())
            if tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole) == selector]
    if len(rows) != 1:
        raise AssertionError('The named recipient lost its navigation row')
    tx.contacts_widget.scrollToItem(rows[0])
    QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                     pos=tx.contacts_widget.visualItemRect(rows[0]).center())

    # noinspection PyProtectedMember
    def selected() -> bool:
        """Wait for the selection command and full name to reach Receiver."""
        state = rx._conversation_state
        if state.active_uid is None:
            return False
        entry = state.conversations_by_uid.get(state.active_uid)
        return bool(entry is not None and entry.profile_pub_key == profile and entry.identifier == identifier
                    and entry.kind == ('group' if group else 'contact') and entry.name == name)

    # noinspection PyProtectedMember
    def check_labels() -> None:
        """Check that the displayed prefix leaves the full saved contact or group name intact."""
        state = rx._conversation_state
        if state.active_uid is None:
            raise AssertionError('The selected named recipient disappeared from Receiver')
        entry = state.conversations_by_uid[state.active_uid]
        uid   = WindowUID(bytes.fromhex(entry.uid))
        for backend in (tx.backend, rx._backend):
            if backend is None:
                raise AssertionError('Checking display names requires both endpoint backends')
            if group:
                stored_name = backend.group_list.get_group_by_window_uid(uid).group_name.value
            else:
                contact = backend.contact_list.get_contact_by_window_uid(uid)
                if contact.onion_address != identifier:
                    raise AssertionError('A shortened nickname changed the selected contact address')
                stored_name = contact.nick.value
            if stored_name != name:
                raise AssertionError('A shortened label replaced the full name')
        if tx.selected_address != selector or tx.conversation_title.text() != title:
            raise AssertionError('Transmitter selected another recipient or displayed the wrong name')
        if rx._conversation_title.text() != title or rx._conversation_title.toolTip() != name:
            raise AssertionError('Receiver did not retain the full name behind its shortened title')

        tx_rows = [tx.contacts_widget.item(row) for row in range(tx.contacts_widget.count())
                   if tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole) == selector]
        rx_rows = [rx._conversations.item(row) for row in range(rx._conversations.count())
                   if rx._conversations.item(row).data(Qt.ItemDataRole.UserRole) == entry.uid]
        if len(tx_rows) != 1 or len(rx_rows) != 1:
            raise AssertionError('Selecting one name hid or merged its navigation row')
        for item in (tx_rows[0], rx_rows[0]):
            if item.data(RecipientListDelegate.TITLE_ROLE) != title or item.toolTip() != name:
                raise AssertionError('A navigation label did not preserve the full name in its tooltip')
        if len(name) > 50:
            if tx.conversation_title.toolTip() != name:
                raise AssertionError('Transmitter discarded the end of the name in its header tooltip')
            check_title_tooltip(tx.conversation_title, name)
        journey.finish_command()

    journey.wait('named recipient selected on both endpoints', selected, check_labels)


# noinspection PyProtectedMember
def check_forwarding_name(journey: 'PreparedUsersJourney') -> None:
    """Read a forwarding destination's complete tooltip without selecting by its shortened name."""
    window: LocalTestMainWindow = journey.window

    panel = window.transmitter._conversation_page._forward_message_panel
    if panel is None or not panel.isVisible():
        raise AssertionError('The forwarding destination chooser was not open')
    profile, selector = journey.forwarding_destination()
    if panel.profiles.currentItem().data(Qt.ItemDataRole.UserRole) != profile:
        raise AssertionError('The named forwarding destination belongs to another profile')
    rows = [panel.contacts.item(row) for row in range(panel.contacts.count())
            if panel.contacts.item(row).data(Qt.ItemDataRole.UserRole) == selector]
    if len(rows) != 1 or Qt.ItemFlag.ItemIsEnabled not in rows[0].flags():
        raise AssertionError('The full named destination lost its available forwarding row')
    name  = journey.expected_value
    title = name[:50] + '…' if len(name) > 50 else name
    if rows[0].data(RecipientListDelegate.TITLE_ROLE) != title or rows[0].toolTip() != name:
        raise AssertionError('The forwarding row lost its shortened label or complete name tooltip')
