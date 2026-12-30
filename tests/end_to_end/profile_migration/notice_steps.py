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

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.database.db_logs import MessageLog
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.transmitter.complete_migration_popover import CompleteMigrationPopover
from tests.end_to_end.common.statics import User


if TYPE_CHECKING:
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


NOTICE_PREFIX = "This is an automated message. I'm migrating you to a new TFC address that starts with: "


def migration_notice(journey: 'PreparedUsersJourney') -> str:
    """Build the independently expected notice from the actual newly created account."""
    address = journey.required_record(User.Alice, 'migration_address')['address']
    return (f'{NOTICE_PREFIX}{address[:28]}. '
            'See the Migration Request on Relay Program for the full address.')


# noinspection PyProtectedMember
def cancel_notice_request(journey: 'PreparedUsersJourney') -> None:
    """Cancel at both migration stages and retain the original profiles and contacts."""
    tx = journey.window.transmitter._conversation_page
    rx = journey.window.receiver._conversation_page
    profiles = tx.backend.list_profiles()
    contacts = tx.backend.list_contacts()
    rx_contacts = rx._backend.list_conversations()
    for stage in ('contacts', 'destination'):
        view     = journey.open_profile_migration()
        addresses = {journey.required_record(peer, 'address')['address'] for peer in (User.Bob, User.David)}
        for index in range(view.contact_list.count()):
            item = view.contact_list.item(index)
            if item.data(Qt.ItemDataRole.UserRole) in addresses:
                QTest.mouseClick(view.contact_list.viewport(), Qt.MouseButton.LeftButton,
                                 pos=view.contact_list.visualItemRect(item).center())
        if {item.data(Qt.ItemDataRole.UserRole) for item in view.contact_list.selectedItems()} != addresses:
            raise AssertionError('Cancel coverage did not select the intended migration contacts')
        if stage == 'destination':
            QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)
            if tx.backend.settings.auth_create_profile:
                journey.authenticate_history_action()
            selection = view._profile_selection
            if selection is None:
                raise AssertionError('Migration did not offer a destination before cancellation')
            QTest.mouseClick(selection.new_radio, Qt.MouseButton.LeftButton)
            QTest.keyClicks(selection.name_input, 'Canceled destination')
            if not view.ok_button.isEnabled():
                raise AssertionError('The canceled destination draft was not a valid migration choice')
        QTest.mouseClick(view.cancel_button, Qt.MouseButton.LeftButton)
        if (tx._profile_migration_view is not None or tx.backend.list_profiles() != profiles
                or tx.backend.list_contacts() != contacts or rx._backend.list_conversations() != rx_contacts):
            raise AssertionError('Canceling migration changed the original profiles or contacts')
        if any(contact.profile_pub_key_migration is not None for contact in tx.backend.contact_list):
            raise AssertionError('Canceling migration left a pending contact move')


# noinspection PyProtectedMember
def notice_histories(journey: 'PreparedUsersJourney') -> tuple[list[MessageDisplay], list[MessageHistoryDisplay], list[MessageDisplay]]:
    """Read live Receiver rows and the saved history on both endpoints."""
    tx = journey.window.transmitter._conversation_page
    rx = journey.window.receiver._conversation_page
    uid = journey.contact_uid()
    live: list[MessageDisplay] = list(rx._conversation_state.live_messages_by_uid.get(uid, []))
    source: list[MessageHistoryDisplay] = tx.backend.load_local_message_history_from(
        MessageLog(tx.backend.master_key, tx.backend.settings), tx.backend.window.message_log_selection, 0)
    saved: list[MessageDisplay] = rx._backend.load_message_history(uid)
    return live, source, saved


def check_notice(journey    : 'PreparedUsersJourney',
                 *,
                 saved_only : bool,
                 ) -> None:
    """Require exact notice text, direction, identities, and each endpoint's logging policy."""
    wanted   = int(journey.expected_value)
    expected = migration_notice(journey) if wanted else ''
    outgoing = journey.side == User.Alice
    started  = time.monotonic()
    timer    = int(journey.expected_keep or '0')

    def matches() -> bool:
        """Compare delivered copies and saved plaintext through production history loaders."""
        live, source, saved = notice_histories(journey)
        sources: tuple[tuple[str, list[MessageDisplay] | list[MessageHistoryDisplay], int], ...] = (
            ('live', live, wanted),
            ('source log', source, wanted if outgoing and journey.expected_enabled else 0),
            ('Receiver log', saved, wanted if journey.expected_enabled else 0))
        for name, rows, count in sources:
            if saved_only and name == 'live':
                continue
            notices = [row for row in rows if row.content.startswith(NOTICE_PREFIX)]
            if len(notices) > count:
                raise AssertionError(f'{name} contains extra migration notices or logged an unlogged notice')
            if len(notices) != count:
                return False
            if len({row.message_id for row in notices}) != count:
                raise AssertionError('Repeated migration notices reused an existing message identity')
            for row in notices:
                if (row.content != expected or row.is_from_user != outgoing
                        or row.system or row.event or row.whisper or not row.message_id):
                    raise AssertionError(f'{name} changed the replacement-address prefix or normal private-message metadata')
                if bool(row.delete_at) != bool(timer):
                    raise AssertionError('The automatic notice did not follow the selected contact timer')
                if timer and name == 'source log' and int(row.timestamp.timestamp()) + timer != row.delete_at:
                    raise AssertionError('The automatic notice did not retain the full selected self-destruct interval')
        return time.monotonic() - started >= 1

    journey.wait('exact migration notice delivery and independent logging policy', matches, journey.finish_command)


def check_no_canceled_notice(journey: 'PreparedUsersJourney') -> None:
    """Reject delayed notice delivery or a public request after canceling migration."""
    started = time.monotonic()

    # noinspection PyProtectedMember
    def absent() -> bool:
        """Reject notice plaintext in any actual history source for this friendship."""
        for rows in notice_histories(journey):
            if any(row.content.startswith(NOTICE_PREFIX) for row in rows):
                raise AssertionError('A canceled migration delivered or logged an automatic notice')
        relay = journey.window.relay
        if relay._migration_requests_page._cards:
            raise AssertionError('Canceling a migration still published a public address-change request')
        return time.monotonic() - started >= 1

    journey.wait('no delayed notice or request after migration cancellation', absent, journey.finish_command)


# noinspection PyProtectedMember
def resend_notice_request(journey: 'PreparedUsersJourney') -> None:
    """Reopen and resend a pending migration with the same destination and code."""
    tx      = journey.window.transmitter._conversation_page
    contact = tx.backend.contact_list.get_contact_by_address_or_nick(journey.peer_address)
    before  = (contact.profile_pub_key_migration, contact.migration_confirmation_code)
    if before[0] is None:
        raise AssertionError('Resending a migration notice requires an existing pending migration')
    button = tx.conversation_pane.header.complete_migration_button
    for resend in (False, True):
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_migrate_profile:
            journey.authenticate_history_action()
        popover = tx._complete_migration_handle.popover
        if not isinstance(popover, CompleteMigrationPopover) or not popover.isVisible():
            raise AssertionError('Pending migration did not offer its confirmation and resend controls')
        if resend:
            QTest.mouseClick(popover._resend_button, Qt.MouseButton.LeftButton)
            if 'Migration data sent' not in popover._status.text():
                raise AssertionError('The migration request could not be resent through its visible control')
        buttons = [candidate for candidate in popover.findChildren(QPushButton) if candidate.text() == 'Close']
        if len(buttons) != 1:
            raise AssertionError('Pending migration lost its Close action')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
    if (contact.profile_pub_key_migration, contact.migration_confirmation_code) != before:
        raise AssertionError('Closing or resending migration changed the accepted attempt or destination')


# noinspection PyProtectedMember
def check_pending_notice_scope(journey: 'PreparedUsersJourney') -> None:
    """Retain the original friendships and no groups while migration awaits confirmation."""
    tx       = journey.window.transmitter._conversation_page
    rx       = journey.window.receiver._conversation_page
    original = journey.required_record(journey.side, 'address')['address']
    own      = OnionPublicKeyProfile.from_onion_address(original)
    wanted   = {journey.required_record(peer, 'address')['address']
                for peer in (User.Alice, User.Bob, User.Chuck, User.David) if peer != journey.side}
    for backend in (tx.backend, rx._backend):
        if len(backend.contact_list) != 3 or list(backend.group_list):
            raise AssertionError('Sending migration notices created unintended contacts or groups')
        if {contact.onion_address for contact in backend.contact_list.get_contacts_for_profile(own)} != wanted:
            raise AssertionError('Sending a migration notice moved an unconfirmed contact out of its original profile')
    if journey.side == User.Alice:
        destination = OnionPublicKeyProfile.from_onion_address(journey.required_record(User.Alice, 'migration_address')['address'])
        for backend in (tx.backend, rx._backend):
            if backend.contact_list.get_contacts_for_profile(destination):
                raise AssertionError('A notice installed contacts under the new profile before migration confirmation')
        pending = {contact.onion_address for contact in tx.backend.contact_list if contact.profile_pub_key_migration == destination}
        if pending != {journey.required_record(peer, 'address')['address'] for peer in (User.Bob, User.David)}:
            raise AssertionError('The migration notice selected an unintended contact for migration')


def check_notice_expired(journey: 'PreparedUsersJourney') -> None:
    """Wait for the notice's real deadline and require removal from live and saved history."""
    def removed() -> bool:
        """Read current history repeatedly without advancing the application clock."""
        return not any(row.content.startswith(NOTICE_PREFIX) for rows in notice_histories(journey) for row in rows)

    journey.wait('timed automatic migration notice expires from all histories', removed, journey.finish_command)
