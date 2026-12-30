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

from datetime import datetime
from typing import TYPE_CHECKING, Callable, cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from PySide6.QtCore import Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QTreeWidgetItem

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.statics import DatagramHeader, FieldLength
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_DANGER
from src.gui.relay.main_window.tabs.groups_tab import GroupMemberDelegate, GroupMemberList, GroupsPage

from tests.end_to_end.common.e2e_settings import GUI_DETAILS_TIMEOUT_SECONDS
from tests.end_to_end.common.statics import User


if TYPE_CHECKING:
    from tests.end_to_end.group_setup.group_steps import GroupJourney


def wait_for_membership(description: str, ready: Callable[[], bool]) -> None:
    """Keep the live GUIs running until a membership fetch, repaint, or WHOIS finishes."""
    deadline = time.monotonic() + GUI_DETAILS_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if ready():
            return
        QTest.qWait(25)
    raise AssertionError(f'Timed out waiting for {description}')


# noinspection PyProtectedMember
def group_log_cards(page: GroupsPage) -> list[QLabel]:
    """Read the cards laid out in the selected group's Relay Log."""
    cards: list[QLabel] = []
    for index in range(page._message_cards.count()):
        item = page._message_cards.itemAt(index)
        if item is None or not isinstance(card := item.widget(), QLabel):
            raise AssertionError('Relay Log contained an unreadable activity card')
        cards.append(card)
    return cards


# noinspection PyProtectedMember
def show_group_log(page: GroupsPage) -> None:
    """Open the selected group's Log through the visible view control."""
    if not page._messages_button.isChecked():
        QTest.mouseClick(page._messages_button, Qt.MouseButton.LeftButton)
    if not page._messages.isVisible():
        raise AssertionError('Clicking Log did not display the group activity')


# noinspection PyProtectedMember
def copy_group_id(page: GroupsPage, group_id: str) -> str:
    """Click the displayed ID and read the clipboard and its brief confirmation."""
    if not page._group_id_label.isVisible() or page._group_id_label.text() != group_id:
        raise AssertionError('Relay did not display the selected group ID')
    clipboard = QApplication.clipboard()
    clipboard.setText('Previous clipboard contents')
    QTest.mouseClick(page._group_id_label, Qt.MouseButton.LeftButton)
    if clipboard.text() != group_id:
        raise AssertionError('Clicking the group ID did not copy the selected group')
    if not page._copy_feedback.isVisible() or page._copy_feedback.text() != 'Copied group ID to clipboard':
        raise AssertionError('Relay did not confirm the group ID copy')
    wait_for_membership('group ID clipboard feedback to disappear', page._copy_feedback.isHidden)
    return clipboard.text()


# noinspection PyProtectedMember
def check_group_activity(journey: 'GroupJourney') -> None:
    """Find the activity card with its actor and affected accounts in Relay Log."""
    relay    = journey.window.relay
    owner    = journey.address_for(journey.side)
    group_id = journey.target_group_id()
    wait_for_membership('group appears in Relay', lambda: (owner, group_id) in relay._groups_page._groups)
    page = journey.open_relay_group()
    show_group_log(page)

    actor   = journey.address_for(journey.expected_value) if journey.expected_value else ''
    members = [journey.address_for(peer) for peer in journey.expected_members]

    def matching_cards() -> list[QLabel]:
        """Find visible cards describing this action and linking the expected accounts."""
        actor_label = actor[:FieldLength.ONION_ADDRESS_TRUNC]
        cards       = []
        for card in group_log_cards(page):
            text = card.text().partition('</span><br>')[2]
            if actor and not (text.startswith(f'{actor_label}&nbsp;') and f'whois:{actor}">?</a>' in text):
                continue
            if (card.isVisible() and journey.expected_text in text
                    and all(f'whois:{address}">?</a>' in text for address in members)):
                cards.append(card)
        return cards

    wait_for_membership(f'Relay Log shows {journey.expected_text!r}', lambda: bool(matching_cards()))
    if len(matching_cards()) != 1:
        raise AssertionError('Relay Log duplicated the group activity card')
    if journey.expected_method == 'whois':
        invitation = matching_cards()[0]
        page._messages.ensureWidgetVisible(invitation)
        invitation.setFocus()
        QTest.keyClick(invitation, Qt.Key.Key_Tab)
        QTest.keyClick(invitation, Qt.Key.Key_Return)
        receiver = journey.window.receiver
        wait_for_membership('group Log WHOIS result on Receiver', lambda: receiver._whois_notification is not None)
        popup = receiver._whois_notification
        if popup is None:
            raise AssertionError('Receiver lost its group Log WHOIS result')
        short_address = actor[:FieldLength.ONION_ADDRESS_TRUNC]
        nick          = journey.expected_value.capitalize()
        journey.check_overlay_layout(popup, [f'Addr: {short_address}\nNick: {nick}'])
        QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
        wait_for_membership('group Log WHOIS result dismissed', lambda: receiver._whois_notification is None)


def extra_group_addresses(count: int) -> set[str]:
    """Create deterministic valid account names for a peer's larger membership claim."""
    return {OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(bytes([index + 1]) * 32)).onion_address
            for index in range(count)}


def member_item(tree: GroupMemberList, address: str) -> QTreeWidgetItem:
    """Find one member by its stored full account rather than its truncated label."""
    for index in range(tree.topLevelItemCount()):
        item = cast(QTreeWidgetItem, tree.topLevelItem(index))
        if item.data(0, Qt.ItemDataRole.UserRole) == address:
            return item
    raise AssertionError(f'The membership list lost address {address[:8]}')


# noinspection PyProtectedMember
def show_list(page: GroupsPage) -> GroupMemberList:
    """Switch to the member list using its visible view control."""
    if not page._view_button.isChecked():
        QTest.mouseClick(page._view_button, Qt.MouseButton.LeftButton)
    if (page._view_button.text() != 'Show as Graph' or not page._member_list.isVisible()
            or page._graph.isVisible() or page._membership_views.currentWidget() is not page._member_list):
        raise AssertionError('Show as List did not display the membership list and offer Show as Graph')
    return page._member_list


def expand_member(tree: GroupMemberList, address: str) -> QTreeWidgetItem:
    """Expand a member title and require the previously open member to close."""
    item = member_item(tree, address)
    tree.scrollToItem(item)
    QTest.qWait(25)
    if not item.isExpanded():
        rect = tree.visualItemRect(item)
        QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
    if not item.isExpanded():
        raise AssertionError('Clicking a member title did not expand its membership claims')
    for index in range(tree.topLevelItemCount()):
        other = cast(QTreeWidgetItem, tree.topLevelItem(index))
        if other is not item and (other.isExpanded() or other.childCount()):
            raise AssertionError('Opening another member left the previous membership card expanded')
    return item


# noinspection PyProtectedMember
def check_member_claims(tree   : GroupMemberList,
                        source : str,
                        owner  : str,
                        claims : dict[str, set[str]],
                        ) -> None:
    """Compare displayed arrows, full target accounts, and claim colors with independently expected membership."""
    item  = expand_member(tree, source)
    label = '<you>' if source == owner else source[:FieldLength.ONION_ADDRESS_TRUNC]
    if item.text(0) != label:
        raise AssertionError('The member title lost its local-user label or address prefix')
    actual: dict[str, str] = {}
    headings = set()
    for index in range(item.childCount()):
        row       = cast(QTreeWidgetItem, item.child(index))
        direction = row.data(0, GroupMemberDelegate.RELATIONSHIP_ROLE)
        if not direction:
            headings.add(row.text(0))
            continue
        target       = row.data(0, Qt.ItemDataRole.UserRole)
        target_label = '<you>' if target == owner else target[:FieldLength.ONION_ADDRESS_TRUNC]

        actual[target] = direction
        if row.text(0) != f'{label} {target_label}':
            raise AssertionError('An expanded relationship displayed the wrong address label')
        colors = {'mutual': tree._accent, 'missing': TEXT_DANGER,
                  'incoming': TEXT_CAUTION, 'outgoing': TEXT_CAUTION}
        color = colors[direction]
        if row.foreground(0).color().name() != color.lower():
            raise AssertionError('A membership claim did not use its mutual, caution, or missing color')
    expected = {}
    for target in claims:
        if target == source:
            continue
        forward = target in claims[source]
        reverse = source in claims[target]
        if forward and reverse:
            expected[target] = 'mutual'
        elif forward:
            expected[target] = 'outgoing'
        elif reverse:
            expected[target] = 'incoming'
        else:
            expected[target] = 'missing'
    if actual != expected:
        raise AssertionError(f'The displayed membership claims differ: actual={actual}, expected={expected}')
    heading_address = 'you' if source == owner else label
    outgoing_title  = "Members you've added to the group" if source == owner else f'Members who {label} has in group'
    titles          = {'mutual': f'Members who have {heading_address} in group and vice versa',
                       'outgoing': outgoing_title,
                       'incoming': f'Members who have {heading_address} in group',
                       'missing': 'Neither lists the other'}
    if headings != {titles[direction] for direction in expected.values()}:
        raise AssertionError('The expanded member did not group its claims under the expected readable headings')


# noinspection PyProtectedMember
def request_list_whois(journey : 'GroupJourney',
                        page    : GroupsPage,
                        item    : QTreeWidgetItem,
                        address : str,
                        owner   : str,
                        ) -> None:
    """Click WHOIS in the list and check the Receiver notification for that contact."""
    tree = page._member_list
    tree.scrollToItem(item)
    QTest.qWait(25)
    rect = GroupMemberDelegate.whois_rect(tree.visualItemRect(item), item.font(0), item.text(0),
                                          relationship_row=bool(item.data(0, GroupMemberDelegate.RELATIONSHIP_ROLE)))
    # Full relationship labels can extend beyond the viewport; scroll to their inline control.
    if rect.right() >= tree.viewport().width():
        tree.horizontalScrollBar().setValue(tree.horizontalScrollBar().value() + rect.right() - tree.viewport().width() + 8)
        rect = GroupMemberDelegate.whois_rect(tree.visualItemRect(item), item.font(0), item.text(0),
                                              relationship_row=bool(item.data(0, GroupMemberDelegate.RELATIONSHIP_ROLE)))
    if not tree.viewport().rect().contains(rect.center()):
        raise AssertionError('The member list WHOIS button is outside its scrollable viewport')
    receiver = journey.window.receiver
    backend  = receiver.backend
    if backend is None:
        raise AssertionError('WHOIS requires the real Receiver backend')
    contact  = backend.contact_list.get_contact_by_address_or_nick(address, OnionPublicKeyProfile.from_onion_address(owner))
    selected = (journey.window.transmitter._conversation_page.selected_address,
                receiver._conversation_page._conversation_state.active_uid)
    requests = QSignalSpy(page.whois_requested)
    QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
    if requests.count() != 1 or requests.at(0) != [address]:
        raise AssertionError('The list WHOIS control requested the wrong full address')
    wait_for_membership('real list WHOIS result on Receiver', lambda: receiver._whois_notification is not None)
    popup = receiver._whois_notification
    journey.check_overlay_layout(popup, [f'Addr: {address[:FieldLength.ONION_ADDRESS_TRUNC]}\nNick: {contact.nick.value}'])
    if selected != (journey.window.transmitter._conversation_page.selected_address,
                    receiver._conversation_page._conversation_state.active_uid):
        raise AssertionError('Looking up a member changed an endpoint conversation')
    QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
    wait_for_membership('list WHOIS notification dismissed', lambda: receiver._whois_notification is None)


# noinspection PyProtectedMember
def inspect_group_views(journey: 'GroupJourney') -> None:
    """Toggle membership views, expand claims, refresh an open member, and use WHOIS from both list row types."""
    page     = journey.open_relay_group()
    owner    = page._own_address
    group_id = journey.required_record(User.Alice, 'group')['id']
    peers    = {journey.address_for(peer) for peer in journey.expected_members}
    addresses = peers | {owner}
    bob      = journey.required_record(User.Bob, 'address')['address']
    if journey.expected_value == 'incomplete':
        addresses.update(journey.required_record(peer, 'address')['address'] for peer in (User.Chuck, User.David))
    QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
    wait_for_membership('membership claims fetched for the selected profile and group',
                        lambda: page._refresh_button.isEnabled()
                        and (owner, group_id) not in page._refresh_progress_by_group
                        and set(page._graph._addresses()) == addresses)
    if journey.expected_value == 'incomplete':
        claims: dict[str, set[str]] = {address: set() for address in addresses}

        claims[owner] = {bob}
        claims[bob]   = addresses - {bob}
    else:
        claims = {address: addresses - {address} for address in addresses}

    tree = show_list(page)
    if tree.topLevelItemCount() != len(addresses):
        raise AssertionError('The list omitted or duplicated a referenced address')
    for address in sorted(addresses):
        item     = member_item(tree, address)
        complete = all(address in claims[other] and other in claims[address] for other in addresses - {address})
        if item.font(0).bold() != complete:
            raise AssertionError('A member title claimed complete mutual membership despite missing claims')
        check_member_claims(tree, address, owner, claims)
    target = journey.address_for(journey.expected_target or journey.expected_members[0])
    request_list_whois(journey, page, member_item(tree, target), target, owner)
    item = expand_member(tree, owner)
    row  = next(cast(QTreeWidgetItem, item.child(index)) for index in range(item.childCount())
               if cast(QTreeWidgetItem, item.child(index)).data(0, Qt.ItemDataRole.UserRole) == target)
    request_list_whois(journey, page, row, target, owner)
    show_group_log(page)
    cards = [card.text() for card in group_log_cards(page)]
    if not cards:
        raise AssertionError('Relay Log was empty before refreshing a joined group')
    QTest.mouseClick(page._messages_button, Qt.MouseButton.LeftButton)
    QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
    wait_for_membership('member list refresh completes', lambda: page._refresh_button.isEnabled())
    if not member_item(tree, owner).isExpanded():
        raise AssertionError('Refreshing the same group discarded the expanded member')
    show_group_log(page)
    if [card.text() for card in group_log_cards(page)] != cards:
        raise AssertionError('Refreshing group membership changed the Relay Log')
    QTest.mouseClick(page._messages_button, Qt.MouseButton.LeftButton)
    QTest.mouseClick(page._view_button, Qt.MouseButton.LeftButton)
    if (page._view_button.text() != 'Show as List' or not page._graph.isVisible()
            or tree.isVisible() or set(page._graph._addresses()) != addresses):
        raise AssertionError("Show as Graph lost the selected group or displayed another group's addresses")


# noinspection PyProtectedMember
def publish_large_claim(journey: 'GroupJourney') -> None:
    """Feed a larger peer membership into the real Relay manager, encrypted cache, and HTTP endpoint."""
    owner    = journey.required_record(journey.side, 'address')['address']
    group_id = journey.required_record(User.Alice, 'group')['id']
    members  = {journey.required_record(peer, 'address')['address'] for peer in (User.Alice, User.Chuck, User.David)}
    members.update(extra_group_addresses(journey.expected_count - 4))
    backend = journey.window.relay.backend
    if backend is None:
        raise AssertionError('Publishing a peer claim requires its live Relay backend')
    backend.queues.from_any_to_gmm_group_structures.put((datetime.now(), OnionPublicKeyProfile.from_onion_address(owner),
                                                       group_id, '', tuple(sorted(members)), DatagramHeader.GROUP_STRUCTURE))
    page = journey.window.relay._groups_page
    wait_for_membership('peer membership committed by the Relay group manager',
                        lambda: (owner, group_id) in page._groups and page._groups[(owner, group_id)].local_members == members)


# noinspection PyProtectedMember
def inspect_large_group(journey: 'GroupJourney') -> None:
    """Fetch the peer's larger claim and require a complete map at 32 accounts and a full list above that limit."""
    page     = journey.open_relay_group()
    owner    = page._own_address
    bob      = journey.required_record(User.Bob, 'address')['address']
    group_id = journey.required_record(User.Alice, 'group')['id']
    base     = {journey.required_record(peer, 'address')['address'] for peer in (User.Alice, User.Bob, User.Chuck, User.David)}
    addresses = base | extra_group_addresses(journey.expected_count - 4)
    QTest.mouseClick(page._refresh_button, Qt.MouseButton.LeftButton)
    wait_for_membership('real HTTP membership fetch reaches the larger peer claim',
                        lambda: page._refresh_button.isEnabled() and (owner, group_id) not in page._refresh_progress_by_group
                        and set(page._graph._addresses()) == addresses)
    if page._view_button.isChecked():
        QTest.mouseClick(page._view_button, Qt.MouseButton.LeftButton)
    graph = page._graph
    # Render through paintEvent even if the native window is obscured.
    if not graph.isVisible() or graph.grab().isNull():
        raise AssertionError('Switching to the membership map did not display a renderable graph')
    if journey.expected_count == 32:
        if set(graph._node_positions) != addresses:
            raise AssertionError('The map omitted addresses within its supported 32-address limit')
    elif graph._node_positions:
        raise AssertionError('The oversized group displayed a misleading partial membership map')
    tree  = show_list(page)
    model = tree.model()

    listed_addresses = {model.index(row, 0).data(Qt.ItemDataRole.UserRole) for row in range(model.rowCount())}
    if listed_addresses != addresses:
        raise AssertionError('The list did not retain every address above the graph limit')
    claims      = {address: base - {address} for address in base}
    claims[bob] = addresses - {bob}
    claims.update({address: set() for address in addresses - base})
    check_member_claims(tree, bob, owner, claims)
    if page._groups[(owner, group_id)].local_members != base - {owner}:
        raise AssertionError('A larger remote claim changed the local group membership')


# noinspection PyProtectedMember
def switch_group_and_profile(journey: 'GroupJourney') -> None:
    """Clear expanded claims when switching to Side Room or an empty profile, then return to Friends."""
    page  = journey.open_relay_group()
    owner = page._own_address
    tree  = show_list(page)
    expand_member(tree, owner)
    show_group_log(page)
    friends_cards = [card.text() for card in group_log_cards(page)]
    if not any('You joined the group.' in card for card in friends_cards):
        raise AssertionError('Friends Log did not show the local join')
    control_id = journey.required_record(User.Bob, 'control_group')['id']
    item       = next(page._group_list.item(index) for index in range(page._group_list.count())
                if page._group_list.item(index).data(Qt.ItemDataRole.UserRole) == (owner, control_id))
    QTest.mouseClick(page._group_list.viewport(), Qt.MouseButton.LeftButton, pos=page._group_list.visualItemRect(item).center())
    side_room_cards = [card.text() for card in group_log_cards(page)]
    if not any('created group' in card for card in side_room_cards) or set(side_room_cards).intersection(friends_cards):
        raise AssertionError('Side Room Log did not show its own activity exclusively')
    copy_group_id(page, control_id)
    david = journey.required_record(User.David, 'address')['address']
    items = [cast(QTreeWidgetItem, tree.topLevelItem(index)) for index in range(tree.topLevelItemCount())]
    if tree._addresses != sorted((owner, david)) or any(item.isExpanded() for item in items):
        raise AssertionError("Switching groups retained another group's members or expansion")
    profiles = journey.window.relay._profile_tabs
    work     = journey.required_record(journey.side, 'ordering_Work')['address']
    index    = profiles.profile_index(work)
    QTest.mouseClick(profiles, Qt.MouseButton.LeftButton, pos=profiles.tabRect(index).center())
    if tree.topLevelItemCount() or page._group_id_label.isVisible():
        raise AssertionError("An empty profile displayed another profile's membership claims")
    if group_log_cards(page):
        raise AssertionError('Work showed group activity from the other profile')
    journey.open_relay_group()
    if [card.text() for card in group_log_cards(page)] != friends_cards:
        raise AssertionError('Returning to Friends did not restore its own Log')
    QTest.mouseClick(page._messages_button, Qt.MouseButton.LeftButton)
    items = [cast(QTreeWidgetItem, tree.topLevelItem(index)) for index in range(tree.topLevelItemCount())]
    if tree.topLevelItemCount() != 4 or any(item.isExpanded() for item in items):
        raise AssertionError('Returning to Friends did not restore its own collapsed member list')
