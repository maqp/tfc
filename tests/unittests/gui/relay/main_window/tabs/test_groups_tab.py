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

import unittest

from datetime import datetime
from typing import cast, ClassVar, Optional as O

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QContextMenuEvent, QTextDocumentFragment
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLayoutItem, QMenu, QTreeWidgetItem

from src.backend.relay.entities import RelayContactUpdate, RelayGroupDeletion, RelayGroupEvent, RelayGroupRefreshEvent
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.statics import DatagramHeader, FieldLength, QueueSignal
from src.gui.common.theme.colors import ACCENT, TEXT_CAUTION, TEXT_DANGER
from src.gui.common.widgets.buttons import ActionButton
from src.gui.relay.main_window.tabs.groups_tab import GroupRefreshState, GroupsPage, RelayGroupState
from src.gui.relay.main_window.tabs.groups_tab import GroupMemberDelegate
from tests.factories import create_contact


class TestGroupsTab(unittest.TestCase):
    """Keep local membership, contact claims and refresh progress bound to their profile/group."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native group selection, painting and action menus."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Use distinct profiles and known/unknown contacts on a real group page."""
        self.page = GroupsPage()
        self.page.resize(850, 650)
        self.page.show()
        self.local = create_contact('Local').onion_address
        self.other = create_contact('Other profile').onion_address
        self.alice = create_contact().onion_address
        self.bob = create_contact('Bob').onion_address
        self.unknown = create_contact('Unknown').onion_address
        self.timestamp = datetime(2026, 1, 2, 3, 4, 5)

    def tearDown(self) -> None:
        """Close menus and retire the complete owned graph."""
        self.page._graph.set_group(None)
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def event(self,
              header  : DatagramHeader  = DatagramHeader.GROUP_STRUCTURE,
              actor   : str             = '',
              members : tuple[str, ...] = (),
              profile : O[str]          = None,
              group   : str             = 'abcd',
              ) -> RelayGroupEvent:
        """Build one explicit profile-owned backend announcement."""
        return RelayGroupEvent(self.timestamp, header, group, actor, members,
                               self.local if profile is None else profile)

    def populate(self) -> None:
        """Project one group containing two known contacts and an unknown claimed member."""
        self.page.set_profile(self.local)
        self.page.apply_contact_updates([
            RelayContactUpdate(QueueSignal.RP_ADD_CONTACT_HEADER, address, self.local)
            for address in (self.alice, self.bob)])
        self.page.apply_events([self.event(members=(self.alice, self.bob, self.unknown))])
        self.app.processEvents()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_single_two_and_many_member_graphs_keep_full_address_hit_targets(self) -> None:
        """Render distinct account hit targets without exposing full accounts on hover."""
        self.page._view_button.setChecked(True)
        self.page._member_list.grab()
        self.assertEqual(self.page._member_list.topLevelItemCount(), 0)
        self.page._view_button.setChecked(False)
        graph = self.page._graph
        graph.grab()
        self.assertEqual(graph._node_positions, {})
        self.assertEqual(graph._addresses(), [])
        self.assertFalse(graph._claims_member(self.alice, self.bob))
        graph.set_group(RelayGroupState('empty'))
        graph.grab()
        self.assertEqual(graph._node_positions, {})
        graph.set_own_address(self.local)
        graph.grab()
        self.assertEqual(list(graph._node_positions), [self.local])
        self.assertEqual(graph._node_label(self.local), '<you>')
        graph.set_group(RelayGroupState('two', local_members={self.alice}))
        graph.grab()
        self.assertEqual(len(graph._node_positions), 2)
        self.assertLess(float(graph._node_positions[self.local].x()), float(graph._node_positions[self.alice].x()))
        self.populate()
        self.assertEqual(set(graph._node_positions), {self.local, self.alice, self.bob, self.unknown})
        self.assertEqual(graph._node_label(self.alice), self.alice[:5])
        QTest.mouseMove(graph, graph._node_positions[self.alice].toPoint())
        self.assertEqual(graph.toolTip(), '')
        self.assertEqual(graph.cursor().shape(), Qt.CursorShape.ArrowCursor)
        QTest.mouseMove(graph, graph._whois_button_rect(self.alice).center().toPoint())
        self.assertEqual(graph.toolTip(), 'Ask Receiver Program to identify this address')
        self.assertEqual(graph.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        QTest.mouseMove(graph, QPoint(1, 1))
        self.assertEqual(graph.toolTip(), '')
        self.assertIsNone(graph._address_at(graph.rect().topLeft().toPointF()))
        start, end = graph._edge_points(graph._node_positions[self.local], graph._node_positions[self.alice])
        self.assertGreater((start - graph._node_positions[self.local]).manhattanLength(), 0)
        self.assertGreater((end - graph._node_positions[self.alice]).manhattanLength(), 0)

    def test_relationship_colors_distinguish_mutual_unilateral_missing_and_unknown_claims(self) -> None:
        """A real painted graph retains security-relevant distinctions between membership claims."""
        self.populate()
        self.page.apply_events([self.event(actor=self.alice, members=(self.bob,)),
                                self.event(DatagramHeader.GROUP_JOIN, self.bob, (self.alice,))])
        graph = self.page._graph
        self.assertTrue(graph._claims_member(self.local, self.alice))
        self.assertTrue(graph._claims_member(self.alice, self.local))
        self.assertTrue(graph._claims_member(self.alice, self.bob))
        self.assertTrue(graph._claims_member(self.bob, self.alice))
        self.assertFalse(graph._claims_member(self.unknown, self.bob))
        graph.grab()
        self.assertTrue(graph._is_unknown_contact(self.unknown))
        for local_claim, contact_claim, expected in ((True, True, ACCENT), (True, False, TEXT_CAUTION),
                                                     (False, False, TEXT_DANGER)):
            with self.subTest(local_claim=local_claim, contact_claim=contact_claim):
                group = RelayGroupState('pair', local_members={self.alice} if local_claim else set(),
                                        claims={self.alice: set()},
                                        claimed_local_members={self.alice} if contact_claim else set())
                graph.set_group(group)
                image = graph.grab().toImage()
                self.assertEqual(image.pixelColor(image.width() // 2, image.height() // 2).name(), expected.lower())
        self.page.set_accent_color('#ff9900')
        self.assertEqual(graph._accent_color, '#ff9900')
        self.assertIn('color: #ff9900;', self.page._group_id_whois_button.styleSheet())
        group_label = self.page._group_id_label
        self.assertEqual(group_label.text(), 'abcd')
        self.assertFalse(group_label.isHidden())
        self.assertEqual(group_label.font().pointSize(), 20)
        self.assertTrue(group_label.font().bold())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_local_group_notices_record_actions_without_replacing_membership_snapshots(self) -> None:
        """Keep session messages per profile and let snapshots own group membership."""
        self.populate()
        notices = [self.event(DatagramHeader.GROUP_INVITE),
                   self.event(DatagramHeader.GROUP_ADD_MEMBER, members=(self.bob,)),
                   self.event(DatagramHeader.GROUP_REM_MEMBER, members=(self.alice,)),
                   self.event(DatagramHeader.GROUP_JOIN, profile=self.other)]
        self.page.apply_events(notices)

        visible_messages = [f'{self.timestamp:%Y-%m-%d %H:%M:%S}\n<you> created group',
                            f'{self.timestamp:%Y-%m-%d %H:%M:%S}\n<you> added contacts to group: '
                            f'{self.bob[:FieldLength.ONION_ADDRESS_TRUNC]} ?',
                            f'{self.timestamp:%Y-%m-%d %H:%M:%S}\n<you> removed contacts from group: '
                            f'{self.alice[:FieldLength.ONION_ADDRESS_TRUNC]} ?']
        cards = [cast(QLabel, cast(QLayoutItem, self.page._message_cards.itemAt(row)).widget())
                 for row in range(self.page._message_cards.count())]
        self.assertEqual([QTextDocumentFragment.fromHtml(card.text()).toPlainText() for card in cards], visible_messages)
        self.assertIn(f'href="whois:{self.bob}"', cards[1].text())
        self.assertIn(f'href="whois:{self.alice}"', cards[2].text())
        self.assertEqual(self.page._groups[(self.local, 'abcd')].local_members,
                         {self.alice, self.bob, self.unknown})
        self.assertNotIn((self.other, 'abcd'), self.page._groups)

        self.page.set_profile(self.other)
        self.assertEqual(self.page._message_cards.count(), 0)
        self.page.apply_events([self.event(profile=self.other)])
        self.assertEqual(self.page._message_cards.count(), 1)
        card = cast(QLabel, cast(QLayoutItem, self.page._message_cards.itemAt(0)).widget())
        self.assertEqual(QTextDocumentFragment.fromHtml(card.text()).toPlainText(),
                         f'{self.timestamp:%Y-%m-%d %H:%M:%S}\nYou joined the group. Group members on your side: ')

    def test_contact_leaving_warns_that_they_can_still_receive_group_messages(self) -> None:
        """Warn about continued delivery and retain local membership until explicitly removed."""
        self.populate()
        self.page._message_cards.addStretch()
        self.page.apply_events([self.event(DatagramHeader.GROUP_EXIT_GROUP, actor=self.alice)])
        card = cast(QLabel, cast(QLayoutItem, self.page._message_cards.itemAt(0)).widget())
        self.assertEqual(QTextDocumentFragment.fromHtml(card.text()).toPlainText(),
                         f'{self.timestamp:%Y-%m-%d %H:%M:%S}\n'
                         f'{self.alice[:FieldLength.ONION_ADDRESS_TRUNC]} ? has left the group. '
                         'Warning! Unless you remove them from your side of the group '
                         'they can still see the messages you send the group.')
        self.assertIn(self.alice, self.page._groups[(self.local, 'abcd')].local_members)

    def test_copy_group_id_uses_the_selected_group_and_confirms_the_copy(self) -> None:
        """Copy the stored group ID and leave the clipboard alone when no group is selected."""
        clipboard = QApplication.clipboard()
        original = clipboard.text()
        try:
            clipboard.setText('existing clipboard')
            self.page._copy_group_id()
            self.assertEqual(clipboard.text(), 'existing clipboard')
            self.assertFalse(self.page._copy_feedback.isVisible())
            self.populate()
            self.page._group_id_label.setText('different display text')
            self.page._copy_group_id()
            self.assertEqual(clipboard.text(), 'abcd')
            self.assertTrue(self.page._copy_feedback.isVisible())
            self.assertTrue(self.page._copy_feedback_timer.isActive())
        finally:
            clipboard.setText(original)

    def test_messages_toggle_restores_graph_or_list_and_membership_toggle_closes_messages(self) -> None:
        """Return to the chosen membership view when hiding session messages."""
        self.populate()
        for list_view in (False, True):
            with self.subTest(list_view=list_view):
                self.page._view_button.setChecked(list_view)
                self.page._messages_button.click()
                self.assertEqual(self.page._membership_views.currentIndex(), 2)
                self.assertEqual(self.page._messages_button.text(), 'Log')
                self.assertTrue(self.page._legend.isHidden())

                self.page._messages_button.click()
                self.assertEqual(self.page._membership_views.currentIndex(), int(list_view))
                self.assertEqual(self.page._messages_button.text(), 'Log')
                self.assertEqual(self.page._legend.isHidden(), list_view)

                self.page._messages_button.click()
                self.page._view_button.click()
                self.assertFalse(self.page._messages_button.isChecked())
                self.assertEqual(self.page._messages_button.text(), 'Log')
                self.assertEqual(self.page._membership_views.currentIndex(), int(not list_view))

    def test_group_name_lookup_uses_selected_profile_and_ignores_empty_selection(self) -> None:
        """Request the same group ID under its selected owner after switching profiles."""
        requested = QSignalSpy(self.page.group_id_whois_requested)
        self.page._request_group_id_whois()
        self.assertEqual(requested.count(), 0)

        self.populate()
        self.page.apply_events([self.event(profile=self.other, members=(self.bob,))])
        self.page._group_id_whois_button.click()
        self.assertEqual(requested.at(0), ['abcd', self.local])
        self.page.set_profile(self.other)
        self.page._group_id_whois_button.click()
        self.assertEqual(requested.at(1), ['abcd', self.other])
        self.assertEqual(requested.count(), 2)

        self.page._group_list.setCurrentRow(-1)
        self.page._request_group_id_whois()
        self.assertEqual(requested.count(), 2)

    def test_node_actions_bind_full_addresses_and_group_changes_close_context_menus(self) -> None:
        """WHOIS buttons identify contacts; unknown contacts expose Add and local nodes expose neither."""
        self.populate()
        graph = self.page._graph
        whois = QSignalSpy(self.page.whois_requested)
        added = QSignalSpy(self.page.add_as_contact_requested)
        QTest.mouseClick(graph, Qt.MouseButton.LeftButton, pos=graph._node_positions[self.alice].toPoint())
        self.assertEqual(whois.count(), 0)
        self.assertIsNone(graph._context_menu)
        QTest.mouseClick(graph, Qt.MouseButton.LeftButton, pos=graph._whois_button_rect(self.alice).center().toPoint())
        self.assertEqual(whois.count(), 1)
        self.assertEqual(whois.at(0), [self.alice])
        self.assertIsNone(graph._context_menu)

        QTest.mouseClick(graph, Qt.MouseButton.LeftButton, pos=graph._node_positions[self.unknown].toPoint())
        menu = cast(QMenu, graph._context_menu)
        self.assertEqual(menu.actions()[0].text(), 'Add as Contact')
        self.assertEqual(menu.actions()[0].data(), self.unknown)
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(menu.actions()[0]).center())
        self.assertEqual(added.count(), 1)
        self.assertEqual(added.at(0), [self.unknown])
        menu.close()
        self.assertIsNone(graph._context_menu)
        for address, button in ((self.local, Qt.MouseButton.RightButton),
                                (self.alice, Qt.MouseButton.RightButton), (self.alice, Qt.MouseButton.MiddleButton)):
            QTest.mouseClick(graph, button, pos=graph._node_positions[address].toPoint())
            self.assertIsNone(graph._context_menu)
        QTest.mouseClick(graph, Qt.MouseButton.LeftButton, pos=QPoint(1, 1))
        QTest.mouseClick(graph, Qt.MouseButton.RightButton, pos=graph._node_positions[self.unknown].toPoint())
        self.assertIsNotNone(graph._context_menu)
        graph.set_group(None)
        self.assertIsNone(graph._context_menu)
        self.assertEqual(whois.count(), 1)
        self.assertEqual(added.count(), 1)

    def test_unknown_member_hover_offers_add_without_exposing_full_address(self) -> None:
        """Show the action cursor without opening menus or requesting contact details."""
        self.populate()
        graph = self.page._graph
        whois = QSignalSpy(self.page.whois_requested)
        added = QSignalSpy(self.page.add_as_contact_requested)

        QTest.mouseMove(graph, graph._node_positions[self.unknown].toPoint())
        self.assertEqual(graph.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        self.assertEqual(graph.toolTip(), '')
        self.assertIsNone(graph._context_menu)
        self.assertEqual(whois.count(), 0)
        self.assertEqual(added.count(), 0)

        QTest.mouseMove(graph, QPoint(1, 1))
        self.assertEqual(graph.cursor().shape(), Qt.CursorShape.ArrowCursor)
        self.assertEqual(graph.toolTip(), '')

    def test_idle_group_polling_keeps_unknown_member_menu_open(self) -> None:
        """Keep the Add action available until the user selects it during idle polling."""
        self.populate()
        graph = self.page._graph
        whois = QSignalSpy(self.page.whois_requested)
        added = QSignalSpy(self.page.add_as_contact_requested)

        QTest.mouseClick(graph, Qt.MouseButton.RightButton, pos=graph._node_positions[self.unknown].toPoint())
        menu = cast(QMenu, graph._context_menu)
        for _poll in range(3):
            self.page.apply_events([])
            self.page.apply_refresh_events([])
            QTest.qWait(1)
            self.assertIs(graph._context_menu, menu)
            self.assertTrue(menu.isVisible())
            self.assertEqual(added.count(), 0)
            self.assertEqual(whois.count(), 0)

        action = menu.actions()[0]
        self.assertEqual(action.text(), 'Add as Contact')
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
        self.assertEqual(added.count(), 1)
        self.assertEqual(added.at(0), [self.unknown])
        self.assertIsNone(graph._context_menu)

    def test_membership_refresh_keeps_add_menu_until_its_unknown_member_is_removed(self) -> None:
        """Retain the captured Add action through an in-place update of the same group."""
        self.populate()
        graph = self.page._graph
        added = QSignalSpy(self.page.add_as_contact_requested)
        QTest.mouseClick(graph, Qt.MouseButton.RightButton, pos=graph._node_positions[self.unknown].toPoint())
        menu = cast(QMenu, graph._context_menu)

        self.page.apply_events([self.event(members=(self.alice, self.bob, self.unknown))])

        self.assertIs(graph._context_menu, menu)
        self.assertTrue(menu.isVisible())
        self.assertEqual(menu.actions()[0].data(), self.unknown)
        self.assertEqual(added.count(), 0)

        self.page.apply_events([self.event(members=(self.alice, self.bob))])

        self.assertIsNone(graph._context_menu)
        self.assertFalse(menu.isVisible())
        self.assertEqual(added.count(), 0)

    def test_group_id_whois_button_uses_stored_profile_identity_and_ignores_empty_selection(self) -> None:
        """Request the selected group's owner and ID independently of its displayed title."""
        requested = QSignalSpy(self.page.group_id_whois_requested)
        self.page._request_group_id_whois()
        self.assertEqual(requested.count(), 0)
        self.populate()
        self.page.apply_events([self.event(profile=self.other, members=(self.bob,))])

        for index, profile in enumerate((self.local, self.other)):
            with self.subTest(profile=profile):
                self.page.set_profile(profile)
                self.page._group_id_label.setText('changed display text')
                QTest.mouseClick(self.page._group_id_label, Qt.MouseButton.LeftButton)
                self.assertEqual(requested.count(), index)
                QTest.mouseClick(self.page._group_id_whois_button, Qt.MouseButton.LeftButton)
                self.assertEqual(requested.count(), index + 1)
                self.assertEqual(requested.at(index), ['abcd', profile])

        self.page._group_list.setCurrentRow(-1)
        self.page._request_group_id_whois()
        self.assertEqual(requested.count(), 2)
        self.assertTrue(self.page._group_id_label.isHidden())
        self.assertTrue(self.page._group_id_whois_button.isHidden())

    def test_refresh_tracks_exact_known_members_and_ignores_duplicate_or_foreign_completions(self) -> None:
        """Dispatch a single sorted batch and keep foreign-profile or unknown-member events from completing it."""
        self.populate()
        refreshed = QSignalSpy(self.page.refresh_requested)
        QTest.mouseClick(self.page._refresh_button, Qt.MouseButton.LeftButton)
        expected = tuple(sorted((self.alice, self.bob)))
        self.assertEqual(refreshed.at(0), ['abcd', expected])
        self.assertFalse(self.page._refresh_button.isEnabled())
        self.assertEqual(self.page._refresh_button.text(), 'Refreshing (0/2)')
        self.page._request_refresh()
        self.assertEqual(refreshed.count(), 1)
        self.page.apply_refresh_events([])
        self.page.apply_refresh_events([
            RelayGroupRefreshEvent(self.timestamp, 'abcd', self.alice, self.other),
            RelayGroupRefreshEvent(self.timestamp, 'abcd', self.unknown, self.local)])
        self.assertEqual(self.page._refresh_button.text(), 'Refreshing (0/2)')
        completion = RelayGroupRefreshEvent(self.timestamp, 'abcd', self.alice, self.local)
        self.page.apply_refresh_events([completion, completion])
        self.assertEqual(self.page._refresh_button.text(), 'Refreshing (1/2)')
        self.page.apply_events([self.event(actor=self.bob, members=(self.alice,))])
        self.assertEqual(self.page._groups[(self.local, 'abcd')].claims[self.bob], {self.alice})
        self.assertEqual(self.page._refresh_button.text(), 'Refreshing (1/2)')
        self.assertFalse(self.page._refresh_button.isEnabled())
        self.page.apply_refresh_events([RelayGroupRefreshEvent(self.timestamp, 'abcd', self.bob, self.local)])
        self.assertEqual(self.page._refresh_progress_by_group, {})
        self.assertTrue(self.page._refresh_button.isEnabled())
        self.assertEqual(self.page._refresh_button.text(), 'Refresh')
        progress = GroupRefreshState({self.alice}, {self.unknown})
        self.assertEqual((progress.total, progress.done, progress.is_complete), (1, 0, False))
        self.assertTrue(GroupRefreshState(set()).is_complete)

    def test_empty_selection_and_unknown_only_groups_do_not_request_refresh(self) -> None:
        """Disabled refresh and late queued requests cannot dispatch an unbound or unserviceable group."""
        requested = QSignalSpy(self.page.refresh_requested)
        self.page._request_refresh()
        self.page.set_profile(self.local)
        self.page.apply_events([self.event(members=(self.unknown,))])
        self.page._request_refresh()
        self.assertEqual(requested.count(), 0)
        self.assertFalse(self.page._refresh_button.isEnabled())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_local_and_contact_announcements_keep_claims_separate_and_replace_full_structures(self) -> None:
        """Only local events change local membership; contact announcements update that actor's claims."""
        state = RelayGroupState('abcd')
        for header in (DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN, DatagramHeader.GROUP_STRUCTURE):
            with self.subTest(local_header=header):
                state.apply(self.event(header, members=(self.alice,)))
                self.assertEqual(state.local_members, {self.alice})
        state.apply(self.event(DatagramHeader.GROUP_ADD_MEMBER, members=(self.bob,)))
        state.apply(self.event(DatagramHeader.GROUP_REM_MEMBER, members=(self.alice,)))
        self.assertEqual(state.local_members, {self.bob})
        for header in (DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN, DatagramHeader.GROUP_STRUCTURE):
            with self.subTest(contact_header=header):
                state.apply(self.event(header, self.alice, (self.bob,)))
                self.assertEqual(state.claims[self.alice], {self.bob})
                self.assertEqual(state.local_members, {self.bob})
        self.assertIn(self.alice, state.joined_members)
        before = (set(state.local_members), set(state.claims[self.alice]),
                  set(state.joined_members), set(state.claimed_local_members))
        for actor in ('', self.alice):
            with self.subTest(non_membership_actor=actor):
                state.apply(self.event(DatagramHeader.MESSAGE, actor, (self.unknown,)))
                self.assertEqual((state.local_members, state.claims[self.alice],
                                  state.joined_members, state.claimed_local_members), before)
        state.apply(self.event(DatagramHeader.GROUP_ADD_MEMBER, self.alice, (self.unknown,)))
        state.apply(self.event(DatagramHeader.GROUP_REM_MEMBER, self.alice, (self.bob,)))
        self.assertEqual(state.claims[self.alice], {self.unknown})
        self.assertEqual(state.members, {self.alice, self.bob, self.unknown})
        state.apply(self.event(DatagramHeader.GROUP_EXIT_GROUP, self.alice))
        self.assertEqual(state.claims, {})
        self.assertNotIn(self.alice, state.joined_members)
        self.assertNotIn(self.alice, state.claimed_local_members)
        state.apply(self.event(DatagramHeader.GROUP_EXIT_GROUP))
        self.assertEqual(state.members, set())

    def test_same_group_id_and_contact_are_isolated_across_profiles(self) -> None:
        """Switching profiles projects the matching identity and known contacts without reassociating claims."""
        self.populate()
        self.page.apply_events([self.event(profile=self.other, members=(self.bob,)),
                                self.event(profile=self.local, group='efgh', members=(self.alice,))])
        self.page._group_list.setCurrentRow(1)
        self.page.set_profile(self.local)
        self.assertEqual(self.page._group_id_label.text(), 'efgh')
        self.page.set_profile(self.other)
        self.assertEqual(self.page._group_list.count(), 1)
        self.assertEqual(self.page._group_list.item(0).data(Qt.ItemDataRole.UserRole), (self.other, 'abcd'))
        self.assertEqual(cast(RelayGroupState, self.page._graph._group).local_members, {self.bob})
        self.assertEqual(self.page._known_addresses, set())
        self.page.apply_contact_updates([RelayContactUpdate(QueueSignal.RP_ADD_CONTACT_HEADER, self.bob, self.other)])
        self.assertTrue(self.page._refresh_button.isEnabled())
        self.page.apply_contact_updates([RelayContactUpdate(QueueSignal.RP_PROMOTE_CONTACT_HEADER, self.bob, self.other)])
        self.assertEqual(self.page._known_addresses, {self.bob})
        self.assertTrue(self.page._refresh_button.isEnabled())
        self.page.apply_contact_updates([RelayContactUpdate(QueueSignal.RP_REMOVE_CONTACT_HEADER, self.bob, self.other)])
        self.assertFalse(self.page._refresh_button.isEnabled())
        self.page.set_profile(self.local)
        self.assertEqual(self.page._known_addresses, {self.alice, self.bob})
        self.assertEqual(self.page._groups[(self.local, 'abcd')].local_members, {self.alice, self.bob, self.unknown})

    def test_local_exit_and_profile_pruning_clear_only_owned_groups_and_progress(self) -> None:
        """Removing a local group clears its list and refresh batch while hidden profile state remains intact."""
        self.populate()
        self.page._request_refresh()
        self.page.apply_events([self.event(profile=self.other, members=(self.bob,))])
        self.page.apply_events([self.event(DatagramHeader.GROUP_EXIT_GROUP)])
        self.assertEqual(self.page._group_list.count(), 0)
        self.assertTrue(self.page._group_id_label.isHidden())
        self.assertNotIn((self.local, 'abcd'), self.page._refresh_progress_by_group)
        self.assertIn((self.other, 'abcd'), self.page._groups)
        self.page.prune_profiles({self.other})
        self.assertEqual(set(self.page._groups), {(self.other, 'abcd')})
        self.assertNotIn(self.local, self.page._known_addresses_by_profile)
        self.page.prune_profiles(set())
        self.assertEqual(self.page._groups, {})
        self.assertEqual(self.page._refresh_progress_by_group, {})
        self.assertEqual(self.page._known_addresses_by_profile, {})

    def test_group_row_delete_menu_confirms_the_clicked_group(self) -> None:
        """Anchor the confirmation to the clicked row and wait for Relay to remove it."""
        self.populate()
        groups   = self.page._group_list
        group_id = GroupID(b'test')
        self.page.apply_events([self.event(group=str(index)) for index in range(7)])
        self.page.apply_events([self.event(group=group_id.hr_value),
                                self.event(group=group_id.hr_value, profile=self.other)])
        self.app.processEvents()
        row_rect = groups.visualItemRect(groups.item(groups.count() - 1))
        viewport = groups.viewport()
        click    = row_rect.center()
        anchor   = self.page.mapFromGlobal(viewport.mapToGlobal(QPoint(row_rect.right() + 1, click.y())))
        requests = QSignalSpy(self.page.group_deletion_requested)
        for choice in ('Cancel', 'Delete'):
            context = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, click, viewport.mapToGlobal(click))
            QCoreApplication.sendEvent(viewport, context)
            menu = self.app.activePopupWidget()
            assert isinstance(menu, QMenu)
            self.assertEqual([action.text() for action in menu.actions()], ['Delete'])
            QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(menu.actions()[0]).center())

            popover = self.page._delete_popover
            assert popover is not None
            self.assertEqual(popover.ARROW_EDGE, 'left')
            self.assertEqual(popover.pos() + QPoint(0, popover.height() // 2), anchor)
            self.assertEqual(popover._left_arrow_y(), popover.height() // 2)
            self.assertEqual(requests.count(), 0)
            self.assertEqual(groups.currentItem().text(), 'abcd')
            button = next(button for button in popover.findChildren(ActionButton) if button.text() == choice)
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            self.assertIsNone(self.page._delete_popover)

        self.assertEqual(requests.at(0), [group_id.hr_value, self.local])
        self.assertIn((self.local, group_id.hr_value), self.page._groups)
        profile = OnionPublicKeyProfile.from_onion_address(self.local)
        self.page.apply_events([RelayGroupDeletion(profile, group_id)])
        self.assertEqual(groups.count(), 8)
        self.assertNotIn((self.local, group_id.hr_value), self.page._groups)
        self.assertIn((self.other, group_id.hr_value), self.page._groups)

    def test_group_row_delete_menu_ignores_blank_space_and_stale_rows(self) -> None:
        """Dismiss the prompt when the group rows disappear or the page changes."""
        self.populate()
        groups   = self.page._group_list
        viewport = groups.viewport()
        blank    = viewport.rect().bottomLeft()
        QCoreApplication.sendEvent(viewport, QContextMenuEvent(
            QContextMenuEvent.Reason.Mouse, blank, viewport.mapToGlobal(blank)))
        self.assertIsNone(self.app.activePopupWidget())

        click   = groups.visualItemRect(groups.item(0)).center()
        context = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, click, viewport.mapToGlobal(click))
        QCoreApplication.sendEvent(viewport, context)
        menu = self.app.activePopupWidget()
        assert isinstance(menu, QMenu)
        self.page.set_profile(self.other)
        menu.actions()[0].trigger()
        self.assertIsNone(self.page._delete_popover)
        menu.close()

        self.page.set_profile(self.local)
        QCoreApplication.sendEvent(viewport, context)
        menu = self.app.activePopupWidget()
        assert isinstance(menu, QMenu)
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(menu.actions()[0]).center())
        self.assertIsNotNone(self.page._delete_popover)
        self.page.hide()
        self.assertIsNone(self.page._delete_popover)

    def test_member_list_preserves_expansion_and_routes_whois_for_titles_and_claims(self) -> None:
        """Render every claim direction and retain only one expanded member across refreshes."""
        self.populate()
        self.page.apply_events([self.event(actor=self.alice, members=(self.bob,)),
                                self.event(actor=self.bob, members=(self.unknown,))])
        self.page._view_button.click()
        tree = self.page._member_list
        requested = QSignalSpy(self.page.whois_requested)

        self.assertEqual(tree.topLevelItemCount(), 4)
        for index in range(tree.topLevelItemCount()):
            item = cast(QTreeWidgetItem, tree.topLevelItem(index))
            QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=tree.visualItemRect(item).center())
            self.assertTrue(item.isExpanded())
            tree.grab()
            for row_index in range(item.childCount()):
                row = cast(QTreeWidgetItem, item.child(row_index))
                rect = tree.visualItemRect(row)
                QTest.mouseMove(tree.viewport(), rect.center())
                QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
                if row.data(0, Qt.ItemDataRole.UserRole + 1):
                    button = GroupMemberDelegate.whois_rect(
                        rect, row.font(0), row.text(0), relationship_row=True)
                    QTest.mouseMove(tree.viewport(), button.center())
                    before = requested.count()
                    QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=button.center())
                    self.assertEqual(requested.count(), before + 1)
                    self.assertEqual(requested.at(before), [row.data(0, Qt.ItemDataRole.UserRole)])
                tree._expand_member(row)
            self.page._refresh_graph()
            self.assertTrue(cast(QTreeWidgetItem, tree.topLevelItem(index)).isExpanded())
            cast(QTreeWidgetItem, tree.topLevelItem(index)).setExpanded(False)
            self.assertEqual(cast(QTreeWidgetItem, tree.topLevelItem(index)).childCount(), 0)
        item = cast(QTreeWidgetItem, tree.topLevelItem(0))
        button = GroupMemberDelegate.whois_rect(tree.visualItemRect(item), item.font(0), item.text(0))
        if item.data(0, Qt.ItemDataRole.UserRole + 1):
            QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=button.center())
        QTest.mouseMove(tree.viewport(), QPoint(tree.viewport().width() - 1, tree.viewport().height() - 1))
        QTest.mouseClick(tree.viewport(), Qt.MouseButton.RightButton, pos=QPoint(1, 1))
        QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton,
                         pos=QPoint(tree.viewport().width() - 1, tree.viewport().height() - 1))
        tree.set_accent_color('#ff9900')
        self.assertEqual(tree._accent, '#ff9900')
        self.page._group_list.setCurrentRow(-1)
        self.assertEqual(tree.topLevelItemCount(), 0)
        self.page._view_button.click()
        self.assertEqual(self.page._membership_views.currentIndex(), 0)

    def test_large_graph_falls_back_to_list_and_list_handles_complete_and_missing_claims(self) -> None:
        """Keep large groups inspectable without painting a partial membership graph."""
        graph = self.page._graph
        graph.set_group(RelayGroupState('large', local_members={str(index) for index in range(33)}))
        graph.grab()
        self.assertEqual(graph._node_positions, {})
        tree = self.page._member_list
        state = RelayGroupState('pair', local_members={self.alice},
                                claimed_local_members={self.alice}, claims={self.alice: {self.local}})
        tree.set_group(state, self.local)
        tree.show()
        for index in range(tree.topLevelItemCount()):
            cast(QTreeWidgetItem, tree.topLevelItem(index)).setExpanded(True)
            tree.grab()
        tree.set_group(RelayGroupState('missing', local_members={self.alice, self.bob}), self.local)
        for index in range(tree.topLevelItemCount()):
            cast(QTreeWidgetItem, tree.topLevelItem(index)).setExpanded(True)
            tree.grab()
        tree.set_group(None, '')

    def test_member_list_without_local_address_contains_only_group_members(self) -> None:
        """Render known membership without adding an empty local identity."""
        tree = self.page._member_list
        tree.set_group(RelayGroupState('abcd', local_members={self.alice}), '')

        self.assertEqual(tree.topLevelItemCount(), 1)
        item = cast(QTreeWidgetItem, tree.topLevelItem(0))
        self.assertEqual(item.data(0, Qt.ItemDataRole.UserRole), self.alice)
