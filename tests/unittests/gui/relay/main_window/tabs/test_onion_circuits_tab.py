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

from dataclasses import replace
from typing import cast, ClassVar
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QVBoxLayout, QWidget
from shiboken6 import isValid

from src.backend.relay.entities import RelayCircuitHop, RelayContactCircuits, RelayOnionCircuit
from src.gui.common.theme.colors import ACCENT
from src.gui.relay.main_window.tabs import onion_circuits_tab
from src.gui.relay.main_window.tabs.onion_circuits_tab import CircuitRouteMarker, ContactCircuitSection, MaskedAddressWidget, OnionCircuitTab
from tests.factories import create_contact


class TestOnionCircuit(unittest.TestCase):
    """Keep route metadata private until requested and associate both directions with their full identity."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real circuit widgets, painting and native reveal controls."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build distinct profile/contact routes with different local relay metadata."""
        with patch('src.backend.relay.process_onion_service.platform_is_tails', return_value=False):
            self.tab = OnionCircuitTab(ACCENT)
        self.tab.resize(900, 900)
        self.tab.show()
        self.local = create_contact('Local').onion_address
        self.other = create_contact('Other profile').onion_address
        self.alice = create_contact().onion_address
        self.bob = create_contact('Bob').onion_address
        self.hops = (RelayCircuitHop('f1', 'GuardNode', '192.0.2.1', 'fi'),
                     RelayCircuitHop('f2', 'MiddleNode', '2001:db8::2', 'us'),
                     RelayCircuitHop('f3', 'RendezvousNode', '192.0.2.3', 'de'))
        self.outgoing = RelayOnionCircuit(self.alice, '7', 'HS_CLIENT_REND', self.hops)
        self.incoming = RelayOnionCircuit(self.local, '8', 'HS_SERVICE_REND',
                                          (self.hops[0], self.hops[1], RelayCircuitHop('f4', 'ServiceNode', '', 'se')))
        self.pair = RelayContactCircuits(self.local, self.alice, self.outgoing, self.incoming)

    def tearDown(self) -> None:
        """Delete routes and process detached row deletion."""
        self.tab.close()
        self.tab.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    @staticmethod
    def text(widget: QWidget) -> str:
        """Collect label text to check visible metadata and hidden identity leaks."""
        return '\n'.join(label.text() for label in widget.findChildren(QLabel))

    def section(self) -> ContactCircuitSection:
        """Render the bound pair and expand its real accordion."""
        self.tab.set_circuits(self.local, {self.alice: self.pair})
        section = self.tab._sections[(self.local, self.alice)]
        QTest.mouseClick(section._toggle, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        return section

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_tails_and_source_override_keep_circuit_updates_hidden(self) -> None:
        """Keep the security message visible when a hidden tab receives circuit data."""
        for is_tails, always_hide in ((True, False), (False, True)):
            with self.subTest(is_tails=is_tails, always_hide=always_hide):
                with (
                    patch('src.backend.relay.process_onion_service.platform_is_tails', return_value=is_tails),
                    patch('src.backend.relay.process_onion_service.ALWAYS_HIDE_TOR_CIRCUITS', always_hide),
                ):
                    tab = OnionCircuitTab(ACCENT)
                self.addCleanup(tab.deleteLater)

                tab.set_circuits(self.local, {self.alice: self.pair})

                self.assertEqual(self.text(tab), "Circuits are hidden to maximize Tor's security")
                self.assertFalse(tab._placeholder.isHidden())
                self.assertFalse(tab.findChildren(ContactCircuitSection))

    def test_empty_tab_is_centered_and_new_sections_start_collapsed(self) -> None:
        """No contacts shows the placeholder; populated sections remain collapsed until their own action."""
        self.assertEqual(self.tab._placeholder.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertEqual(self.tab._placeholder.objectName(), 'mutedLabel')
        layout = cast(QVBoxLayout, cast(QWidget, self.tab._placeholder.parentWidget()).layout())
        self.assertEqual(layout.stretch(layout.indexOf(self.tab._placeholder)), 1)
        self.assertTrue(self.tab._sections_container.isHidden())
        self.tab.set_circuits(self.local, {self.alice: self.pair})
        section = self.tab._sections[(self.local, self.alice)]
        self.assertTrue(self.tab._placeholder.isHidden())
        self.assertTrue(section._details.isHidden())
        self.assertFalse(section._toggle.isChecked())
        self.assertEqual(section._toggle.text(), f'Onion circuit for contact {self.alice[:5]}')
        section._arrow.grab()
        QTest.mouseClick(section._toggle, Qt.MouseButton.LeftButton)
        section._arrow.grab()
        self.assertFalse(section._details.isHidden())
        QTest.mouseClick(section._toggle, Qt.MouseButton.LeftButton)
        self.assertTrue(section._details.isHidden())

    def test_route_models_distinguish_local_roles_and_opaque_contact_side(self) -> None:
        """Local hop metadata remains exact; contact-selected relays have no invented IP or nickname."""
        rows = onion_circuits_tab._route_rows('Local endpoint', 'Contact endpoint', self.outgoing)
        self.assertEqual([row.primary for row in rows],
                         ['Local endpoint', 'Tor Guard Relay', 'Tor Middle Relay', 'Tor Rendezvous Point',
                          'Tor Middle Relay', 'Tor Middle Relay', 'Tor Guard Relay', 'Contact endpoint'])
        self.assertEqual(rows[1].address, '192.0.2.1')
        self.assertEqual(rows[2].country_code, 'us')
        self.assertTrue(all(row.muted and not row.revealable and row.address == ''
                            for row in onion_circuits_tab._contact_relay_rows('HS_SERVICE_REND')))
        self.assertEqual(len(onion_circuits_tab._contact_relay_rows('HS_SERVICE_REND')), 2)
        self.assertEqual(len(onion_circuits_tab._contact_relay_rows('HS_CLIENT_REND')), 3)
        anonymous = RelayCircuitHop('12345678901234567890', '', '', '')
        row = onion_circuits_tab._hop_row(anonymous, 2, 3, 'HS_CLIENT_INTRO')
        self.assertEqual((row.primary, row.secondary), ('Tor Introduction Point', 'Fingerprint 123456789012'))
        self.assertEqual(onion_circuits_tab._hop_row(anonymous, 0, 1, 'HS_CLIENT_REND').primary, 'Tor Guard Relay')

    def test_complete_bidirectional_graph_keeps_all_local_metadata_masked(self) -> None:
        """Both route directions keep local geography private and contact-selected relays anonymous."""
        incoming = replace(self.incoming, hops=self.hops[:-1] +
                           (RelayCircuitHop('f4', 'ServiceMiddleNode', '192.0.2.4', 'se'), self.hops[-1]))
        self.pair = replace(self.pair, incoming=incoming)
        section = self.section()
        text = self.text(section)
        for value, count in (('Tor Middle Relay', 6), ('Tor Guard Relay', 4), ('Contact selects', 5)):
            with self.subTest(value=value):
                self.assertEqual(text.count(value), count)
        self.assertNotIn('🧅', text)
        onions = [label for label in section.findChildren(QLabel) if label.property('role') == 'onionCircuitNode']
        self.assertEqual(len(onions), 5)
        self.assertTrue(all(not label.pixmap().isNull() and label.toolTip() == 'Contact-side relay'
                            for label in onions))
        for value in ('Incoming', 'Outgoing', 'TFC Relay Onion Service for contact',
                      'TFC Relay client for contact', '••• · Tor Guard Relay',
                      '••• · Tor Rendezvous Point', '•••.•••.•••.•••'):
            self.assertIn(value, text)
        for secret in ('Finland', 'United States', 'Germany', 'Sweden', '🇫🇮', '🇺🇸', '🇩🇪', '🇸🇪',
                       'GuardNode', 'MiddleNode', 'RendezvousNode', 'ServiceMiddleNode',
                       '192.0.2.1', '192.0.2.3', '192.0.2.4', '2001:db8::2', '(contact)'):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, text)
        flags = [label for label in section.findChildren(QLabel)
                 if label.property('role') == 'onionCircuitFlag']
        self.assertEqual(len(flags), 7)
        self.assertTrue(all(label.text() == '⚐' and not label.toolTip() for label in flags))
        self.assertEqual([label.text() for label in section.findChildren(QLabel)
                          if label.property('role') == 'onionCircuitMuted'],
                         ['Tor Middle Relay', 'Tor Middle Relay', 'Tor Guard Relay',
                          'Tor Middle Relay', 'Tor Guard Relay'])
        self.assertEqual([label.text() for label in section.findChildren(QLabel)
                          if label.property('role') == 'onionCircuitMutedDetail'], ['Contact selects'] * 5)

    def test_country_and_address_formatting_handle_unavailable_external_metadata(self) -> None:
        """Unknown geography stays unnamed and masking preserves familiar IP separators."""
        self.assertEqual(onion_circuits_tab._country_name('fi'), 'Finland')
        self.assertEqual(onion_circuits_tab._country_flag('fi'), '🇫🇮')
        for country in ('', 'unknown', 'zz'):
            self.assertEqual(onion_circuits_tab._country_name(country), '')
        for country in ('', 'abc', 'f1', 'éé'):
            self.assertEqual(onion_circuits_tab._country_flag(country), '')
        self.assertEqual(onion_circuits_tab._masked_ip_address('192.0.2.3'), '•••.•••.•••.•••')
        self.assertEqual(onion_circuits_tab._masked_ip_address('2001:db8::2'), '••••:••••:••••:••••')
        self.assertEqual(onion_circuits_tab._masked_ip_address('unavailable'), '•••.•••.•••.•••')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_reveal_is_local_to_one_hop_and_repeated_polling_preserves_it(self) -> None:
        """One reveal discloses only that hop; an unchanged backend snapshot preserves the same controls."""
        section = self.section()
        view = section._outgoing_view
        initial = self.text(view)
        for secret in ('GuardNode', 'MiddleNode', 'RendezvousNode', '192.0.2.3', 'Finland', 'Germany', '🇩🇪'):
            self.assertNotIn(secret, initial)
        self.assertEqual(initial.count('Contact selects'), 3)
        controls = view.findChildren(MaskedAddressWidget)
        self.assertEqual(len(controls), 3)
        last = controls[-1]
        QTest.mouseClick(last._toggle_button, Qt.MouseButton.LeftButton)
        revealed = self.text(view)
        for value in ('RendezvousNode', '192.0.2.3', 'Germany · Tor Rendezvous Point', '🇩🇪'):
            self.assertIn(value, revealed)
        for secret in ('GuardNode', 'MiddleNode', '192.0.2.1', 'Finland', '🇫🇮'):
            self.assertNotIn(secret, revealed)
        self.assertEqual(last._country_flag_label.toolTip(), 'Germany')
        self.tab.set_circuits(self.local, {self.alice: self.pair})
        self.assertIs(view.findChildren(MaskedAddressWidget)[-1], last)
        self.assertEqual(last._toggle_button.text(), 'Hide')
        QTest.mouseClick(last._toggle_button, Qt.MouseButton.LeftButton)
        self.assertNotIn('192.0.2.3', self.text(view))
        self.assertEqual(last._country_flag_label.toolTip(), '')
        self.assertEqual(last._toggle_button.text(), 'Show')

    def test_missing_country_and_ip_still_allow_relay_name_reveal_as_plain_text(self) -> None:
        """Partial Tor metadata is usable and markup in external nicknames cannot impersonate formatted UI text."""
        section = self.section()
        circuit = replace(self.outgoing, circuit_id='markup', hops=(RelayCircuitHop('fingerprint', '<b>Guard</b>', '', 'zz'),))
        section._outgoing_view.set_circuit('Local', 'Contact', circuit)
        control = section._outgoing_view.findChildren(MaskedAddressWidget)[0]
        self.assertEqual(control._address_label.text(), '')
        QTest.mouseClick(control._toggle_button, Qt.MouseButton.LeftButton)
        self.assertEqual(control._relay_name_label.text(), '<b>Guard</b>')
        self.assertEqual(control._relay_name_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(control._role_label.text(), 'Tor Guard Relay')
        QTest.mouseClick(control._toggle_button, Qt.MouseButton.LeftButton)
        self.assertEqual(control._relay_name_label.text(), '•••')
        self.assertEqual(control._address_label.text(), '')
        circuit = replace(circuit, circuit_id='unnamed', hops=(RelayCircuitHop('fingerprint', '', '', ''),))
        section._outgoing_view.set_circuit('Local', 'Contact', circuit)
        control = section._outgoing_view.findChildren(MaskedAddressWidget)[0]
        QTest.mouseClick(control._toggle_button, Qt.MouseButton.LeftButton)
        self.assertEqual(control._country_flag_label.text(), '⚐')
        self.assertEqual(control._role_label.text(), 'Tor Guard Relay')
        self.assertEqual(control._relay_name_label.text(), 'Fingerprint fingerprint')

    def test_changed_route_remasks_replacement_and_deletes_detached_controls(self) -> None:
        """A new circuit snapshot replaces revealed metadata while keeping the contact accordion expanded."""
        section = self.section()
        old = section._outgoing_view.findChildren(MaskedAddressWidget)[0]
        QTest.mouseClick(old._toggle_button, Qt.MouseButton.LeftButton)
        self.assertIn('GuardNode', self.text(section._outgoing_view))
        replacement = replace(self.outgoing, circuit_id='new', hops=(RelayCircuitHop('other', 'Replacement', '203.0.113.7', 'gb'),))
        self.tab.set_circuits(self.local, {self.alice: replace(self.pair, outgoing=replacement)})
        self.assertFalse(section._details.isHidden())
        self.assertNotIn('GuardNode', self.text(section))
        self.assertNotIn('Replacement', self.text(section))
        self.assertNotIn('203.0.113.7', self.text(section))
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(isValid(old))
        self.tab.set_accent_color('#ff9900')
        self.assertIn('#ff9900', section.styleSheet())
        self.assertTrue(all(marker._accent_color == '#ff9900'
                            for marker in section._outgoing_view.findChildren(CircuitRouteMarker)))
        for marker in section._outgoing_view.findChildren(CircuitRouteMarker):
            marker.grab()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_directional_snapshots_are_exact_and_missing_routes_show_their_own_placeholder(self) -> None:
        """Client and service routes keep their own hop data and profile/contact endpoint labels."""
        section = self.section()
        self.assertEqual(section._outgoing_view._displayed_circuit,
                         (f'TFC Relay client for profile U:{self.local[:5]}', 'TFC Relay Onion Service for contact', self.outgoing))
        self.assertEqual(section._incoming_view._displayed_circuit,
                         (f'TFC Relay Onion Service for profile U:{self.local[:5]}', 'TFC Relay client for contact', self.incoming))
        self.assertNotIn('ServiceNode', self.text(section._outgoing_view))
        self.assertNotIn('RendezvousNode', self.text(section._incoming_view))
        incoming = section._incoming_view.findChildren(MaskedAddressWidget)[-1]
        outgoing = section._outgoing_view.findChildren(MaskedAddressWidget)[-1]
        QTest.mouseClick(incoming._toggle_button, Qt.MouseButton.LeftButton)
        QTest.mouseClick(outgoing._toggle_button, Qt.MouseButton.LeftButton)
        self.assertIn('ServiceNode', self.text(section._incoming_view))
        self.assertIn('RendezvousNode', self.text(section._outgoing_view))
        self.assertNotIn('ServiceNode', self.text(section._outgoing_view))
        self.assertNotIn('RendezvousNode', self.text(section._incoming_view))
        self.tab.set_circuits(self.local, {self.alice: replace(self.pair, outgoing=None, incoming=None)})
        self.assertTrue(section._outgoing_view._route.isHidden())
        self.assertFalse(section._outgoing_view._placeholder.isHidden())
        self.assertEqual(section._outgoing_view._placeholder.text(), 'Waiting for a client-side rendezvous circuit')
        self.assertEqual(section._incoming_view._placeholder.text(), 'Waiting for a service-side rendezvous circuit')
        self.assertEqual(section._outgoing_view._route_layout.count(), 0)
        self.assertEqual(section._incoming_view._route_layout.count(), 0)

    def test_profile_switch_replaces_same_contact_section_and_contact_removal_clears_routes(self) -> None:
        """Full profile/contact tuples own sections; changing profile cannot reuse another profile's revealed route."""
        original = self.section()
        self.tab.set_circuits(self.local, {self.alice: self.pair,
                                         self.bob: RelayContactCircuits(self.local, self.bob)})
        self.assertEqual(set(self.tab._sections), {(self.local, self.alice), (self.local, self.bob)})
        other = RelayContactCircuits(self.other, self.alice, incoming=replace(self.incoming, circuit_id='other'))
        self.tab.set_circuits(self.other, {self.alice: other})
        self.assertEqual(set(self.tab._sections), {(self.other, self.alice)})
        current = self.tab._sections[(self.other, self.alice)]
        self.assertIsNot(current, original)
        self.assertTrue(current._details.isHidden())
        QTest.mouseClick(current._toggle, Qt.MouseButton.LeftButton)
        self.assertIn(f'profile U:{self.other[:5]}', self.text(current))
        self.assertNotIn(f'profile U:{self.local[:5]}', self.text(current))
        self.tab.set_circuits(self.other, {})
        self.assertEqual(self.tab._sections, {})
        self.assertFalse(self.tab._placeholder.isHidden())
        self.assertTrue(self.tab._sections_container.isHidden())
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertFalse(isValid(original))
        self.assertFalse(isValid(current))
