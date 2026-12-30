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

from dataclasses import dataclass
from typing import cast, Literal, Optional as O, TypeAlias

from PySide6.QtCore import QLocale, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLayoutItem, QPushButton, QScrollArea, QVBoxLayout, QWidget

from src.backend.relay.entities import RelayCircuitHop, RelayContactCircuits, RelayOnionCircuit
from src.backend.relay.process_onion_service import tor_circuits_hidden
from src.common.statics import FieldLength
from src.gui.common.theme.colors import (
    accent_palette,
    BG_NESTED_PANEL,
    CIRCUIT_RAIL,
    CONTROL_BACKGROUND,
    POPOVER_BACKGROUND,
    TEXT_CIRCUIT_MUTED,
    TEXT_NORMAL,
    TEXT_SECONDARY,
    WHITE,
)
from src.gui.common.widgets.icons import alpha_cropped_icon, ICON_ASSETS_PATH


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    Backend connection: route projection                   │
# └───────────────────────────────────────────────────────────────────────────┘

CircuitMarkerPosition: TypeAlias = Literal['first', 'middle', 'last']


@dataclass(frozen=True)
class _CircuitRouteRow:
    """Presentation-safe metadata for one rendered circuit row."""
    primary      : str
    secondary    : str  = ''
    address      : str  = ''
    country_code : str  = ''
    revealable   : bool = False
    muted        : bool = False


def _route_rows(endpoint_label         : str,
                contact_endpoint_label : str,
                circuit                : RelayOnionCircuit,
                ) -> list[_CircuitRouteRow]:
    """Build local and deliberately opaque contact-side route rows."""
    route_rows = [_CircuitRouteRow(endpoint_label)]
    route_rows.extend(_hop_row(hop, index, len(circuit.hops), circuit.purpose)
                      for index, hop in enumerate(circuit.hops))
    route_rows.extend(_contact_relay_rows(circuit.purpose))
    route_rows.append(_CircuitRouteRow(contact_endpoint_label))
    return route_rows


def _contact_relay_rows(purpose: str) -> list[_CircuitRouteRow]:
    """Describe contact-selected relays without fabricating unavailable metadata."""
    contact_relays = [
        _CircuitRouteRow('Tor Middle Relay', 'Contact selects', muted=True),
        _CircuitRouteRow('Tor Guard Relay',  'Contact selects', muted=True),
    ]
    if purpose == 'HS_CLIENT_REND':
        # The client-selected rendezvous point is already the final local hop.
        # The Onion Service selects one additional middle relay on its side.
        contact_relays.insert(0, _CircuitRouteRow('Tor Middle Relay', 'Contact selects', muted=True))
    return contact_relays


def _hop_row(hop: RelayCircuitHop, index: int, hop_count: int, purpose: str) -> _CircuitRouteRow:
    """Build visible relay metadata and its role in this local route."""
    if index == 0:
        role = 'Tor Guard Relay'
    elif index == hop_count - 1:
        role = ('Tor Rendezvous Point'
                if purpose in ('HS_CLIENT_REND', 'HS_SERVICE_REND')
                else 'Tor Introduction Point')
    else:
        role = 'Tor Middle Relay'

    secondary = hop.nickname or f'Fingerprint {hop.fingerprint[:12]}'
    return _CircuitRouteRow(role, secondary, hop.address, hop.country_code, revealable=True)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                  Styling / presentation: circuit controls                 │
# └───────────────────────────────────────────────────────────────────────────┘

class CircuitRouteMarker(QWidget):
    """Draw one node and its adjoining segment of a vertical circuit rail."""

    def __init__(self,
                 position     : CircuitMarkerPosition,
                 accent_color : str,
                 parent       : O[QWidget] = None,
                 ) -> None:
        """Create one position-aware route marker."""
        super().__init__(parent)
        self._position     : CircuitMarkerPosition = position
        self._accent_color : str                   = accent_color
        self.setFixedWidth(24)
        self.setMinimumHeight(38)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active Relay accent to the endpoint marker."""
        self._accent_color = accent_color
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Paint a restrained node-and-line route rather than a copied browser graphic."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        center_x = self.width() / 2
        center_y = self.height() / 2

        rail_color = QColor(CIRCUIT_RAIL)
        painter.setPen(QPen(rail_color, 2))
        if self._position != 'first':
            painter.drawLine(int(center_x), 0, int(center_x), int(center_y - 5))
        if self._position != 'last':
            painter.drawLine(int(center_x), int(center_y + 5), int(center_x), self.height())

        fill = QColor(self._accent_color) if self._position == 'first' else QColor(POPOVER_BACKGROUND)
        painter.setBrush(fill)
        painter.drawEllipse(QRectF(center_x - 4.5, center_y - 4.5, 9, 9))


class CollapseChevron(QWidget):
    """Draw centered collapse-state geometry without font-glyph baseline drift."""

    def __init__(self, parent: O[QWidget] = None) -> None:
        """Create a collapsed route-section chevron."""
        super().__init__(parent)
        self._expanded: bool = False
        self.setFixedSize(16, 16)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)

    def set_expanded(self, expanded: bool) -> None:
        """Select the downward or right-pointing centered chevron."""
        self._expanded = expanded
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Paint both states around the same 8×8 center point."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(TEXT_SECONDARY), 1.6,
                            Qt.PenStyle.SolidLine,
                            Qt.PenCapStyle.RoundCap,
                            Qt.PenJoinStyle.RoundJoin))
        if self._expanded:
            points = (QPointF(4, 6), QPointF(8, 10), QPointF(12, 6))
        else:
            points = (QPointF(6, 4), QPointF(10, 8), QPointF(6, 12))
        painter.drawPolyline(points)


class MaskedAddressWidget(QWidget):
    """Reveal one local relay's censored country, nickname, and IP on request."""

    def __init__(self,
                 address            : str,
                 relay_name         : str,
                 relay_name_label   : QLabel,
                 role_label         : QLabel,
                 country_flag_label : QLabel,
                 country_code       : str,
                 role               : str,
                 parent             : O[QWidget] = None,
                 ) -> None:
        """Create a masked local Tor relay identity control."""
        super().__init__(parent)
        self.setProperty('role', 'onionCircuitAddressControl')
        self._address            : str    = address
        self._relay_name         : str    = relay_name
        self._relay_name_label   : QLabel = relay_name_label
        self._role_label         : QLabel = role_label
        self._country_flag_label : QLabel = country_flag_label
        self._country_name       : str    = _country_name(country_code)
        self._country_flag       : str    = _country_flag(country_code)
        self._role               : str    = role
        self._revealed           : bool   = False

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self._address_label: QLabel = QLabel(_masked_ip_address(address) if address else '')
        self._address_label.setTextFormat(Qt.TextFormat.PlainText)
        self._address_label.setProperty('role', 'onionCircuitAddress')
        self._address_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._address_label.setMinimumWidth(112 if address else 0)
        self._address_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self._address_label)

        self._toggle_button: QPushButton = QPushButton('Show')
        self._toggle_button.setProperty('role', 'onionCircuitAddressToggle')
        self._toggle_button.setFixedSize(46, 24)
        self._toggle_button.clicked.connect(self._toggle_address)
        layout.addWidget(self._toggle_button)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _toggle_address(self, _checked: bool = False) -> None:
        """Reveal or mask only this local relay's identifying details."""
        self._revealed = not self._revealed
        self._relay_name_label.setText(self._relay_name if self._revealed else '•••')

        if not self._revealed:   role_text = f'••• · {self._role}'
        elif self._country_name: role_text = f'{self._country_name} · {self._role}'
        else:                    role_text = self._role
        self._role_label.setText(role_text)

        self._country_flag_label.setText(   self._country_flag if self._revealed and self._country_flag else '⚐')
        self._country_flag_label.setToolTip(self._country_name if self._revealed else '')

        if self._address:
            self._address_label.setText(self._address if self._revealed else _masked_ip_address(self._address))
        self._toggle_button.setText('Hide' if self._revealed else 'Show')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Circuit Route Presentation                         │
# └───────────────────────────────────────────────────────────────────────────┘

class OnionCircuitView(QWidget):
    """Render a local Tor route and the explicitly unknowable contact-side hops."""

    def __init__(self,
                 accent_color : str,
                 placeholder  : str        = 'Waiting for an established Tor circuit',
                 parent       : O[QWidget] = None,
                 ) -> None:
        """Create an empty route view for one circuit direction."""
        super().__init__(parent)
        self.setProperty('role', 'onionCircuit')

        self._accent_color      : str                                      = accent_color
        self._markers           : list[CircuitRouteMarker]                 = []
        self._displayed_circuit : O[tuple[str, str, O[RelayOnionCircuit]]] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        self._placeholder: QLabel = QLabel(placeholder)
        self._placeholder.setObjectName('mutedLabel')
        self._placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._placeholder.setWordWrap(True)
        layout.addWidget(self._placeholder)

        self._route: QWidget = QWidget()
        self._route.setProperty('role', 'onionCircuitRoute')
        self._route_layout: QVBoxLayout = QVBoxLayout(self._route)
        self._route_layout.setContentsMargins(0, 0, 0, 0)
        self._route_layout.setSpacing(0)
        layout.addWidget(self._route)
        self._route.hide()
        self.set_accent_color(accent_color)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply Relay's shared accent to this self-contained circuit view."""
        self._accent_color = accent_color
        for marker in self._markers:
            marker.set_accent_color(accent_color)
        accent, accent_highlight, _accent_muted = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QWidget[role="onionCircuit"],
            QWidget[role="onionCircuitRoute"],
            QWidget[role="onionCircuitRow"] {{
                background: transparent;
            }}
            QLabel {{
                background: transparent;
            }}
            QLabel[role="onionCircuitSecondary"] {{
                color: {TEXT_CIRCUIT_MUTED};
            }}
            QLabel[role="onionCircuitMuted"],
            QLabel[role="onionCircuitMutedDetail"] {{
                color: {TEXT_CIRCUIT_MUTED};
            }}
            QLabel[role="onionCircuitPrimary"] {{
                color: {TEXT_NORMAL};
            }}
            QLabel[role="onionCircuitAddress"] {{
                color: {TEXT_SECONDARY};
                font-family: monospace;
            }}
            QWidget[role="onionCircuitAddressControl"] {{
                background: transparent;
            }}
            QLabel[role="onionCircuitFlag"] {{
                background: transparent;
                border: 0;
                font-size: 18px;
            }}
            QPushButton[role="onionCircuitAddressToggle"] {{
                background: {CONTROL_BACKGROUND};
                border: 0;
                border-radius: 4px;
                color: {TEXT_NORMAL};
                font-size: 11px;
                font-weight: 600;
                padding: 1px 5px;
            }}
            QPushButton[role="onionCircuitAddressToggle"]:hover {{
                background: __ONION_ACCENT__;
                color: {WHITE};
            }}
            QPushButton[role="onionCircuitAddressToggle"]:pressed {{
                background: __ONION_ACCENT_HIGHLIGHT__;
                color: {WHITE};
            }}
        '''.replace('__ONION_ACCENT_HIGHLIGHT__', accent_highlight)
           .replace('__ONION_ACCENT__', accent))

    def set_circuit(self,
                    endpoint_label         : str,
                    contact_endpoint_label : str,
                    circuit                : O[RelayOnionCircuit],
                    ) -> None:
        """Show an established route without implying knowledge of contact-selected relays."""
        displayed_circuit = (endpoint_label, contact_endpoint_label, circuit)
        if displayed_circuit == self._displayed_circuit:
            return
        self._displayed_circuit = displayed_circuit
        self._clear_route()

        if circuit is None:
            self._placeholder.show()
            self._route.hide()
            return

        self._placeholder.hide()
        route_rows = _route_rows(endpoint_label, contact_endpoint_label, circuit)
        last_index = len(route_rows) - 1
        for index, route_row in enumerate(route_rows):
            position: CircuitMarkerPosition = ('first' if index == 0
                                               else 'last' if index == last_index
                                               else 'middle')
            self._append_route_row(route_row, position)

        self._route.show()

    def _append_route_row(self, route_row: _CircuitRouteRow, position: CircuitMarkerPosition) -> None:
        """Render one modeled circuit row."""
        row = QWidget()
        row.setProperty('role', 'onionCircuitRow')
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(8)

        marker = CircuitRouteMarker(position, self._accent_color)
        self._markers.append(marker)
        row_layout.addWidget(marker)

        country_flag: O[QLabel] = None
        if route_row.revealable or route_row.muted:
            flag_label = QLabel()
            if route_row.muted:
                flag_label.setPixmap(alpha_cropped_icon(ICON_ASSETS_PATH / 'onion_node.png').pixmap(22, 22))
                flag_label.setProperty('role', 'onionCircuitNode')
            else:
                flag_label.setText('⚐')
                flag_label.setProperty('role', 'onionCircuitFlag')
            flag_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            flag_label.setFixedWidth(30)
            flag_label.setToolTip('Contact-side relay' if route_row.muted else '')
            row_layout.addWidget(flag_label)
            country_flag = flag_label

        labels = QWidget()
        labels.setProperty('role', 'onionCircuitRow')
        labels_layout = QVBoxLayout(labels)
        labels_layout.setContentsMargins(0, 3, 0, 3)
        labels_layout.setSpacing(1)

        primary_label = QLabel(f'••• · {route_row.primary}' if route_row.revealable else route_row.primary)
        primary_label.setTextFormat(Qt.TextFormat.PlainText)
        primary_label.setProperty('role', 'onionCircuitMuted' if route_row.muted else 'onionCircuitPrimary')
        labels_layout.addWidget(primary_label)

        secondary_label: O[QLabel] = None
        if route_row.secondary:
            label = QLabel('•••' if route_row.revealable else route_row.secondary)
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setProperty(
                'role', 'onionCircuitMutedDetail' if route_row.muted else 'onionCircuitSecondary')
            secondary_label = label
            labels_layout.addWidget(label)
        row_layout.addWidget(labels, stretch=1)

        if route_row.revealable:
            # Local hop rows always include a relay name and country placeholder.
            row_layout.addWidget(MaskedAddressWidget(route_row.address, route_row.secondary,
                                                     cast(QLabel, secondary_label), primary_label, cast(QLabel, country_flag),
                                                     route_row.country_code, route_row.primary))

        self._route_layout.addWidget(row)

    def _clear_route(self) -> None:
        """Remove widgets belonging to the previous profile's circuit."""
        self._markers.clear()
        while self._route_layout.count():
            # Every route item is a row widget constructed by _append_route_row.
            item = cast(QLayoutItem, self._route_layout.takeAt(0))
            row  = cast(QWidget, item.widget())
            row.setParent(None)
            row.deleteLater()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                      Profile Circuit Tab Collection                       │
# └───────────────────────────────────────────────────────────────────────────┘

class OnionCircuitTab(QScrollArea):
    """Profile-scoped collection of collapsible contact circuit sections."""

    def __init__(self, accent_color: str) -> None:
        """Create an empty circuit tab using the active Relay accent."""
        super().__init__()

        self._accent_color : str                                            = accent_color
        self._sections     : dict[tuple[str, str], 'ContactCircuitSection'] = {}

        self._circuits_hidden = tor_circuits_hidden()

        self.setWidgetResizable(True)
        self.setFrameShape(QScrollArea.Shape.NoFrame)

        circuit_container = QWidget()
        circuit_layout    = QVBoxLayout(circuit_container)
        circuit_layout.setContentsMargins(18, 18, 18, 18)
        circuit_layout.setSpacing(10)

        placeholder_text = ("Circuits are hidden to maximize Tor's security" if self._circuits_hidden
                            else 'No contacts are available for this profile')
        self._placeholder: QLabel = QLabel(placeholder_text)
        self._placeholder.setObjectName('mutedLabel')
        self._placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._placeholder.setStyleSheet('background: transparent;')
        circuit_layout.addWidget(self._placeholder, stretch=1)

        self._sections_container : QWidget     = QWidget()
        self._sections_layout    : QVBoxLayout = QVBoxLayout(self._sections_container)

        self._sections_layout.setContentsMargins(0, 0, 0, 0)
        self._sections_layout.setSpacing(10)
        self._sections_layout.addStretch(1)
        self._sections_container.hide()
        circuit_layout.addWidget(self._sections_container, stretch=1)

        self.setWidget(circuit_container)

    def set_circuits(self, profile_address: str, circuits: dict[str, RelayContactCircuits]) -> None:
        """Reconcile contact sections while preserving their expanded state."""
        if self._circuits_hidden:
            return

        wanted = {(profile_address, contact_address) for contact_address in circuits}
        for identity in tuple(self._sections):
            if identity in wanted:
                continue

            removed_section = self._sections.pop(identity)
            self._sections_layout.removeWidget(removed_section)
            removed_section.deleteLater()

        for contact_address in sorted(circuits):
            identity = (profile_address, contact_address)
            current_section = self._sections.get(identity)
            if current_section is None:
                current_section = ContactCircuitSection(profile_address, contact_address, self._accent_color)
                self._sections[identity] = current_section
                self._sections_layout.insertWidget(self._sections_layout.count() - 1, current_section)
            current_section.set_circuits(circuits[contact_address])

        self._placeholder.setVisible(not circuits)
        self._sections_container.setVisible(bool(circuits))

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent to every contact accordion and route."""
        self._accent_color = accent_color
        for section in self._sections.values():
            section.set_accent_color(accent_color)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                      Contact Circuit Pair Accordion                       │
# └───────────────────────────────────────────────────────────────────────────┘

class ContactCircuitSection(QWidget):
    """Collapsible incoming/outgoing circuit pair for one contact."""

    def __init__(self,
                 profile_address : str,
                 contact_address : str,
                 accent_color    : str,
                 parent          : O[QWidget] = None,
                 ) -> None:
        """Create a collapsed incoming/outgoing circuit section."""
        super().__init__(parent)
        self.setProperty('role', 'contactCircuitSection')
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._profile_address : str = profile_address
        self._accent_color    : str = accent_color

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        header = QWidget()
        header.setProperty('role', 'contactCircuitHeader')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(10, 7, 10, 7)
        header_layout.setSpacing(8)
        self._arrow: CollapseChevron = CollapseChevron()
        header_layout.addWidget(self._arrow)
        truncation = FieldLength.ONION_ADDRESS_TRUNC

        self._toggle: QPushButton = QPushButton(f'Onion circuit for contact {contact_address[:truncation]}')
        self._toggle.setProperty('role', 'contactCircuitToggle')
        self._toggle.setCheckable(True)
        self._toggle.setChecked(False)
        self._toggle.clicked.connect(self._set_expanded)

        header_layout.addWidget(self._toggle, stretch=1)
        layout.addWidget(header)

        self._details: QWidget = QWidget()
        self._details.setProperty('role', 'contactCircuitDetails')
        details_layout = QVBoxLayout(self._details)
        details_layout.setContentsMargins(12, 4, 12, 14)
        details_layout.setSpacing(18)

        self._outgoing_view: OnionCircuitView = self._circuit_column(
            details_layout,
            'Incoming',
            'Waiting for a client-side rendezvous circuit')
        self._incoming_view: OnionCircuitView = self._circuit_column(
            details_layout,
            'Outgoing',
            'Waiting for a service-side rendezvous circuit')
        self._details.hide()
        layout.addWidget(self._details)
        self.set_accent_color(accent_color)

    def _circuit_column(self,
                        parent_layout : QVBoxLayout,
                        heading       : str,
                        placeholder   : str,
                        ) -> OnionCircuitView:
        """Add one full-width direction row."""
        column = QWidget()
        column.setProperty('role', 'contactCircuitColumn')
        layout = QVBoxLayout(column)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        heading_label = QLabel(heading)
        heading_label.setProperty('role', 'contactCircuitHeading')
        layout.addWidget(heading_label)
        view = OnionCircuitView(self._accent_color, placeholder)
        layout.addWidget(view)
        layout.addStretch(1)
        parent_layout.addWidget(column)
        return view

    def _set_expanded(self, expanded: bool) -> None:
        """Expand or collapse the two circuit columns."""
        self._details.setVisible(expanded)
        self._arrow.set_expanded(expanded)

    def set_circuits(self, circuits: RelayContactCircuits) -> None:
        """Refresh both local views without changing accordion state."""
        truncation = FieldLength.ONION_ADDRESS_TRUNC
        profile    = self._profile_address[:truncation]
        self._outgoing_view.set_circuit(f'TFC Relay client for profile U:{profile}',
                                        'TFC Relay Onion Service for contact',
                                        circuits.outgoing)
        self._incoming_view.set_circuit(f'TFC Relay Onion Service for profile U:{profile}',
                                        'TFC Relay client for contact',
                                        circuits.incoming)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent and contact-card styling."""
        self._accent_color = accent_color
        accent, accent_highlight, _accent_muted = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QWidget[role="contactCircuitHeader"],
            QWidget[role="contactCircuitDetails"],
            QWidget[role="contactCircuitColumn"] {{
                background: transparent;
            }}
            QWidget[role="contactCircuitSection"] {{
                background: {BG_NESTED_PANEL};
                border: 0;
                border-radius: 8px;
            }}
            QPushButton[role="contactCircuitToggle"] {{
                background: transparent;
                border: 0;
                color: {TEXT_NORMAL};
                font-weight: 600;
                padding: 0;
                text-align: left;
            }}
            QPushButton[role="contactCircuitToggle"]:hover {{
                color: __ONION_ACCENT__;
            }}
            QPushButton[role="contactCircuitToggle"]:pressed {{
                color: __ONION_ACCENT_HIGHLIGHT__;
            }}
            QLabel[role="contactCircuitHeading"] {{
                background: transparent;
                color: {TEXT_NORMAL};
                font-weight: 600;
            }}
        '''.replace('__ONION_ACCENT_HIGHLIGHT__', accent_highlight)
           .replace('__ONION_ACCENT__', accent))
        self._outgoing_view.set_accent_color(accent_color)
        self._incoming_view.set_accent_color(accent_color)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                       Localization and IP Masking                         │
# └───────────────────────────────────────────────────────────────────────────┘

def _country_name(country_code: str) -> str:
    """Return Qt's localized country name for Tor's two-letter GeoIP code."""
    if len(country_code) != 2:
        return ''
    territory = QLocale.codeToTerritory(country_code.upper())
    if territory == QLocale.Country.AnyTerritory:
        return ''
    return QLocale.territoryToString(territory)


def _country_flag(country_code: str) -> str:
    """Return the regional-indicator emoji flag for a two-letter country code."""
    uppercase_code = country_code.upper()
    if len(uppercase_code) != 2 or not uppercase_code.isascii() or not uppercase_code.isalpha():
        return ''
    return ''.join(chr(0x1F1E6 + ord(character) - ord('A')) for character in uppercase_code)


def _masked_ip_address(address: str) -> str:
    """Mask an IP while retaining its familiar separator structure."""
    if address.count('.') == 3:
        return '•••.•••.•••.•••'
    if ':' in address:
        return ':'.join('••••' for _part in address.split(':'))
    return '•••.•••.•••.•••'
