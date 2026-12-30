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

import math

from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from html import escape
from typing import cast, Optional as O, TypeAlias

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QPoint, QPointF, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (QColor, QFont, QFontMetrics, QHideEvent, QMouseEvent, QPainter,
                           QPainterPath, QPaintEvent, QPalette, QPen, QResizeEvent,)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QGridLayout, QHBoxLayout, QLabel, QListWidget,
                               QListWidgetItem, QMenu, QPushButton, QScrollArea, QSplitter, QStackedWidget,
                               QStyledItemDelegate, QStyleOptionViewItem, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget)

from src.backend.relay.entities import RelayContactUpdate, RelayGroupDeletion, RelayGroupEvent, RelayGroupRefreshEvent
from src.common.statics import DatagramHeader, FieldLength, OnionAddress, QueueSignal
from src.gui.common.theme.colors import (ACCENT, accent_palette, BG_1_PANEL, BG_NESTED_PANEL, CARD_OUTLINE, TEXT_CAUTION,
                                         TEXT_DANGER, TEXT_MUTED, TEXT_NEW, TEXT_NORMAL, CONTROL_BACKGROUND, CONTROL_BORDER, WHITE)
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle
from src.gui.common.widgets.chrome import ClickableLabel
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase


GroupIdentity: TypeAlias = tuple[str, str]


def filter_tfc_address(address: str) -> str:
    """Return lowercase Base32 TFC address characters for group view state."""
    allowed_chars = set(OnionAddress.CHARSET)
    return ''.join(char.lower() for char in address if char.lower() in allowed_chars)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    Backend connection: membership claims                  │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(slots=True)
class RelayGroupState:
    """Relay-visible membership claims for one public group ID."""
    group_id              : str
    local_members         : set[str]            = field(default_factory=set)
    joined_members        : set[str]            = field(default_factory=set)
    claimed_local_members : set[str]            = field(default_factory=set)
    claims                : dict[str, set[str]] = field(default_factory=dict)

    @property
    def members(self) -> set[str]:
        """Return all addresses currently referenced by this group."""
        members = set(self.local_members)
        members.update(self.claims)
        for claimed_members in self.claims.values():
            members.update(claimed_members)
        return members

    def claims_member(self,
                      source      : str,
                      target      : str,
                      own_address : str,
                      ) -> bool:
        """Return the announced relationship, including claims about the local user."""
        if source == own_address:
            return target in self.local_members
        if target == own_address:
            return source in self.claimed_local_members
        return target in self.claims.get(source, set())

    def apply(self, event: RelayGroupEvent) -> None:
        """Apply one local or contact-originated group announcement."""
        members = set(event.members)

        # A full structure replaces the announcing participant's previous claim.
        if event.header == DatagramHeader.GROUP_STRUCTURE:
            if event.actor == '':
                self.local_members = members
            else:
                self.claims[event.actor] = members
                self.claimed_local_members.add(event.actor)
                self.joined_members.add(event.actor)
            return

        # Local events mutate the Relay user's authoritative membership view.
        if event.actor == '':
            if event.header in (DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN): self.local_members = members
            elif event.header == DatagramHeader.GROUP_ADD_MEMBER:                        self.local_members.update(members)
            elif event.header == DatagramHeader.GROUP_REM_MEMBER:                        self.local_members.difference_update(members)
            elif event.header == DatagramHeader.GROUP_EXIT_GROUP:                        self.local_members.clear()
            return

        # Contact events mutate only that contact's reported membership claim.
        actor = event.actor
        if event.header in (DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN):
            self.claims[actor] = members
        elif event.header == DatagramHeader.GROUP_ADD_MEMBER:
            self.claims.setdefault(actor, set()).update(members)
        elif event.header == DatagramHeader.GROUP_REM_MEMBER:
            self.claims.setdefault(actor, set()).difference_update(members)
        elif event.header == DatagramHeader.GROUP_EXIT_GROUP:
            self.claims.pop(actor, None)
            self.joined_members.discard(actor)
            self.claimed_local_members.discard(actor)

        if event.header != DatagramHeader.GROUP_EXIT_GROUP:
            self.claimed_local_members.add(actor)
        if event.header == DatagramHeader.GROUP_JOIN:
            self.joined_members.add(actor)


@dataclass(slots=True)
class GroupRefreshState:
    """UI progress for one group-member-list refresh batch."""
    targets   : set[str]
    completed : set[str] = field(default_factory=set)

    @property
    def total(self) -> int:
        """Return number of refresh targets."""
        return len(self.targets)

    @property
    def done(self) -> int:
        """Return number of completed refresh attempts."""
        return len(self.completed & self.targets)

    @property
    def is_complete(self) -> bool:
        """Return True once every target has produced a completion event."""
        return self.done >= self.total


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                 Styling / presentation: membership graph                  │
# └───────────────────────────────────────────────────────────────────────────┘

class GroupGraphWidget(QWidget):
    """Polygon graph of Relay-visible group membership claims."""
    add_as_contact_requested = Signal(str)
    whois_requested          = Signal(str)

    NODE_HIT_RADIUS     = 28.0
    MAX_GRAPH_ADDRESSES = 32

    def __init__(self, accent_color: str = ACCENT) -> None:
        """Create an empty group graph."""
        super().__init__()
        self._group           : O[RelayGroupState] = None
        self._own_address     : str                = ''
        self._known_addresses : set[str]           = set()
        self._node_positions  : dict[str, QPointF] = {}
        self._context_menu    : O[QMenu]           = None
        self._accent_color    : str                = accent_palette(accent_color)[0]

        self.setMinimumSize(480, 420)
        self.setMouseTracking(True)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Group Graph State                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to bidirectional relationship lines."""
        self._accent_color = accent_palette(accent_color)[0]
        self.update()

    def set_group(self, group: O[RelayGroupState]) -> None:
        """Retain a member's Add menu while refreshing its profile/group state in place."""
        menu = self._context_menu
        if menu is not None:
            address = menu.actions()[0].data()
            if (group is not self._group or group is None or address not in group.members
                    or not self._is_unknown_contact(address)):
                self._close_context_menu()
        self._group = group
        self.update()

    def set_known_addresses(self, addresses: set[str]) -> None:
        """Update addresses that Relay knows as configured contacts."""
        self._known_addresses = set(addresses)
        self.update()

    def set_own_address(self, address: str) -> None:
        """Update the local Relay address rendered as the graph's first node."""
        self._own_address = address
        self.update()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Group Graph Rendering                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw relationship lines, arrows, and floating address labels."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Render the same centered empty state for no selected group or no members.
        if self._group is None:
            self._node_positions.clear()
            painter.setPen(QColor(TEXT_MUTED))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, 'The group members will be shown here')
            return

        addresses = self._addresses()
        if not addresses:
            self._node_positions.clear()
            painter.setPen(QColor(TEXT_MUTED))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, 'The group members will be shown here')
            return

        # Bound quadratic painting work without presenting a partial membership graph.
        if len(addresses) > self.MAX_GRAPH_ADDRESSES:
            self._node_positions.clear()
            painter.setPen(QColor(TEXT_MUTED))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter,
                             f'This group references {len(addresses)} addresses.\n'
                             f'The membership graph is shown for up to {self.MAX_GRAPH_ADDRESSES} addresses.\n'
                             'Switch to List to inspect membership claims.')
            return

        # Lay out nodes before drawing pairwise claims beneath their labels.
        self._node_positions = self._circle_positions(addresses)

        for index, first in enumerate(addresses):
            for second in addresses[index + 1:]:
                self._draw_relationship(painter, first, second)

        for address in addresses:
            self._draw_node(painter, address)

        if len(addresses) == 1:
            center = self._node_positions[addresses[0]]
            painter.setPen(QColor(TEXT_MUTED))
            painter.drawText(QRectF(0.0, center.y() + 24.0, self.width(), 24.0),
                             Qt.AlignmentFlag.AlignCenter,
                             "You're the only member in this group")

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Show a pointing cursor over member WHOIS buttons or unknown contacts."""
        address   = self._address_at(event.position())
        clickable = self._whois_address_at(event.position()) is not None
        self.setToolTip('Ask Receiver Program to identify this address' if clickable else '')
        if address is not None and self._is_unknown_contact(address):
            clickable = True
        self.setCursor(Qt.CursorShape.PointingHandCursor if clickable else Qt.CursorShape.ArrowCursor)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Identify contacts through their WHOIS buttons or open Add for unknown members."""
        if event.button() not in (Qt.MouseButton.LeftButton, Qt.MouseButton.RightButton):
            super().mouseReleaseEvent(event)
            return

        whois_address = self._whois_address_at(event.position())
        if event.button() == Qt.MouseButton.LeftButton and whois_address is not None:
            self._close_context_menu()
            self.whois_requested.emit(whois_address)
            event.accept()
            return

        address = self._address_at(event.position())
        if address is None:
            super().mouseReleaseEvent(event)
            return

        # Replace any stale menu before binding actions to the newly selected node.
        self._close_context_menu()
        if self._is_unknown_contact(address):
            menu       = QMenu(self)
            add_action = menu.addAction('Add as Contact')
            add_action.setData(address)
            add_action.triggered.connect(partial(self._request_context_add, address))
        else:
            super().mouseReleaseEvent(event)
            return

        # Retain the menu only while its modeless popup is visible.
        self._context_menu = menu
        menu.aboutToHide.connect(self._clear_context_menu)
        menu.popup(self.mapToGlobal(event.position().toPoint()))
        event.accept()

    def _clear_context_menu(self) -> None:
        """Release the hidden group-member context menu."""
        menu = self._context_menu
        self._context_menu = None
        if menu is not None:
            menu.deleteLater()

    def _close_context_menu(self) -> None:
        """Close the active group-member context menu before state changes."""
        menu = self._context_menu
        if menu is None:
            return

        self._clear_context_menu()
        menu.close()

    def _request_context_add(self, address: str, _checked: bool = False) -> None:
        """Forward add-contact intent for the address bound to the selected action."""
        self.add_as_contact_requested.emit(address)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Group Graph Geometry                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _addresses(self) -> list[str]:
        """Return local address first, followed by referenced contact addresses."""
        if self._group is None:
            return []

        contacts = sorted(self._group.members - {self._own_address})
        return ([self._own_address] if self._own_address else []) + contacts

    def _circle_positions(self, addresses: list[str]) -> dict[str, QPointF]:
        """Return evenly spaced node positions around the graph center."""
        center = QPointF(self.width() / 2.0, self.height() / 2.0)
        if len(addresses) == 1:
            return {addresses[0]: center}

        radius = max(40.0, min(self.width(), self.height()) / 2.0 - 76.0)
        if len(addresses) == 2:
            return {
                addresses[0]: QPointF(center.x() - radius, center.y()),
                addresses[1]: QPointF(center.x() + radius, center.y()),
            }

        angle_step = 2.0 * math.pi / len(addresses)
        positions: dict[str, QPointF] = {}
        for index, address in enumerate(addresses):
            angle = -math.pi / 2.0 + angle_step * index
            positions[address] = QPointF(center.x() + radius * math.cos(angle),
                                         center.y() + radius * math.sin(angle))
        return positions

    def _draw_relationship(self, painter: QPainter, first: str, second: str) -> None:
        """Draw one pairwise relationship with zero, one, or two arrow heads."""
        first_claims_second = self._claims_member(first, second)
        second_claims_first = self._claims_member(second, first)

        if first_claims_second and second_claims_first:
            color = self._accent_color
        elif first_claims_second or second_claims_first:
            color = TEXT_CAUTION
        else:
            color = TEXT_DANGER

        start, end = self._edge_points(self._node_positions[first], self._node_positions[second])
        painter.setPen(QPen(QColor(color), 2.0))
        painter.drawLine(start, end)

        if first_claims_second:
            self._draw_arrow_head(painter, start, end, color)
        if second_claims_first:
            self._draw_arrow_head(painter, end, start, color)

    @staticmethod
    def _draw_arrow_head(painter: QPainter, source: QPointF, target: QPointF, color: str) -> None:
        """Draw an arrow head at the target side of a relationship line."""
        angle  = math.atan2(target.y() - source.y(), target.x() - source.x())
        side_a = QPointF(target.x() - 11.0 * math.cos(angle - math.pi / 6.0),
                         target.y() - 11.0 * math.sin(angle - math.pi / 6.0))
        side_b = QPointF(target.x() - 11.0 * math.cos(angle + math.pi / 6.0),
                         target.y() - 11.0 * math.sin(angle + math.pi / 6.0))

        path = QPainterPath(target)
        path.lineTo(side_a)
        path.lineTo(side_b)
        path.closeSubpath()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color))
        painter.drawPath(path)

    def _draw_node(self, painter: QPainter, address: str) -> None:
        """Draw a floating address label and a trailing WHOIS button for known contacts."""
        center = self._node_positions[address]
        if address == self._own_address:
            color = TEXT_NORMAL
        elif self._is_unknown_contact(address):
            color = TEXT_NEW
        elif self._group is not None and address in self._group.joined_members:
            color = TEXT_NORMAL
        else:
            color = TEXT_MUTED

        painter.setPen(QColor(color))
        painter.drawText(QRectF(center.x() - self.NODE_HIT_RADIUS,
                                center.y() - 8.0,
                                2.0 * self.NODE_HIT_RADIUS,
                                16.0),
                         Qt.AlignmentFlag.AlignCenter,
                         self._node_label(address))

        if self._is_known_contact(address):
            button_rect = self._whois_button_rect(address)
            painter.save()
            # Keep relationship lines from obscuring the inline button.
            painter.fillRect(button_rect, self.palette().brush(self.backgroundRole()))
            font = QFont(self.font())
            font.setPixelSize(16)
            font.setBold(True)
            painter.setFont(font)
            painter.setPen(QColor(self._accent_color))
            painter.drawText(button_rect, Qt.AlignmentFlag.AlignCenter, '?')
            painter.restore()

    def _whois_button_rect(self, address: str) -> QRectF:
        """Return the WHOIS button area just after the truncated address label."""
        center      = self._node_positions[address]
        label_width = self.fontMetrics().horizontalAdvance(self._node_label(address))
        return QRectF(center.x() + label_width / 2.0 + 4.0, center.y() - 11.0, 20.0, 22.0)

    def _whois_address_at(self, position: QPointF) -> O[str]:
        """Return the known contact whose trailing WHOIS button contains the position."""
        for address in self._node_positions:
            if self._is_known_contact(address) and self._whois_button_rect(address).contains(position):
                return address
        return None

    def _address_at(self, position: QPointF) -> O[str]:
        """Return the node address at the clicked graph position."""
        for address, center in self._node_positions.items():
            if math.hypot(position.x() - center.x(), position.y() - center.y()) <= self.NODE_HIT_RADIUS:
                return address
        return None

    def _claims_member(self, source: str, target: str) -> bool:
        """Return whether source has announced target as part of the group."""
        if self._group is None:
            return False
        return self._group.claims_member(source, target, self._own_address)

    @classmethod
    def _edge_points(cls, source: QPointF, target: QPointF) -> tuple[QPointF, QPointF]:
        """Clip an edge to the invisible address hit areas."""
        angle = math.atan2(target.y() - source.y(), target.x() - source.x())
        return (QPointF(source.x() + cls.NODE_HIT_RADIUS * math.cos(angle),
                        source.y() + cls.NODE_HIT_RADIUS * math.sin(angle)),
                QPointF(target.x() - cls.NODE_HIT_RADIUS * math.cos(angle),
                        target.y() - cls.NODE_HIT_RADIUS * math.sin(angle)))

    def _is_unknown_contact(self, address: str) -> bool:
        """Return True for non-local addresses absent from Relay's contact list."""
        return address != self._own_address and address not in self._known_addresses

    def _is_known_contact(self, address: str) -> bool:
        """Return True for non-local addresses present in Relay's contact list."""
        return address != self._own_address and address in self._known_addresses

    def _node_label(self, address: str) -> str:
        """Return graph text for the local user or a truncated contact address."""
        return '<you>' if address == self._own_address else address[:FieldLength.ONION_ADDRESS_TRUNC]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                  Styling / presentation: membership list                  │
# └───────────────────────────────────────────────────────────────────────────┘

class GroupMemberDelegate(QStyledItemDelegate):
    """Paint collapsible member cards and adjacent WHOIS controls without row widgets."""
    RELATIONSHIP_ROLE = Qt.ItemDataRole.UserRole + 2
    ARROW_WIDTH       = 48
    ARROW_GAP         = 10

    def __init__(self, parent: QTreeWidget) -> None:
        """Use the membership tree as the owner of the row painter."""
        super().__init__(parent)

    def paint(self,
              painter : QPainter,
              option  : QStyleOptionViewItem,
              index   : QModelIndex | QPersistentModelIndex,
              ) -> None:
        """Paint only visible rows, keeping WHOIS within one space of its address."""
        styled = QStyleOptionViewItem(option)
        self.initStyleOption(styled, index)
        painter.save()
        painter.setClipRect(styled.rect)
        painter.setFont(styled.font)

        if not index.parent().isValid():
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setBrush(QColor(BG_NESTED_PANEL))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(QRectF(styled.rect.adjusted(0, 3, 0, -3)), 8.0, 8.0)
            painter.setPen(QColor(TEXT_MUTED))
            center   = styled.rect.topLeft() + QPointF(14.0, styled.rect.height() / 2.0).toPoint()
            tree     = cast(QTreeWidget, self.parent())
            expanded = tree.isExpanded(index)
            painter.drawText(QRect(center.x() - 8, center.y() - 10, 16, 20),
                             Qt.AlignmentFlag.AlignCenter, '⌄' if expanded else '›')

        text_rect = styled.rect.adjusted(28, 0, 0, 0)
        painter.setPen(styled.palette.color(QPalette.ColorRole.Text))
        direction = index.data(self.RELATIONSHIP_ROLE)
        if direction:
            source, _, target = styled.text.partition(' ')
            source_width      = QFontMetrics(styled.font).horizontalAdvance(source)
            painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, source)

            arrow = QRectF(text_rect.left() + source_width + self.ARROW_GAP,
                           text_rect.center().y() - 5.0, self.ARROW_WIDTH, 10.0)
            self._draw_arrow(painter, arrow, direction)
            text_rect.setLeft(int(arrow.right()) + self.ARROW_GAP)
            painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, target)
        else:
            painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, styled.text)
        if index.data(Qt.ItemDataRole.UserRole + 1):
            font = QFont(styled.font)
            font.setBold(True)
            painter.setFont(font)
            painter.setPen(styled.palette.color(QPalette.ColorRole.Link))
            painter.drawText(self.whois_rect(styled.rect, styled.font, styled.text, relationship_row=bool(direction)),
                             Qt.AlignmentFlag.AlignCenter, '?')
        painter.restore()

    @staticmethod
    def _draw_arrow(painter   : QPainter,
                    rect      : QRectF,
                    direction : str,
                    ) -> None:
        """Draw a smooth shaft with open arrowheads for the reported claim directions."""
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(painter.pen())
        pen.setWidthF(1.6)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)

        left  = QPointF(rect.left(),  rect.center().y())
        right = QPointF(rect.right(), rect.center().y())
        painter.drawLine(left, right)
        if direction in ('incoming', 'mutual'):
            painter.drawPolyline((left + QPointF(5.0, -5.0), left, left + QPointF(5.0, 5.0)))
        if direction in ('outgoing', 'mutual'):
            painter.drawPolyline((right + QPointF(-5.0, -5.0), right, right + QPointF(-5.0, 5.0)))

    @staticmethod
    def whois_rect(rect             : QRect,
                   font             : QFont,
                   text             : str,
                   *,
                   relationship_row : bool = False,
                   ) -> QRect:
        """Return the WHOIS target immediately after the rendered address text."""
        metrics = QFontMetrics(font)
        width   = metrics.horizontalAdvance(text + ' ')
        if relationship_row:
            source, _, target = text.partition(' ')
            width = metrics.horizontalAdvance(source) + metrics.horizontalAdvance(target)
            width += (GroupMemberDelegate.ARROW_WIDTH + 2 * GroupMemberDelegate.ARROW_GAP
                      + metrics.horizontalAdvance(' '))
        left = rect.left() + 28 + width
        return QRect(left, rect.top(), 20, rect.height())

    def sizeHint(self,
                 option : QStyleOptionViewItem,
                 index  : QModelIndex | QPersistentModelIndex,
                 ) -> QSize:
        """Reserve enough width for a complete address and its nearby question mark."""
        styled = QStyleOptionViewItem(option)
        self.initStyleOption(styled, index)
        button = self.whois_rect(QRect(), styled.font, styled.text,
                                 relationship_row=bool(index.data(self.RELATIONSHIP_ROLE)))
        return QSize(button.right() + 8, 38 if not index.parent().isValid() else 28)


class GroupMemberList(QTreeWidget):
    """Show member accordions with relationships populated only on expansion."""

    whois_requested = Signal(str)

    def __init__(self, accent_color: str = ACCENT) -> None:
        """Create a scrollable list with at most one member's relationship rows open."""
        super().__init__()
        self._group       : O[RelayGroupState] = None
        self._own_address : str                = ''
        self._addresses   : list[str]          = []
        self._accent      : str                = accent_palette(accent_color)[0]

        palette = self.palette()
        palette.setColor(QPalette.ColorRole.Link, QColor(self._accent))
        self.setPalette(palette)

        self.setHeaderHidden(True)
        self.setRootIsDecorated(False)
        self.setIndentation(0)
        self.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setExpandsOnDoubleClick(False)
        self.setMouseTracking(True)
        self.setFont(atkinson_mono_font(12))
        self.setItemDelegate(GroupMemberDelegate(self))
        self.itemExpanded.connect(self._expand_member)
        self.itemCollapsed.connect(self._collapse_member)

    def set_group(self,
                  group       : O[RelayGroupState],
                  own_address : str,
                  ) -> None:
        """Project one group and retain its open member only within the same profile."""
        same_group       = group is self._group and own_address == self._own_address
        expanded_address = ''

        scroll_x = self.horizontalScrollBar().value() if same_group else 0
        scroll_y = self.verticalScrollBar().value()   if same_group else 0
        if same_group:
            for index in range(self.topLevelItemCount()):
                item = cast(QTreeWidgetItem, self.topLevelItem(index))
                if item.isExpanded():
                    expanded_address = item.data(0, Qt.ItemDataRole.UserRole)
                    break

        self.clear()
        self._group       = group
        self._own_address = own_address
        self._addresses   = []
        if group is None:
            return

        addresses = group.members
        if own_address:
            addresses.add(own_address)
        self._addresses = sorted(addresses)

        # Count existing claims once rather than checking every pair for every title.
        incoming : dict[str, int] = dict.fromkeys(self._addresses, 0)
        outgoing : dict[str, int] = {}
        for address in self._addresses:
            claims = group.local_members if address == own_address else group.claims.get(address, set())
            outgoing[address] = len(claims - {address, own_address})
            for target in claims:
                if target != address and target != own_address:
                    incoming[target] += 1
            if own_address and address != own_address and address in group.claimed_local_members:
                outgoing[address] += 1
                incoming[own_address] += 1

        for address in self._addresses:
            complete = incoming[address] == outgoing[address] == len(self._addresses) - 1

            label = '<you>' if address == own_address else address[:FieldLength.ONION_ADDRESS_TRUNC]
            item  = QTreeWidgetItem([label])
            item.setData(0, Qt.ItemDataRole.UserRole, address)
            item.setData(0, Qt.ItemDataRole.UserRole + 1, address != own_address)
            item.setForeground(0, QColor(self._accent if complete else TEXT_CAUTION))
            item.setFont(0, atkinson_mono_font(12, bold=complete))
            item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
            self.addTopLevelItem(item)
            if address == expanded_address:
                item.setExpanded(True)
        self.resizeColumnToContents(0)
        self.doItemsLayout()
        self.horizontalScrollBar().setValue(scroll_x)
        self.verticalScrollBar().setValue(scroll_y)

    def set_accent_color(self, accent_color: str) -> None:
        """Re-color WHOIS controls, mutual claims, and fully connected member titles."""
        self._accent = accent_palette(accent_color)[0]

        palette = self.palette()
        palette.setColor(QPalette.ColorRole.Link, QColor(self._accent))
        self.setPalette(palette)

        self.set_group(self._group, self._own_address)

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw the member list or a centered placeholder when it is empty."""
        super().paintEvent(event)
        if self.topLevelItemCount() == 0:
            painter = QPainter(self.viewport())
            painter.setPen(QColor(TEXT_MUTED))
            painter.drawText(self.viewport().rect(), Qt.AlignmentFlag.AlignCenter,
                             'The group members will be shown here')

    def _expand_member(self, item: QTreeWidgetItem) -> None:
        """Group and sort one member's claims while keeping expansion work linear."""
        if item.parent() is not None or self._group is None:
            return
        for index in range(self.topLevelItemCount()):
            other = cast(QTreeWidgetItem, self.topLevelItem(index))
            if other is not item:
                other.setExpanded(False)

        address       = item.data(0, Qt.ItemDataRole.UserRole)
        address_label = '<you>' if address == self._own_address else address[:FieldLength.ONION_ADDRESS_TRUNC]

        incoming : list[str] = []
        outgoing : list[str] = []
        mutual   : list[str] = []
        missing  : list[str] = []
        for other_address in self._addresses:
            if other_address == address:
                continue
            forward = self._group.claims_member(address, other_address, self._own_address)
            reverse = self._group.claims_member(other_address, address, self._own_address)
            if forward and reverse:
                mutual.append(other_address)
            elif forward:
                outgoing.append(other_address)
            elif reverse:
                incoming.append(other_address)
            else:
                missing.append(other_address)

        heading_address  = 'you' if address == self._own_address else address_label
        outgoing_heading = ("Members you've added to the group" if address == self._own_address
                            else f'Members who {address_label} has in group')

        for heading, direction, addresses, color in (
                (f'Members who have {heading_address} in group', 'incoming', incoming, TEXT_CAUTION),
                (outgoing_heading, 'outgoing', outgoing, TEXT_CAUTION),
                (f'Members who have {heading_address} in group and vice versa', 'mutual', mutual, self._accent),
                ('Neither lists the other', 'missing', missing, TEXT_DANGER)):
            if not addresses:
                continue
            section = QTreeWidgetItem([heading])
            section.setForeground(0, QColor(TEXT_MUTED))
            section.setFont(0, atkinson_mono_font(12))
            item.addChild(section)
            for other_address in addresses:
                label = '<you>' if other_address == self._own_address else other_address[:FieldLength.ONION_ADDRESS_TRUNC]
                row   = QTreeWidgetItem([f'{address_label} {label}'])
                row.setData(0, Qt.ItemDataRole.UserRole, other_address)
                row.setData(0, Qt.ItemDataRole.UserRole + 1, other_address != self._own_address)
                row.setData(0, GroupMemberDelegate.RELATIONSHIP_ROLE, direction)
                row.setForeground(0, QColor(color))
                row.setFont(0, atkinson_mono_font(12))
                item.addChild(row)
        self.resizeColumnToContents(0)

    @staticmethod
    def _collapse_member(item: QTreeWidgetItem) -> None:
        """Release relationship rows when their member card closes."""
        item.takeChildren()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Indicate expandable member titles and adjacent WHOIS controls."""
        item      = self.itemAt(event.position().toPoint())
        clickable = False
        whois     = False

        if item is not None:
            button = GroupMemberDelegate.whois_rect(
                self.visualItemRect(item), item.font(0), item.text(0),
                relationship_row=bool(item.data(0, GroupMemberDelegate.RELATIONSHIP_ROLE)))

            whois = bool(item.data(0, Qt.ItemDataRole.UserRole + 1)
                         and button.contains(event.position().toPoint()))
            clickable = item.parent() is None or whois

        self.viewport().setToolTip('Ask Receiver Program to identify this address' if whois else '')
        self.setCursor(Qt.CursorShape.PointingHandCursor if clickable else Qt.CursorShape.ArrowCursor)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Expand a title or request WHOIS for the stored full address beside it."""
        item = self.itemAt(event.position().toPoint())
        if item is not None and event.button() == Qt.MouseButton.LeftButton:
            button = GroupMemberDelegate.whois_rect(
                self.visualItemRect(item), item.font(0), item.text(0),
                relationship_row=bool(item.data(0, GroupMemberDelegate.RELATIONSHIP_ROLE)))
            if item.data(0, Qt.ItemDataRole.UserRole + 1) and button.contains(event.position().toPoint()):
                self.whois_requested.emit(item.data(0, Qt.ItemDataRole.UserRole))
                event.accept()
                return
            if item.parent() is None:
                item.setExpanded(not item.isExpanded())
                event.accept()
                return
        super().mouseReleaseEvent(event)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Group Projection Page                           │
# └───────────────────────────────────────────────────────────────────────────┘

class GroupDeletePopover(PopoverBase):
    """Confirm deletion of one cached Relay group."""

    ARROW_EDGE : PopoverArrowEdge = 'left'

    BUBBLE_BORDER   = CARD_OUTLINE
    DRAW_ARROW_JOIN = True

    def __init__(self, parent: QWidget, group_id: str) -> None:
        """Create the local deletion prompt and its actions."""
        super().__init__(parent, title='Delete group tab?', object_name='groupDeletePopover')
        self.setFixedWidth(330)
        self.setStyleSheet('QWidget#groupDeletePopover, QWidget#groupDeletePopover QLabel { background: transparent; }')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(self.ARROW_HEIGHT + 18, 18, 18, 18)
        layout.setSpacing(12)

        title = QLabel('Delete group tab?')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        message = QLabel(f'Delete group {group_id} from Relay Program?')
        message.setObjectName('mutedLabel')
        message.setTextFormat(Qt.TextFormat.PlainText)
        message.setWordWrap(True)
        layout.addWidget(message)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addStretch(1)
        cancel_button = ActionButton('Cancel')
        delete_button = ActionButton('Delete', ButtonStyle.DESTRUCTIVE)
        cancel_button.clicked.connect(self.reject)
        delete_button.clicked.connect(self.accept)
        actions.addWidget(cancel_button)
        actions.addWidget(delete_button)
        layout.addLayout(actions)


class GroupsPage(QWidget):
    """Relay tab that visualizes group membership claims."""

    add_as_contact_requested = Signal(str)
    whois_requested          = Signal(str)
    refresh_requested        = Signal(str, object)
    group_id_whois_requested = Signal(str, str)
    group_deletion_requested = Signal(str, str)

    # --------------------------------------------------------------------------

    def __init__(self, accent_color: str = ACCENT) -> None:
        """Create the group selector and switchable membership views."""
        super().__init__()
        self._groups                     : dict[GroupIdentity, RelayGroupState]   = {}
        self._refresh_progress_by_group  : dict[GroupIdentity, GroupRefreshState] = {}
        self._known_addresses_by_profile : dict[str, set[str]]                    = {}
        self._known_addresses            : set[str]                               = set()
        self._own_address                : str                                    = ''
        self._active_profile_address     : str                                    = ''

        self._messages_by_group : dict[GroupIdentity, list[str]] = {}
        self._delete_popover    : O[GroupDeletePopover]          = None

        self._group_list            : QListWidget
        self._group_id_label        : ClickableLabel
        self._group_id_whois_button : QPushButton
        self._refresh_button        : ActionButton
        self._graph                 : GroupGraphWidget
        self._member_list           : GroupMemberList
        self._membership_views      : QStackedWidget
        self._view_button           : ActionButton
        self._messages_button       : ActionButton
        self._messages              : QScrollArea
        self._message_cards         : QVBoxLayout
        self._legend                : QLabel

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(10)
        splitter.addWidget(self._create_group_list())
        splitter.addWidget(self._create_graph_area(accent_color))
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([180, 650])
        splitter.splitterMoved.connect(self._close_delete_confirmation)
        layout.addWidget(splitter)

        self._copy_feedback = QLabel('Copied group ID to clipboard', self)
        self._copy_feedback.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._copy_feedback.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._copy_feedback.setStyleSheet(f'background: {CONTROL_BACKGROUND}; border: 1px solid {CONTROL_BORDER}; '
                                          f'border-radius: 6px; color: {WHITE}; font-weight: 600; padding: 7px 12px;')
        self._copy_feedback.hide()

        self._copy_feedback_timer = QTimer(self)
        self._copy_feedback_timer.setSingleShot(True)
        self._copy_feedback_timer.setInterval(1400)
        self._copy_feedback_timer.timeout.connect(self._copy_feedback.hide)

        self.set_accent_color(accent_color)

    def _create_group_list(self) -> QListWidget:
        """Create the profile-filtered group selector."""
        self._group_list = QListWidget()
        self._group_list.setProperty('role', 'relayGroupList')
        self._group_list.setMinimumWidth(80)
        self._group_list.currentItemChanged.connect(self._select_group)
        self._group_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._group_list.customContextMenuRequested.connect(self._show_group_menu)
        self._group_list.verticalScrollBar().valueChanged.connect(self._close_delete_confirmation)
        return self._group_list

    def _create_graph_area(self, accent_color: str) -> QWidget:
        """Create the selected group ID, refresh action, and membership views."""
        graph_area   = QWidget()
        graph_layout = QVBoxLayout(graph_area)
        graph_layout.setContentsMargins(0, 0, 0, 0)
        graph_layout.setSpacing(8)

        # Keep the group ID beside the view/refresh actions without overlapping them.
        graph_header = QWidget()
        graph_header_layout = QGridLayout(graph_header)
        graph_header_layout.setContentsMargins(0, 0, 0, 0)
        graph_header_layout.setColumnStretch(0, 1)

        group_id_row    = QWidget()
        group_id_layout = QHBoxLayout(group_id_row)
        group_id_layout.setContentsMargins(0, 0, 0, 0)
        group_id_layout.setSpacing(4)

        self._group_id_label = ClickableLabel()
        self._group_id_label.setObjectName('relayGroupId')
        self._group_id_label.setToolTip('Copy group ID to clipboard')
        self._group_id_label.clicked.connect(self._copy_group_id)
        self._group_id_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._group_id_label.setFont(atkinson_mono_font(20, bold=True))
        self._group_id_label.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL}; '
                                          f'{atkinson_mono_qss(20, bold=True)}')
        self._group_id_label.hide()
        group_id_layout.addWidget(self._group_id_label, alignment=Qt.AlignmentFlag.AlignVCenter)

        self._group_id_whois_button = QPushButton('?')
        self._group_id_whois_button.setObjectName('relayGroupIdWhoisButton')
        self._group_id_whois_button.setAccessibleName('Look up group name')
        self._group_id_whois_button.setToolTip('Ask Receiver Program to identify this group')
        self._group_id_whois_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._group_id_whois_button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._group_id_whois_button.setFixedSize(20, 22)
        self._group_id_whois_button.clicked.connect(self._request_group_id_whois)
        self._group_id_whois_button.hide()
        group_id_layout.addWidget(self._group_id_whois_button, alignment=Qt.AlignmentFlag.AlignVCenter)
        graph_header_layout.addWidget(group_id_row, 0, 0, Qt.AlignmentFlag.AlignCenter)

        view_controls     = QHBoxLayout()
        self._view_button = ActionButton('Show as List')
        self._view_button.setCheckable(True)
        self._view_button.toggled.connect(self._set_list_view)
        view_controls.addWidget(self._view_button)

        self._messages_button = ActionButton('Log')
        self._messages_button.setCheckable(True)
        self._messages_button.toggled.connect(self._set_messages_view)
        view_controls.addWidget(self._messages_button)

        self._refresh_button = ActionButton('Refresh')
        self._refresh_button.setEnabled(False)
        self._refresh_button.clicked.connect(self._request_refresh)
        view_controls.addWidget(self._refresh_button)
        graph_header_layout.addLayout(view_controls, 0, 1, Qt.AlignmentFlag.AlignRight)
        graph_layout.addWidget(graph_header)

        # Forward graph intent without letting the graph own application workflows.
        self._graph = GroupGraphWidget(accent_color)
        self._graph.add_as_contact_requested.connect(self.add_as_contact_requested.emit)
        self._graph.whois_requested.connect(self.whois_requested.emit)
        self._member_list = GroupMemberList(accent_color)
        self._member_list.whois_requested.connect(self.whois_requested.emit)
        self._membership_views = QStackedWidget()
        self._membership_views.addWidget(self._graph)
        self._membership_views.addWidget(self._member_list)
        self._messages = QScrollArea()
        self._messages.setWidgetResizable(True)
        self._messages.setFrameShape(QScrollArea.Shape.NoFrame)
        self._messages.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self._messages.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._messages.setStyleSheet('QScrollArea { background: transparent; }')

        message_area = QWidget()
        message_area.setStyleSheet('background: transparent;')
        self._message_cards = QVBoxLayout(message_area)
        self._message_cards.setContentsMargins(0, 0, 12, 0)
        self._message_cards.setSpacing(10)
        self._message_cards.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._messages.setWidget(message_area)
        self._membership_views.addWidget(self._messages)
        graph_layout.addWidget(self._membership_views, stretch=1)

        self._legend = QLabel('• Arrow pointing from A to B means A has B in the group.\n'
                             '• No arrow tip means neither has each other in the group.\n'
                             '• Bidirectional arrow means both have each other in the group.')
        self._legend.setObjectName('mutedLabel')
        self._legend.setTextFormat(Qt.TextFormat.PlainText)
        self._legend.setWordWrap(True)
        self._legend.setAlignment(Qt.AlignmentFlag.AlignLeft)
        graph_layout.addWidget(self._legend)
        return graph_area

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Backend connection: profile projections                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent to group views and their controls."""
        accent, accent_highlight, _accent_muted = accent_palette(accent_color)
        self._messages_button.setStyleSheet(
            f'QPushButton:checked {{ background: {accent}; color: {WHITE}; }}'
            f'QPushButton:checked:pressed {{ background: {accent_highlight}; color: {WHITE}; }}')
        self._graph.set_accent_color(accent)
        self._member_list.set_accent_color(accent)
        palette = self._messages.palette()
        palette.setColor(QPalette.ColorRole.Link, QColor(accent))
        self._messages.setPalette(palette)
        self._show_group_messages()
        self._group_id_whois_button.setStyleSheet(f'''
            QPushButton {{
                padding: 0;
                border: none;
                border-radius: 3px;
                background: transparent;
                color: {accent};
                font-size: 16px;
                font-weight: 700;
            }}
            QPushButton:hover {{
                background: transparent;
                color: {accent_highlight};
            }}
            QPushButton:pressed {{
                background: transparent;
                color: {accent};
            }}
        ''')

    def apply_events(self, events: Sequence[RelayGroupEvent | RelayGroupDeletion]) -> None:
        """Apply group announcements and refresh the selected graph."""
        if not events:
            return

        group_removed = False
        for event in events:
            if isinstance(event, RelayGroupDeletion):
                identity = self._group_identity(event.group_id.hr_value, event.profile_pub_key.onion_address)
                self._groups.pop(identity, None)
                self._messages_by_group.pop(identity, None)
                self._refresh_progress_by_group.pop(identity, None)
                group_removed = True
                continue
            self._append_group_message(event)
            group_removed = self._apply_group_event(event) or group_removed

        # Rebuild rows after removals; otherwise repaint the stable selection in place.
        if group_removed:
            self._rebuild_group_list()
        else:
            self._refresh_graph()
            self._update_refresh_button()

    def _append_group_message(self, event: RelayGroupEvent) -> None:
        """Retain session management cards separately for each profile and group.

        Structure snapshots populate membership views without inventing activity
        for cached groups or member-list refreshes.
        """
        actions = {DatagramHeader.GROUP_INVITE     : 'invited you to group' if event.actor else 'created group',
                   DatagramHeader.GROUP_JOIN       : 'joined group',
                   DatagramHeader.GROUP_EXIT_GROUP : 'left group',
                   DatagramHeader.GROUP_ADD_MEMBER : 'added contacts to group',
                   DatagramHeader.GROUP_REM_MEMBER : 'removed contacts from group',}
        if event.header not in actions:
            return

        actor   = self._log_address(event.actor) if event.actor else '&lt;you&gt;'
        action  = actions[event.header]
        members = ', '.join(self._log_address(address) for address in event.members)
        message = f'{actor} {action}'

        if event.header == DatagramHeader.GROUP_JOIN and not event.actor:
            message = f'You joined the group. Group members on your side: {members}'
        elif event.header == DatagramHeader.GROUP_EXIT_GROUP and event.actor:
            message = (f'{actor} has left the group. Warning! Unless you remove them from your side of the group '
                       'they can still see the messages you send the group.')
        elif members:
            message += f': {members}'

        card = (f'<span style="color: {TEXT_MUTED}; font-size: 12px;">'
                f'{event.timestamp:%Y-%m-%d %H:%M:%S}</span><br>{message}')

        identity = self._group_identity(event.group_id, event.profile_address)
        self._messages_by_group.setdefault(identity, []).append(card)

    @staticmethod
    def _log_address(address: str) -> str:
        """Render a truncated address beside a WHOIS link to its full identity."""
        label = escape(address[:FieldLength.ONION_ADDRESS_TRUNC])
        return f'{label}&nbsp;<a href="whois:{escape(address)}">?</a>'

    def _show_group_messages(self) -> None:
        """Render session cards belonging to the selected profile and group."""
        identity = self._group_identity_from_item(self._group_list.currentItem())
        cards    = self._messages_by_group.get(identity, []) if identity is not None else []
        scroll   = self._messages.verticalScrollBar()
        position = scroll.value()
        at_end   = position == scroll.maximum()

        while self._message_cards.count():
            item   = self._message_cards.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.deleteLater()

        accent = self._messages.palette().color(QPalette.ColorRole.Link).name()
        for card in cards:
            label = QLabel()
            label.setWordWrap(True)
            label.setTextFormat(Qt.TextFormat.RichText)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
            label.setOpenExternalLinks(False)
            label.linkActivated.connect(lambda address: self.whois_requested.emit(address.removeprefix('whois:')))
            label.linkHovered.connect(
                lambda address, card_label=label: card_label.setToolTip(
                    'Ask Receiver Program to identify this address' if address else ''))
            label.setStyleSheet(f'background: {BG_1_PANEL}; color: {TEXT_NORMAL}; border-radius: 8px; padding: 12px;')
            label.setText(card.replace('<a ', f'<a style="color: {accent}; text-decoration: none; font-weight: bold;" '))
            self._message_cards.addWidget(label)

        self._message_cards.activate()
        scroll.setValue(scroll.maximum() if at_end else position)

    def _apply_group_event(self, event: RelayGroupEvent) -> bool:
        """Apply one group event and report whether it removed the local group."""
        # Local action notices carry log details; ordered complete snapshots own
        # membership state so notices cannot race with newer snapshots.
        if not event.actor and event.header not in (DatagramHeader.GROUP_STRUCTURE, DatagramHeader.GROUP_EXIT_GROUP):
            return False

        identity = self._group_identity(event.group_id, event.profile_address)
        if event.header == DatagramHeader.GROUP_EXIT_GROUP and not event.actor:
            self._groups.pop(identity, None)
            self._refresh_progress_by_group.pop(identity, None)
            return True

        state = self._groups.setdefault(identity, RelayGroupState(event.group_id))
        state.apply(event)
        if self._profile_is_visible(event.profile_address):
            self._upsert_group_item(identity)
        return False

    def apply_refresh_events(self, events: list[RelayGroupRefreshEvent]) -> None:
        """Advance visible group-refresh progress from completed fetch attempts."""
        if not events:
            return

        # Completion events advance only the matching profile/group refresh batch.
        for event in events:
            self._mark_refresh_complete(self._group_identity(event.group_id, event.profile_address),
                                        event.address)

        self._update_refresh_button()

    def apply_contact_updates(self, updates: list[RelayContactUpdate]) -> None:
        """Apply known-contact changes and refresh node coloring."""
        # Maintain separate known-contact projections for every Relay profile.
        for update in updates:
            known_addresses = self._known_addresses_by_profile.setdefault(update.profile_address, set())
            address = filter_tfc_address(update.address)
            if update.command == QueueSignal.RP_ADD_CONTACT_HEADER:
                known_addresses.add(address)
            elif update.command == QueueSignal.RP_REMOVE_CONTACT_HEADER:
                known_addresses.discard(address)
        self._sync_known_addresses()
        self._update_refresh_button()

    def set_own_address(self, address: str) -> None:
        """Update the local Relay address shown in each group graph."""
        self._own_address = filter_tfc_address(address)
        self._graph.set_own_address(self._own_address)
        self._update_refresh_button()

    def set_profile(self, address: str) -> None:
        """Switch the visible group projection without reassigning stored events."""
        self._active_profile_address = filter_tfc_address(address)
        self.set_own_address(self._active_profile_address)
        self._sync_known_addresses()
        self._rebuild_group_list()

    def prune_profiles(self, addresses: set[str]) -> None:
        """Remove all cached GUI group/contact state for deleted Relay profiles."""
        self._groups = {identity: group for identity, group in self._groups.items()
                        if identity[0] in addresses}
        self._refresh_progress_by_group = {
            identity: progress for identity, progress in self._refresh_progress_by_group.items()
            if identity[0] in addresses
        }
        self._messages_by_group = {identity: messages for identity, messages in self._messages_by_group.items()
                                   if identity[0] in addresses}
        self._known_addresses_by_profile = {
            profile: known for profile, known in self._known_addresses_by_profile.items()
            if profile in addresses
        }
        self._sync_known_addresses()
        self._rebuild_group_list()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Group Selection and Refresh                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _upsert_group_item(self, identity: GroupIdentity) -> None:
        """Add a list row for a newly observed group ID."""
        for row in range(self._group_list.count()):
            if self._group_list.item(row).data(Qt.ItemDataRole.UserRole) == identity:
                return

        _profile_address, group_id = identity
        item = QListWidgetItem(group_id)
        item.setData(Qt.ItemDataRole.UserRole, identity)
        self._group_list.addItem(item)
        if self._group_list.currentRow() < 0:
            self._group_list.setCurrentItem(item)

    def _show_group_menu(self, position: QPoint) -> None:
        """Offer Delete for the group row under the pointer."""
        index = QPersistentModelIndex(self._group_list.indexAt(position))
        if not index.isValid():
            return

        self._close_delete_confirmation()
        menu = QMenu(self._group_list)
        menu.addAction('Delete').triggered.connect(partial(self._show_delete_confirmation, index))
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(self._group_list.viewport().mapToGlobal(position))

    def _show_delete_confirmation(self, index: QPersistentModelIndex, _checked: bool = False) -> None:
        """Point the confirmation at the right edge of the clicked group row."""
        if not index.isValid() or not self.isVisible():
            return

        # A valid index belongs to a row populated by _upsert_group_item.
        identity = cast(GroupIdentity, index.data(Qt.ItemDataRole.UserRole))
        profile_address, group_id = identity

        owner   = self.window()
        popover = GroupDeletePopover(owner, group_id)
        popover.accepted.connect(partial(self.group_deletion_requested.emit, group_id, profile_address))
        popover.finished.connect(self._clear_delete_confirmation)
        self._delete_popover = popover

        item     = self._group_list.item(index.row())
        row_rect = self._group_list.visualItemRect(item)
        row_edge = QPoint(row_rect.right() + 1, row_rect.center().y())
        viewport = self._group_list.viewport()
        anchor   = owner.mapFromGlobal(viewport.mapToGlobal(row_edge))
        popover.adjustSize()

        preferred_y = anchor.y() - popover.height() // 2
        y           = max(0, min(preferred_y, owner.height() - popover.height()))

        popover.set_arrow_tip_y(anchor.y() - y)
        popover.move(anchor.x(), y)
        popover.show()
        popover.raise_()

    def _clear_delete_confirmation(self) -> None:
        """Release the finished delete confirmation."""
        self._delete_popover = None

    def _close_delete_confirmation(self) -> None:
        """Dismiss the confirmation when its group row moves or disappears."""
        if self._delete_popover is not None:
            self._delete_popover.close()

    def hideEvent(self, event: QHideEvent) -> None:
        """Dismiss confirmation when the Groups page is hidden."""
        self._close_delete_confirmation()
        super().hideEvent(event)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Dismiss confirmation when the Groups page changes size."""
        self._close_delete_confirmation()
        super().resizeEvent(event)

    def _select_group(self, current: O[QListWidgetItem], _previous: O[QListWidgetItem]) -> None:
        """Show the selected group's membership in the active view."""
        identity = self._group_identity_from_item(current)
        group    = self._groups.get(identity) if identity is not None else None
        self._graph.set_group(group)
        if self._view_button.isChecked():
            self._member_list.set_group(group, self._own_address)
        else:
            self._member_list.set_group(None, '')
        self._group_id_label.setText(group.group_id if group is not None else '')
        self._group_id_label.setVisible(group is not None)
        self._group_id_whois_button.setVisible(group is not None)
        self._show_group_messages()
        self._update_refresh_button()

    def _set_list_view(self, enabled: bool) -> None:
        """Switch between the bounded graph and member accordions."""
        if self._messages_button.isChecked():
            self._messages_button.setChecked(False)
        self._membership_views.setCurrentIndex(1 if enabled else 0)
        self._view_button.setText('Show as Graph' if enabled else 'Show as List')
        self._legend.setVisible(not enabled)
        self._refresh_graph()

    def _set_messages_view(self, enabled: bool) -> None:
        """Show the selected group's session log or restore its membership view."""
        membership_index = 1 if self._view_button.isChecked() else 0
        self._membership_views.setCurrentIndex(2 if enabled else membership_index)
        self._legend.setVisible(not enabled and membership_index == 0)

    def _refresh_graph(self) -> None:
        """Repaint the selected graph after state updates."""
        self._select_group(self._group_list.currentItem(), None)

    def _request_group_id_whois(self) -> None:
        """Request the selected group's name using its stored profile ownership."""
        identity, group = self._selected_group()
        if group is not None:
            self.group_id_whois_requested.emit(identity[1], identity[0])

    def _copy_group_id(self) -> None:
        """Copy the selected group's stored ID and briefly confirm beside its title."""
        identity, group = self._selected_group()
        if group is None:
            return

        QApplication.clipboard().setText(identity[1])
        self._copy_feedback.adjustSize()

        title = self._group_id_label
        point = title.mapTo(self, QPoint(0, title.height()))
        x     = point.x() + (title.width() - self._copy_feedback.width()) // 2
        x     = max(8, min(x, self.width() - self._copy_feedback.width() - 8))
        self._copy_feedback.move(x, point.y() + 6)
        self._copy_feedback.show()
        self._copy_feedback.raise_()
        self._copy_feedback_timer.start()

    def _request_refresh(self) -> None:
        """Request member-list refreshes from known contacts in the selected group."""
        identity, group = self._selected_group()
        if group is None:
            return

        addresses = self._refresh_addresses(group)
        if not addresses:
            return

        if identity in self._refresh_progress_by_group:
            return

        # Track the batch before dispatch so immediately returned completions can resolve it.
        self._refresh_progress_by_group[identity] = GroupRefreshState(set(addresses))
        self._update_refresh_button()
        self.refresh_requested.emit(identity[1], addresses)

    def _update_refresh_button(self) -> None:
        """Enable refresh only when selected group has known contact fetch targets."""
        identity, group = self._selected_group()
        progress = self._refresh_progress_by_group.get(identity)
        if progress is not None:
            self._refresh_button.setText(f'Refreshing ({progress.done}/{progress.total})')
            self._refresh_button.setEnabled(False)
            return

        self._refresh_button.setText('Refresh')
        self._refresh_button.setEnabled(group is not None and bool(self._refresh_addresses(group)))

    def _selected_group(self) -> tuple[GroupIdentity, O[RelayGroupState]]:
        """Return the selected group ID and state."""
        identity = self._group_identity_from_item(self._group_list.currentItem()) or ('', '')
        return identity, self._groups.get(identity)

    @staticmethod
    def _group_identity_from_item(item: O[QListWidgetItem]) -> O[GroupIdentity]:
        """Return the profile/group identity stored by the group selector."""
        if item is None:
            return None
        # Rows are created exclusively by _upsert_group_item with this identity.
        # noinspection unnecessary-cast
        return cast(GroupIdentity, item.data(Qt.ItemDataRole.UserRole))

    def _refresh_addresses(self, group: RelayGroupState) -> tuple[str, ...]:
        """Return known contact addresses that can be asked for this group's members."""
        return tuple(sorted(address
                            for address in group.members
                            if address != self._own_address and address in self._known_addresses))

    def _mark_refresh_complete(self, identity: GroupIdentity, address: str) -> None:
        """Mark one address fetch complete for a group refresh batch."""
        progress = self._refresh_progress_by_group.get(identity)
        if progress is None:
            return

        progress.completed.add(address)
        if progress.is_complete:
            self._refresh_progress_by_group.pop(identity, None)

    @staticmethod
    def _group_identity(group_id: str, profile_address: str) -> GroupIdentity:
        """Return explicit Relay GUI identity for one profile-owned group ID."""
        return profile_address, group_id

    def _profile_is_visible(self, profile_address: str) -> bool:
        """Return whether a profile-owned group belongs in this projection."""
        return bool(self._active_profile_address and profile_address == self._active_profile_address)

    def _sync_known_addresses(self) -> None:
        """Project known contacts for the active profile into graph coloring."""
        self._known_addresses = set(self._known_addresses_by_profile.get(self._active_profile_address, set()))
        self._graph.set_known_addresses(self._known_addresses)

    def _rebuild_group_list(self) -> None:
        """Rebuild group rows for the selected profile while retaining hidden state."""
        self._close_delete_confirmation()
        # Retain the current identity while replacing only the visible profile projection.
        selected_identity, _selected_group = self._selected_group()
        self._group_list.clear()
        for identity in self._groups:
            if self._profile_is_visible(identity[0]):
                self._upsert_group_item(identity)

        # Restore the prior selection when it belongs to the newly projected profile.
        for row in range(self._group_list.count()):
            item = self._group_list.item(row)
            if item.data(Qt.ItemDataRole.UserRole) == selected_identity:
                self._group_list.setCurrentItem(item)
                break
        self._refresh_graph()
        self._update_refresh_button()
