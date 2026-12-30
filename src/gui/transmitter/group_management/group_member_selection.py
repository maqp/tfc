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

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QSizePolicy

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.common.statics import FieldLength
from src.gui.common.theme.colors import ACCENT, accent_palette, BG_2_RAISED, BUTTON_CANVAS, BUTTON_CARD, POPOVER_BACKGROUND
from src.gui.common.theme.qss import scroll_area_transparent_qss
from src.gui.common.widgets.chrome import Panel
from src.gui.transmitter.statics import CLICK_FLASH_MS


class GroupMemberCard(Panel):
    """Selectable contact card used by group membership forms."""
    toggled = Signal(str, bool)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 contact      : ContactDisplay,
                 *,
                 selected     : bool = False,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create a contact-selection card."""
        super().__init__()

        # Retain the stable address identity and transient interaction state.
        self._address      : str  = contact.address
        self._selected     : bool = selected
        self._accent_color : str  = accent_color

        self._toggle_timer = QTimer(self)
        self._toggle_timer.setSingleShot(True)
        self._toggle_timer.timeout.connect(self._finish_toggle)

        # Disable contacts whose key state cannot safely participate in group traffic.
        self.setObjectName('groupMemberCard')
        self.setProperty('selected', 'true' if selected else 'false')
        self.setProperty('clickFlash', 'false')
        self.setCursor(Qt.CursorShape.PointingHandCursor if contact.can_be_group_member else Qt.CursorShape.ArrowCursor)
        self.setEnabled(contact.can_be_group_member)

        # Explain disabled cards without obscuring eligible address identities.
        tooltip = contact.address
        if not contact.can_be_group_member:
            tooltip = 'Complete key exchange before adding this contact.'

        self.setToolTip(tooltip)
        self._apply_style()

        # Show the full nickname beside a short, right-aligned address hint.
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(8)

        # Let the nickname take the flexible portion of the row.
        title = QLabel(contact.nick)
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        title.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        layout.addWidget(title)

        # Use a truncated address as a stable, right-aligned identity hint.
        address = QLabel(contact.address[:FieldLength.ONION_ADDRESS_TRUNC])
        address.setObjectName('mutedLabel')
        address.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        address.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Preferred)
        address.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        layout.addWidget(address)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to selection and click feedback."""
        self._accent_color = accent_color
        self._apply_style()

    def _apply_style(self) -> None:
        """Render selection colors from the configured accent palette."""
        accent, accent_highlight, _accent_muted = accent_palette(self._accent_color)
        self.setStyleSheet(f'''
            QFrame#groupMemberCard {{
                background: {BUTTON_CANVAS};
                border: 0;
                border-radius: 6px;
            }}
            QFrame#groupMemberCard:hover {{
                background: {BUTTON_CARD};
            }}
            QFrame#groupMemberCard[clickFlash="true"] {{
                background: {accent_highlight};
            }}
            QFrame#groupMemberCard[selected="true"] {{
                background: {accent};
            }}
            QFrame#groupMemberCard[selected="true"][clickFlash="true"] {{
                background: {accent_highlight};
            }}
            QFrame#groupMemberCard:disabled {{
                background: {POPOVER_BACKGROUND};
            }}
            QFrame#groupMemberCard QLabel {{
                background: transparent;
            }}
        ''')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Flash and toggle this contact after a left-button click."""
        if event.button() != Qt.MouseButton.LeftButton or not self.isEnabled():
            super().mouseReleaseEvent(event)
            return

        self._set_property('clickFlash', 'true')
        self._toggle_timer.start(CLICK_FLASH_MS)
        event.accept()

    def _finish_toggle(self) -> None:
        """Apply the pending selection toggle after its click flash."""
        self._selected = not self._selected
        self._set_property('selected', 'true' if self._selected else 'false')
        self._set_property('clickFlash', 'false')
        self.toggled.emit(self._address, self._selected)

    def _set_property(self, name: str, value: str) -> None:
        """Set a dynamic property and refresh QSS matching."""
        self.setProperty(name, value)
        self.style().unpolish(self)
        self.style().polish(self)
        self.update()


def group_member_scroll_style(accent_color: str, *, background: str = BG_2_RAISED) -> str:
    """Return accent-aware styling for the member selector scroll area."""
    return scroll_area_transparent_qss('QScrollArea#groupMemberScroll', accent_color, background=background)
