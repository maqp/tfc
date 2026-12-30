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

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from src.gui.common.theme.colors import (
    accent_palette,
    CARD_OUTLINE,
    DANGER,
    DANGER_HIGHLIGHT,
    POPOVER_BACKGROUND,
    TEXT_DISABLED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.qss import scrollbar_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.settings.settings_models import SettingChangePreview


class SettingsCancelPopover(PopoverBase):
    """Confirm discarding the settings draft with a summary of unsaved changes."""
    POPOVER_WIDTH     = 480
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND
    BUBBLE_BORDER     = CARD_OUTLINE
    DRAW_ARROW_JOIN   = True

    EMIT_REJECTED_ON_CLOSE = True

    def __init__(self,
                 parent       : QWidget,
                 changes      : tuple[SettingChangePreview, ...],
                 accent_color : str,
                 ) -> None:
        """Create a scrollable change summary and explicit discard/keep actions."""
        super().__init__(parent,
                         title       = 'Cancel despite following changes?',
                         object_name = 'settingsCancelPopover')
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(self._style_sheet(accent_color))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 20, 22, 20)
        layout.setSpacing(12)

        title = QLabel('Cancel despite following changes?')
        title.setObjectName('pageTitle')
        title.setWordWrap(True)
        layout.addWidget(title)
        self._create_change_summary(layout, changes)

        actions = QHBoxLayout()
        actions.setSpacing(10)
        actions.addStretch(1)

        self.no_button = ActionButton('No')
        self.no_button.setObjectName('settingsCancelNo')
        self.no_button.clicked.connect(self.reject)
        actions.addWidget(self.no_button)

        self.yes_button = ActionButton('Yes')
        self.yes_button.setProperty('variant', 'danger')
        self.yes_button.clicked.connect(self.accept)
        actions.addWidget(self.yes_button)

        layout.addLayout(actions)
        self.no_button.setFocus()

    @staticmethod
    def _style_sheet(accent_color: str) -> str:
        """Use the current theme's destructive and accent interaction colors."""
        accent, highlight, _muted = accent_palette(accent_color)
        return f'''
            QWidget#settingsCancelPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#settingsCancelPopover QLabel[role="previousValue"],
            QWidget#settingsCancelPopover QLabel[role="changeArrow"] {{
                color: {TEXT_DISABLED};
            }}
            QWidget#settingsCancelPopover QScrollArea,
            QWidget#settingsCancelPopover QScrollArea > QWidget,
            QWidget#settingsCancelPopover QScrollArea > QWidget > QWidget {{
                background: transparent;
                border: 0;
            }}
            QWidget#settingsCancelPopover QPushButton[variant="danger"]:hover,
            QWidget#settingsCancelPopover QPushButton[variant="danger"]:focus {{
                background: {DANGER};
                color: {WHITE};
            }}
            QWidget#settingsCancelPopover QPushButton[variant="danger"]:pressed {{
                background: {DANGER_HIGHLIGHT};
            }}
            QWidget#settingsCancelPopover QPushButton#settingsCancelNo:hover {{
                background: {accent};
            }}
            QWidget#settingsCancelPopover QPushButton#settingsCancelNo:pressed {{
                background: {highlight};
            }}
        ''' + scrollbar_qss('QWidget#settingsCancelPopover', accent_color,
                            background   = POPOVER_BACKGROUND,
                            border       = '0',
                            track_radius = 4,
                            orientations = ('vertical',))

    @staticmethod
    def _create_change_summary(layout  : QVBoxLayout,
                               changes : tuple[SettingChangePreview, ...],
                               ) -> None:
        """List each setting above its previous-to-draft value comparison."""
        container = QWidget()
        grid      = QGridLayout(container)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(2, 1)

        for index, change in enumerate(changes):
            name     = QLabel(change.name)
            previous = QLabel(change.previous)
            new      = QLabel(change.new)
            for label in (name, previous, new):
                label.setTextFormat(Qt.TextFormat.PlainText)
                label.setWordWrap(True)

            name.setProperty('role', 'settingName')
            previous.setProperty('role', 'previousValue')
            previous.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            new.setProperty('role', 'newValue')

            arrow = QLabel('→')
            arrow.setProperty('role', 'changeArrow')
            arrow.setAlignment(Qt.AlignmentFlag.AlignCenter)
            grid.addWidget(name, index * 2, 0, 1, 3)
            grid.addWidget(previous, index * 2 + 1, 0)
            grid.addWidget(arrow, index * 2 + 1, 1)
            grid.addWidget(new, index * 2 + 1, 2)

        scroll = QScrollArea()
        scroll.setObjectName('settingsCancelChangesScroll')
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        # Let the summary shrink first so the discard and keep actions stay visible.
        scroll.setMinimumHeight(1)
        scroll.setMaximumHeight(260)
        scroll.setWidget(container)
        layout.addWidget(scroll, stretch=1)
