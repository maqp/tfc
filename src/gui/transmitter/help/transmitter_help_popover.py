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
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSplitter, QVBoxLayout, QWidget

from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_NESTED_PANEL,
    CONTROL_HOVER,
    HELP_BUTTON_BACKGROUND,
    HELP_SECTION_BACKGROUND,
    TEXT_BROWSER_BACKGROUND,
    TEXT_BROWSER_BORDER,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.qss import scrollbar_qss
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase
from src.gui.transmitter.help.help_files import HelpFiles, TRANSMITTER_HELP_GENERAL_PAGE
from src.gui.transmitter.help.table_of_contents import ToCPane
from src.gui.transmitter.help.text_pane import TextPane


class TransmitterHelpPopover(PopoverBase):
    """Large transmitter-sized help overlay with a table of contents."""

    ARROW_EDGE: PopoverArrowEdge = 'none'

    BORDER_RADIUS = 8

    BUBBLE_BACKGROUND = BG_NESTED_PANEL

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 accent_color : str = ACCENT,
                 initial_page : str = TRANSMITTER_HELP_GENERAL_PAGE,
                 ) -> None:
        """Create the help popover."""
        super().__init__(parent, title='TFC Help', object_name='transmitterHelpPopover')
        self._help_files   : type[HelpFiles] = HelpFiles
        self._current_page : str             = self._help_files.relative_page_path(initial_page)

        self._window_title : QLabel
        self._toc          : ToCPane
        self._help_text    : TextPane

        self._create_content()
        self.set_accent_color(accent_color)
        self.open_page(initial_page)

    def _create_content(self) -> None:
        """Create the help header and two-pane document browser."""
        # Give the full popover consistent outer margins and section spacing.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 24)
        layout.setSpacing(12)

        layout.addWidget(self._create_header())
        layout.addWidget(self._create_help_content(), stretch=1)

    def _create_header(self) -> QWidget:
        """Create the title bar and close action."""
        # Keep the changing article title beside the popover-level close action.
        header = QWidget()
        header.setObjectName('transmitterHelpTitleBar')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(12)

        self._window_title = QLabel('TFC Help')
        self._window_title.setTextFormat(Qt.TextFormat.PlainText)
        self._window_title.setObjectName('pageTitle')
        header_layout.addWidget(self._window_title)
        header_layout.addStretch(1)

        close_button = QPushButton('Close')
        close_button.setProperty('role', 'infoPopoverClose')
        close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        close_button.clicked.connect(self.close)
        header_layout.addWidget(close_button)

        return header

    def _create_help_content(self) -> QSplitter:
        """Create the table of contents and document panel."""
        # Prevent either navigation pane from collapsing during resizing.
        content = QSplitter(Qt.Orientation.Horizontal)
        content.setObjectName('transmitterHelpContent')
        content.setChildrenCollapsible(False)

        # Route ToC selections through the same page-opening flow as article links.
        self._toc = ToCPane(self._help_files)
        self._toc.page_selected.connect(self.open_page)
        content.addWidget(self._toc)

        content.addWidget(self._create_help_page())
        content.setSizes([250, 650])

        return content

    def _create_help_page(self) -> QWidget:
        """Create the panel that displays the selected help article."""
        help_panel = QWidget()
        help_panel.setObjectName('transmitterHelpPage')
        help_layout = QVBoxLayout(help_panel)
        help_layout.setContentsMargins(0, 0, 0, 0)
        help_layout.setSpacing(0)

        self._help_text = TextPane(self._help_files)
        self._help_text.internal_page_requested.connect(self.open_page)
        help_layout.addWidget(self._help_text, stretch=1)

        return help_panel

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def current_page(self) -> str:
        """Return the help page currently shown."""
        return self._current_page

    def open_page(self, relative_path: str) -> None:
        """Open a help page by its GUI-relative Markdown path."""
        # Preserve the viewport only when the user reloads the visible article.
        requested_page  = self._help_files.relative_page_path(relative_path)
        preserve_scroll = requested_page == self._current_page

        page = self._help_text.open_page(requested_page, preserve_scroll=preserve_scroll)

        # Synchronize the title and table of contents with the displayed article.
        title = self._toc.page_title(page)
        window_title = f'TFC Help - {title}'

        self._current_page = page
        self.setWindowTitle(window_title)
        self._window_title.setText(window_title)
        self._toc.select_page(page)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to selectable help text and scrollbars."""
        # Derive all interactive states from the user's configured accent.
        accent, accent_highlight, accent_muted = accent_palette(accent_color)
        help_scrollbars = scrollbar_qss('QTreeWidget#transmitterHelpToc, QTextBrowser#transmitterHelpText',
                                        accent_color,
                                        background   = TEXT_BROWSER_BACKGROUND,
                                        border       = '0',
                                        track_radius = 5,
                                        orientations = ('vertical',))

        # Apply one scoped stylesheet to the complete help surface.
        self.setStyleSheet(f'''
            QWidget#transmitterHelpPopover {{
                background: transparent;
            }}
            QWidget#transmitterHelpTitleBar,
            QWidget#transmitterHelpContent,
            QWidget#transmitterHelpPage {{
                background: transparent;
            }}
            QSplitter#transmitterHelpContent::handle {{
                background: {HELP_SECTION_BACKGROUND};
                margin: 0 10px;
                width: 1px;
            }}
            QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QPushButton[role="infoPopoverClose"] {{
                background: {CONTROL_HOVER};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 32px;
                padding: 0 14px;
            }}
            QPushButton[role="infoPopoverClose"]:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QPushButton[role="infoPopoverClose"]:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
            QTreeWidget#transmitterHelpToc {{
                background: {TEXT_BROWSER_BACKGROUND};
                border: 1px solid {TEXT_BROWSER_BORDER};
                border-radius: 8px;
                color: {TEXT_NORMAL};
                outline: 0;
                padding: 8px 4px;
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            QTreeWidget#transmitterHelpToc::item {{
                border-radius: 5px;
                min-height: 28px;
                padding: 4px 7px;
            }}
            QTreeWidget#transmitterHelpToc::item:hover {{
                background: {HELP_BUTTON_BACKGROUND};
            }}
            QTreeWidget#transmitterHelpToc::item:selected {{
                background: {accent_muted};
                color: {WHITE};
            }}
            QTextBrowser#transmitterHelpText {{
                background: {TEXT_BROWSER_BACKGROUND};
                border: 1px solid {TEXT_BROWSER_BORDER};
                border-radius: 8px;
                color: {TEXT_NORMAL};
                padding: 12px;
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            {help_scrollbars}
        ''')

        # Repaint inline button examples with the new theme while keeping the reader's place.
        if not self._help_text.document().isEmpty():
            self._help_text.open_page(self._current_page, preserve_scroll=True)
