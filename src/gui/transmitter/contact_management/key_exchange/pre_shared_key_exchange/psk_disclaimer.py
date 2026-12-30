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

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QDialog, QTextBrowser, QVBoxLayout, QWidget

from src.gui.common.theme.colors import ACCENT, BG_1_PANEL
from src.gui.common.theme.qss import text_browser_qss
from src.gui.transmitter.common import set_markdown_help
from src.gui.transmitter.help.help_files import PSK_DISCLAIMER_PATH


class PSKDisclaimerDialog(QDialog):
    """Markdown disclaimer shown before the PSK contact creation workflow."""
    go_back_requested = Signal()
    proceed_requested = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create the PSK disclaimer view."""
        super().__init__(parent)
        self._accent_color = accent_color
        self._disclaimer_available = True

        self._disclaimer : QTextBrowser

        self.setWindowTitle('PSK Disclaimer')
        self.setModal(False)
        self.setMinimumWidth(520)
        self.setProperty('role', 'panelFill')
        self._create_content()

    def _create_content(self) -> None:
        """Create the selectable Markdown disclaimer view."""

        # Keep the disclaimer flush with its embedded workflow host.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Let the user review and follow references without editing the source text.
        disclaimer = QTextBrowser()
        disclaimer.setObjectName('pskDisclaimerText')
        disclaimer.setReadOnly(True)
        disclaimer.setOpenExternalLinks(True)
        interaction_flags = Qt.TextInteractionFlag(
            Qt.TextInteractionFlag.TextSelectableByMouse.value
            | Qt.TextInteractionFlag.LinksAccessibleByMouse.value)
        disclaimer.setTextInteractionFlags(interaction_flags)

        # Load and style the disclaimer before adding it to the visible layout.
        set_markdown_help(disclaimer, self._load_disclaimer_text())
        self._disclaimer = disclaimer
        self._apply_disclaimer_style()

        layout.addWidget(disclaimer, stretch=1)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to local disclaimer controls."""
        self._accent_color = accent_color
        self._apply_disclaimer_style()

    def _apply_disclaimer_style(self) -> None:
        """Apply accent-aware disclaimer selection and scrollbar styling."""
        self._disclaimer.setStyleSheet(text_browser_qss('QTextBrowser#pskDisclaimerText',
                                                        self._accent_color,
                                                        background           = 'transparent',
                                                        scrollbar_background = BG_1_PANEL,
                                                        border               = '0',
                                                        border_radius        = 0,
                                                        padding              = 0))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _load_disclaimer_text(self) -> str:
        """Load the PSK disclaimer or prevent the exchange from proceeding."""
        try:
            disclaimer_text = PSK_DISCLAIMER_PATH.read_text(encoding='utf-8').strip()
        except (OSError, UnicodeDecodeError):
            self._disclaimer_available = False
            return 'PSK disclaimer text is unavailable. Return to Add Contact; PSK setup cannot continue.'

        if not disclaimer_text:
            self._disclaimer_available = False
            return 'PSK disclaimer text is empty. Return to Add Contact; PSK setup cannot continue.'

        return disclaimer_text

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def accept(self) -> None:
        """Treat dialog acceptance as proceeding to PSK setup."""
        if self._disclaimer_available:
            self.proceed_requested.emit()

    def reject(self) -> None:
        """Treat dialog rejection as returning to the add-contact form."""
        self.go_back_requested.emit()
