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

from typing import Optional as O

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QLineEdit, QTextBrowser, QVBoxLayout, QWidget

from src.gui.common.theme.colors import (
    ACCENT,
    ACCENT_MUTED,
    BG_DIALOG_INPUT,
    BG_NESTED_PANEL,
    POPOVER_BACKGROUND,
    TEXT_DISABLED,
    TEXT_MUTED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.qss import status_label_qss, text_browser_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase
from src.gui.receiver.common import PSK_IMPORT_WARNING_PATH
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_warning_style import psk_import_warning_document_style


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘


class PSKImportWarningDialog(QDialog):
    """Markdown warning shown when Receiver cannot remove an imported PSK file."""

    def __init__(self, parent: O[QWidget] = None) -> None:
        """Create the PSK import warning dialog."""
        super().__init__(parent)
        self.setWindowTitle('PSK Import Warning')
        self.setMinimumSize(620, 460)
        browser_style = text_browser_qss('QTextBrowser#pskImportWarningText', ACCENT)
        self.setStyleSheet(f'''
            QDialog {{
                background: {BG_NESTED_PANEL};
            }}
            QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            __PSK_IMPORT_WARNING_BROWSER__
        '''.replace('__PSK_IMPORT_WARNING_BROWSER__', browser_style))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 18)
        layout.setSpacing(14)

        title = QLabel('PSK Import Warning')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        warning = QTextBrowser()
        warning.setObjectName('pskImportWarningText')
        warning.setReadOnly(True)
        warning.setOpenExternalLinks(True)
        interaction_flags = Qt.TextInteractionFlag(
            Qt.TextInteractionFlag.TextSelectableByMouse.value
            | Qt.TextInteractionFlag.LinksAccessibleByMouse.value)
        warning.setTextInteractionFlags(interaction_flags)
        warning.document().setDefaultStyleSheet(psk_import_warning_document_style())
        warning.document().setDocumentMargin(16)
        warning.setMarkdown(self._warning_text())
        # Markdown parsing bypasses document CSS; reimport its Qt-generated HTML to apply warning colors.
        warning.setHtml(warning.document().toHtml())
        layout.addWidget(warning, stretch=1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _warning_text() -> str:
        """Return PSK import warning Markdown."""
        try:
            return PSK_IMPORT_WARNING_PATH.read_text(encoding='utf-8').strip()
        except OSError:
            return 'PSK import warning text is unavailable.'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class PSKImportPasswordPopover(PopoverBase):
    """Popover for entering the password for an imported contact PSK file."""

    import_requested = Signal()

    ARROW_EDGE: PopoverArrowEdge = 'none'

    BORDER_RADIUS          = 8
    BUBBLE_BACKGROUND      = POPOVER_BACKGROUND
    EMIT_REJECTED_ON_CLOSE = True

    def __init__(self,
                 parent       : QWidget,
                 contact_name : str,
                 file_path    : str,
                 ) -> None:
        """Create contact PSK import password popover."""
        super().__init__(parent,
                         title       = "Import Contact's PSK",
                         object_name = 'pskImportPasswordPopover')
        self._file_path = file_path

        self.setMinimumWidth(420)
        self.setStyleSheet(f'''
            QWidget#pskImportPasswordPopover,
            QWidget#pskImportPasswordActions {{
                background: transparent;
            }}
            QWidget#pskImportPasswordPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#pskImportPasswordPopover QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#pskImportPasswordPopover QLabel#mutedLabel,
            QWidget#pskImportPasswordPopover QLabel#pskImportStatus {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QWidget#pskImportPasswordPopover QLineEdit#pskImportPasswordInput {{
                background: {BG_DIALOG_INPUT};
                border: 0;
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {WHITE};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(10)

        title = QLabel("Import Contact's PSK")
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        contact = QLabel(contact_name)
        contact.setTextFormat(Qt.TextFormat.PlainText)
        contact.setObjectName('mutedLabel')
        contact.setWordWrap(True)
        layout.addWidget(contact)

        prompt = QLabel('Enter password for the PSK file')
        prompt.setObjectName('mutedLabel')
        layout.addWidget(prompt)

        self._password = QLineEdit()
        self._password.setObjectName('pskImportPasswordInput')
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText('PSK password')
        self._password.returnPressed.connect(self._request_import)
        layout.addWidget(self._password)

        self._status = QLabel('')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setObjectName('pskImportStatus')
        self._status.setWordWrap(True)
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        layout.addWidget(self._status)

        actions = QWidget()
        actions.setObjectName('pskImportPasswordActions')
        action_layout = QHBoxLayout(actions)
        action_layout.setContentsMargins(0, 0, 0, 0)
        action_layout.setSpacing(8)
        action_layout.addStretch(1)

        cancel = ActionButton('Cancel')
        cancel.clicked.connect(self.reject)
        action_layout.addWidget(cancel)

        ok = ActionButton('OK')
        ok.clicked.connect(self._request_import)
        action_layout.addWidget(ok)
        layout.addWidget(actions)

        self._password.setFocus()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def file_path(self) -> str:
        """Return selected PSK file path."""
        return self._file_path

    @property
    def password(self) -> str:
        """Return entered PSK password."""
        return self._password.text()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_status(self,
                   message : str,
                   color   : str = TEXT_MUTED,
                   ) -> None:
        """Show import status text in the requested theme color."""
        self._status.setStyleSheet(status_label_qss(color))
        self._status.setText(message)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def focus_password(self) -> None:
        """Focus the PSK password input."""
        self._password.setFocus()
        self._password.selectAll()

    def _request_import(self) -> None:
        """Request import when a password has been entered."""
        if self._password.text() == '':
            self.set_status('Enter the PSK password.')
            self._password.setFocus()
            return

        self.import_requested.emit()
