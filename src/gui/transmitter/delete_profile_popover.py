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
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.manage_profiles import ProfileDeletionImpact
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle
from src.gui.common.widgets.popover import PopoverBase


class DeleteProfilePopover(PopoverBase):
    """Show deletion impact beside the navigation pane's + button."""

    confirmed = Signal()

    POPOVER_WIDTH = 430

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 profile_name : str,
                 impact       : ProfileDeletionImpact,
                 ) -> None:
        """Present the captured profile name and backend-owned deletion impact."""
        title = 'Cannot Delete Profile' if impact.blocks_deletion else 'Delete Profile'
        super().__init__(parent, title=title, object_name='deleteProfilePopover')
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(f'''
            QWidget#deleteProfilePopover,
            QWidget#deleteProfilePopover QWidget[role="deleteProfileActions"] {{
                background: transparent;
            }}
            QWidget#deleteProfilePopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#deleteProfilePopover QLabel#profileDeletionError {{
                color: {TEXT_CAUTION};
            }}
        ''')

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 18, 22, 20)
        layout.setSpacing(12)

        heading = QLabel(title, self)
        heading.setObjectName('pageTitle')
        layout.addWidget(heading)

        if impact.blocks_deletion:
            message = (f'Profile “{profile_name}” still owns:\n\n'
                       f'Contacts: {impact.contacts}\n'
                       f'Groups: {impact.groups}\n'
                       f'Pending key exchanges: {impact.pending_exchanges}\n'
                       f'Cached keysets: {impact.cached_keysets}\n\n'
                       'Delete these items first.')
        else:
            message = (f'Delete profile "{profile_name}"?\n\n'
                       f'Pending key exchanges to remove: {impact.pending_exchanges}\n'
                       f'Orphan cached keysets to remove: {impact.cached_keysets}')
        description = QLabel(message, self)
        description.setTextFormat(Qt.TextFormat.PlainText)
        description.setWordWrap(True)
        description.setMinimumHeight(description.heightForWidth(self.POPOVER_WIDTH - 44))
        layout.addWidget(description)

        self.error_label = QLabel('', self)
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.setObjectName('profileDeletionError')
        self.error_label.setWordWrap(True)
        self.error_label.hide()
        layout.addWidget(self.error_label)

        actions = QWidget(self)
        actions.setProperty('role', 'deleteProfileActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 2, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)
        self.cancel_button = ActionButton('Close' if impact.blocks_deletion else 'Cancel', parent=actions)
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)
        self.delete_button: O[ActionButton] = None
        if not impact.blocks_deletion:
            delete_button = ActionButton('Delete Profile', ButtonStyle.DESTRUCTIVE, actions)
            delete_button.clicked.connect(self._confirm)
            actions_layout.addWidget(delete_button)
            self.delete_button = delete_button
        layout.addWidget(actions)
        self.setMinimumHeight(self.sizeHint().height() + 20)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Treat Escape as cancellation."""
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            return
        super().keyPressEvent(event)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _confirm(self) -> None:
        """Ask the owning page to perform the backend deletion."""
        self.confirmed.emit()

    def show_error(self, message: str) -> None:
        """Keep a failed deletion visible so the user can read the error."""
        self.error_label.setText(message)
        self.error_label.show()
        self.adjustSize()
