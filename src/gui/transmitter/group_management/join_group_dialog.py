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

from PySide6.QtWidgets import QHBoxLayout, QLineEdit, QVBoxLayout

from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import ValidationError
from src.gui.common.theme.fonts import atkinson_mono_font, atkinson_mono_qss
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog


class JoinGroupDialog(GroupFormDialog):
    """Dialog for joining an existing group ID."""
    TITLE              = 'Join Existing Group'
    ACTION_TEXT        = 'Join'
    HEADER_DESCRIPTION = ''

    _group_id: QLineEdit

    @property
    def join_existing(self) -> bool:
        """Return True because this form joins an existing group."""
        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_identity_fields(self, layout: QVBoxLayout) -> None:
        """Add compact name and group-ID controls."""
        # Keep the short public group ID in the project's monospace display font.
        self._group_id      = QLineEdit()
        group_id_point_size = self._group_id.font().pointSizeF()
        group_id_font       = atkinson_mono_font()
        if group_id_point_size > 0:
            group_id_font.setPointSizeF(group_id_point_size)

        # Apply fixed-width styling and constrain the public identifier field.
        self._group_id.setFont(group_id_font)
        self._group_id.setStyleSheet(atkinson_mono_qss())
        self._group_id.setPlaceholderText('Group ID')
        self._group_id.ensurePolished()
        self._group_id.setFixedWidth(132 + self._group_id.fontMetrics().horizontalAdvance('00'))

        # Revalidate the complete identity whenever the group ID changes.
        self._group_id.textChanged.connect(self._form_changed)

        # Let placeholders identify the fields in a single compact row.
        fields = QHBoxLayout()
        fields.setSpacing(12)
        fields.addWidget(self._name, stretch=1)
        fields.addWidget(self._group_id)
        layout.addLayout(fields)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _validate_identity(self) -> None:
        """Validate the joined group's local name, group ID, and selected membership."""
        self._backend.validate_new_group_name(self._name.text())
        self._backend.validate_new_group_id(self._group_id.text())
        if not self._selected_addresses:
            raise ValidationError('Error: Select at least one contact for the group.')

    def _submit_group(self) -> GroupDisplay:
        """Join the existing group through the Transmitter backend."""
        return self._backend.join_group(self._name.text(),
                                        self._group_id.text(),
                                        sorted(self._selected_addresses))
