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

from PySide6.QtWidgets import QVBoxLayout

from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import ValidationError
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog


class CreateGroupDialog(GroupFormDialog):
    """Dialog for creating a local group from existing contacts."""
    TITLE              = 'Create Group'
    ACTION_TEXT        = 'Create'
    HEADER_DESCRIPTION = ''

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_identity_fields(self, layout: QVBoxLayout) -> None:
        """Add create-group name controls."""
        layout.addWidget(self._name)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _validate_identity(self) -> None:
        """Validate the create-group name and selected membership."""
        # Require a valid local name and at least one explicitly selected contact.
        self._backend.validate_new_group_name(self._name.text())
        if not self._selected_addresses:
            raise ValidationError('Error: Select at least one contact for the group.')

    def _submit_group(self) -> GroupDisplay:
        """Create the group through the Transmitter backend."""
        return self._backend.create_group(self._name.text(), sorted(self._selected_addresses))
