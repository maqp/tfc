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

from PySide6.QtWidgets import QWidget

from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog


class CreateGroupFlow:
    """Bind the embedded workflow host to local group creation."""
    join_existing = False

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def create_dialog(parent       : QWidget,
                      backend      : TransmitterBackend,
                      accent_color : str,
                      ) -> CreateGroupDialog:
        """Create the embedded create-group dialog."""
        return CreateGroupDialog(parent, backend, accent_color=accent_color)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def success_status(group: GroupDisplay) -> str:
        """Return the status text after a group is created."""
        return f"Created group '{group.name}'"

    @staticmethod
    def cancel_status(_dialog: O[GroupFormDialog]) -> str:
        """Return the status text after cancelling group creation."""
        return 'Create group cancelled'
