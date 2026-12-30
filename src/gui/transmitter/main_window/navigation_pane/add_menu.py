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

from collections.abc import Callable

from PySide6.QtCore import QPoint
from PySide6.QtWidgets import QPushButton, QWidget

from src.gui.common.widgets.buttons import add_menu_button_action, MenuActionButton, RoundedMenu


class AddMenuActionButton(MenuActionButton):
    """Transmitter Add menu row with click-flash support."""

    BUTTON_ROLE           = 'menuAction'
    DEFAULT_MINIMUM_WIDTH = 180
    DEFAULT_CLICK_FLASH   = 'false'


class AddContactProfileOrGroupMenu(RoundedMenu):
    """Add contact, profile, and group menu in the navigation pane."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Presentation and action connections                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent                  : QWidget,
                 add_contact_callback    : Callable[[QPushButton], None],
                 create_profile_callback : Callable[[],            None],
                 create_group_callback   : Callable[[QPushButton], None],
                 join_group_callback     : Callable[[QPushButton], None],
                 ) -> None:
        """Create the add-contact/profile/group menu."""
        super().__init__(parent)

        self.add_contact_button = add_menu_button_action(menu              = self,
                                                         button_text       = 'Add New Contact',
                                                         callback          = lambda: add_contact_callback(self.add_contact_button),
                                                         button_class      = AddMenuActionButton,
                                                         close_parent_menu = False)

        self.create_profile_button = add_menu_button_action(menu         = self,
                                                            button_text  = 'Create Profile',
                                                            callback     = create_profile_callback,
                                                            button_class = AddMenuActionButton)
        self.addSeparator()

        self.create_group_button = add_menu_button_action(menu              = self,
                                                          button_text       = 'Create New Group',
                                                          callback          = lambda: create_group_callback(self.create_group_button),
                                                          button_class      = AddMenuActionButton,
                                                          close_parent_menu = False,
                                                          )

        self.join_group_button = add_menu_button_action(menu              = self,
                                                        button_text       = 'Join Existing Group',
                                                        callback          = lambda: join_group_callback(self.join_group_button),
                                                        button_class      = AddMenuActionButton,
                                                        close_parent_menu = False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def popup_from(self, button: QWidget) -> None:
        """Show the menu below the add button."""
        self.popup(button.mapToGlobal(QPoint(0, button.height())))
