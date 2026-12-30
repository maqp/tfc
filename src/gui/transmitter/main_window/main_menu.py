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
from PySide6.QtWidgets import QWidget

from src.gui.common.theme.colors import WHITE
from src.gui.common.widgets.buttons import add_menu_button_action, ButtonStyle, RoundedMenu
from src.gui.common.widgets.icons import key_icon, text_icon
from src.gui.transmitter.common import help_cutout_icon, onion_menu_icon, tinted_image_icon
from src.gui.transmitter.statics import WIPE_ICON_PATH


class HamburgerMenu(RoundedMenu):
    """Main application menu anchored to the header."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Presentation and action connections                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent                          : QWidget,
                 settings_callback               : Callable[[], None],
                 onion_service_callback          : Callable[[], None],
                 new_local_key_callback          : Callable[[], None],
                 change_master_password_callback : Callable[[], None],
                 keyboard_callback               : Callable[[], None],
                 help_callback                   : Callable[[], None],
                 classify_callback               : Callable[[], None],
                 declassify_callback             : Callable[[], None],
                 passthrough_callback            : Callable[[], None],
                 wipe_callback                   : Callable[[], None],
                 ) -> None:
        """Create the transmitter hamburger menu."""
        super().__init__(parent)

        # Place configuration, key-management, and help destinations first.
        self.settings_item               = add_menu_button_action(self, 'Settings',               settings_callback,               icon=text_icon('⚙'))
        self.onion_service_item          = add_menu_button_action(self, 'Relay Setup',            onion_service_callback,          icon=onion_menu_icon())
        self.new_local_key_item          = add_menu_button_action(self, 'New Local Key',          new_local_key_callback,          icon=key_icon())
        self.keyboard_item               = add_menu_button_action(self, 'On-Screen Keyboard',     keyboard_callback,               icon=text_icon('⌨'))
        self.change_master_password_item = add_menu_button_action(self, 'Change Master Password', change_master_password_callback, icon=text_icon('***', point_size=11, y_offset=3))
        self.help_item                   = add_menu_button_action(self, 'Help',                   help_callback,                   icon=help_cutout_icon())
        self.classify_item               = add_menu_button_action(self, 'Classify',               classify_callback,               icon=text_icon('↙'))

        self.classify_item.setProperty('variant', 'caution')

        self.declassify_item  = add_menu_button_action(self, 'Declassify',  declassify_callback,  icon=text_icon('↗'), style=ButtonStyle.DESTRUCTIVE)
        self.passthrough_item = add_menu_button_action(self, 'Passthrough', passthrough_callback, icon=text_icon('→'))

        # Keep the irreversible wipe action last.
        self.wipe_item = add_menu_button_action(self, 'Wipe TFC Data', wipe_callback,
                                               icon  = tinted_image_icon(WIPE_ICON_PATH, WHITE),
                                               style = ButtonStyle.DESTRUCTIVE)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def popup_below_right(self, button: QWidget) -> None:
        """Show the menu under the right edge of the header button."""
        self.adjustSize()
        menu_position = button.mapToGlobal(QPoint(button.width() - self.sizeHint().width(), button.height()))
        self.popup(menu_position)
