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
from src.gui.common.widgets.icons import text_icon
from src.gui.transmitter.common import tinted_image_icon
from src.gui.transmitter.statics import WIPE_ICON_PATH


class ReceiverHamburgerMenu(RoundedMenu):
    """Main application menu anchored to the header."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent                   : QWidget,
                 change_password_callback : Callable[[], None],
                 clear_callback           : Callable[[], None],
                 wipe_callback            : Callable[[], None],
                 ) -> None:
        """Create the Receiver hamburger menu."""
        super().__init__(parent)
        add_menu_button_action(self,
                               'Change Master Password',
                               change_password_callback,
                               icon=text_icon('***', point_size=11, y_offset=3))
        self.wipe_item = add_menu_button_action(self, 'Wipe TFC Data', wipe_callback,
                                               icon  = tinted_image_icon(WIPE_ICON_PATH, WHITE),
                                               style = ButtonStyle.DESTRUCTIVE)
        self.aboutToHide.connect(clear_callback)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def popup_below_right(self, button: QWidget) -> None:
        """Show the menu below the right edge of its header button."""
        self.adjustSize()
        menu_position = button.mapToGlobal(QPoint(button.width() - self.sizeHint().width(), button.height()))
        self.popup(menu_position)
