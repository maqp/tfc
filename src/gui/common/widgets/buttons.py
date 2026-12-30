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
from enum import Enum
from pathlib import Path
from typing import cast, Optional as O

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QIcon, QPainterPath, QRegion, QResizeEvent, QShowEvent
from PySide6.QtWidgets import QMenu, QPushButton, QWidget, QWidgetAction


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ButtonStyle(Enum):
    """Shared action button style variants."""

    STANDARD    = 'standard'
    DESTRUCTIVE = 'destructive'


DEFAULT_BUTTON_ICON_SIZE = QSize(22, 22)


def _refresh_widget_style(widget: QWidget) -> None:
    """Reapply stylesheet rules after a dynamic property changes."""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


class RoundedMenu(QMenu):
    """QMenu clipped to match the rounded popup stylesheet."""

    CORNER_RADIUS = 6

    def __init__(self, parent: O[QWidget] = None) -> None:
        """Create a rounded popup menu."""
        super().__init__(parent)
        self.setProperty('role', 'roundedPopup')
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the native popup window clipped after layout changes."""
        super().resizeEvent(event)
        self._apply_rounded_mask()

    def showEvent(self, event: QShowEvent) -> None:
        """Clip the popup before it is painted."""
        self._apply_rounded_mask()
        super().showEvent(event)

    def _apply_rounded_mask(self) -> None:
        """Clip the native popup surface to the styled rounded rectangle."""
        if self.width() <= 0 or self.height() <= 0:
            return

        # Build a rounded geometry mask for the native popup window.
        path = QPainterPath()
        path.addRoundedRect(QRectF(self.rect()), self.CORNER_RADIUS, self.CORNER_RADIUS)
        self.setMask(QRegion(path.toFillPolygon().toPolygon()))


class ActionButton(QPushButton):
    """Shared text action button with standard or destructive styling."""

    def __init__(self,
                 button_text : str,
                 style       : ButtonStyle = ButtonStyle.STANDARD,
                 parent      : O[QWidget] = None,
                 ) -> None:
        """Create an action button."""
        super().__init__(button_text, parent)
        self._button_style = style
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._apply_button_style()

    def _apply_button_style(self) -> None:
        """Apply dynamic properties used by the global stylesheet."""
        if self._button_style is ButtonStyle.DESTRUCTIVE:
            self.setProperty('role', 'danger')
        else:
            self.setProperty('role', 'neutralAction')

        self.setProperty('variant', None)
        _refresh_widget_style(self)


class MenuActionButton(QPushButton):
    """Shared button used as a row inside popup menus."""

    BUTTON_ROLE           : str    = 'menuAction'
    DEFAULT_ICON_SIZE     : QSize  = DEFAULT_BUTTON_ICON_SIZE
    DEFAULT_MINIMUM_WIDTH : O[int] = None
    DEFAULT_CLICK_FLASH   : O[str] = None

    # --------------------------------------------------------------------------

    def __init__(self,
                 button_text       : str,
                 callback          : O[Callable[[], None]] = None,
                 *,
                 icon              : O[QIcon]    = None,
                 style             : ButtonStyle = ButtonStyle.STANDARD,
                 close_parent_menu : bool        = True,
                 parent            : O[QWidget]  = None,
                 ) -> None:
        """Create a menu action row."""
        super().__init__(button_text, parent)
        self._button_style      = style
        self._callback          = callback
        self._close_parent_menu = close_parent_menu

        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if self.DEFAULT_MINIMUM_WIDTH is not None:
            self.setMinimumWidth(self.DEFAULT_MINIMUM_WIDTH)
        if self.DEFAULT_CLICK_FLASH is not None:
            self.setProperty('clickFlash', self.DEFAULT_CLICK_FLASH)
        if icon is not None:
            self.setIcon(icon)
            self.setIconSize(self.DEFAULT_ICON_SIZE)
        self._apply_button_style()

        if callback is not None:
            self.clicked.connect(self._run_callback)

    def _apply_button_style(self) -> None:
        """Apply dynamic properties used by the global stylesheet."""
        self.setProperty('role', self.BUTTON_ROLE)
        variant = 'danger' if self._button_style is ButtonStyle.DESTRUCTIVE else None
        self.setProperty('variant', variant)
        _refresh_widget_style(self)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _run_callback(self) -> None:
        """Close the containing menu and run the action callback."""
        parent = self.parentWidget()
        if self._close_parent_menu and isinstance(parent, QMenu):
            parent.close()
        # This slot is connected only when a callback was provided.
        cast(Callable[[], None], self._callback)()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def add_menu_button_action(menu              : QMenu,
                           button_text       : str,
                           callback          : Callable[[], None],
                           *,
                           icon              : O[QIcon]               = None,
                           style             : ButtonStyle            = ButtonStyle.STANDARD,
                           button_class      : type[MenuActionButton] = MenuActionButton,
                           minimum_width     : O[int]                 = None,
                           close_parent_menu : bool                   = True,
                           ) -> MenuActionButton:
    """Add a styled button row to a QMenu and return the button."""
    button = button_class(button_text,
                          callback,
                          icon              = icon,
                          style             = style,
                          close_parent_menu = close_parent_menu,
                          parent            = menu)
    if minimum_width is not None:
        button.setMinimumWidth(minimum_width)

    action = QWidgetAction(menu)
    action.setDefaultWidget(button)
    menu.addAction(action)
    return button


class PrimaryButton(QPushButton):
    """Button styled as the primary action."""

    def __init__(self, text: str) -> None:
        """Create a primary action button."""
        super().__init__(text)
        self.setProperty('role', 'primary')
        self.setCursor(Qt.CursorShape.PointingHandCursor)


class IconButton(QPushButton):
    """Compact icon-like button."""

    def __init__(self,
                 text      : str,
                 tooltip   : str,
                 icon_path : O[Path]  = None,
                 icon      : O[QIcon] = None,
                 ) -> None:
        """Create an icon-like button."""
        super().__init__(text)
        self.setProperty('role', 'icon')
        self.setToolTip(tooltip)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if icon is not None:
            self.setIcon(icon)
        elif icon_path is not None:
            self.setIcon(QIcon(str(icon_path)))

        if icon is not None or icon_path is not None:
            self.setIconSize(DEFAULT_BUTTON_ICON_SIZE)
