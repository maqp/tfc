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
from html import escape
from textwrap import fill
from typing import Optional as O

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtGui import QHelpEvent, QMouseEvent, QPixmap
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QToolTip, QVBoxLayout, QWidget

from src.common.statics import FieldLength
from src.gui.common.theme.colors import PROGRAM_ROLE_COLOR
from src.gui.common.widgets.icons import TFC_LOGO_PATH, tinted_pixmap


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ClickableLabel(QLabel):
    """QLabel that emits a signal when clicked."""

    clicked = Signal()

    def __init__(self, text: str = '') -> None:
        """Create a clickable label."""
        super().__init__(text)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Emit clicked on left-button release."""
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            event.accept()
            return

        super().mouseReleaseEvent(event)


def truncate_name(name: str) -> str:
    """Limit a displayed nickname or group name to 50 characters plus ellipsis."""
    return name[:FieldLength.DISPLAY_NAME_TRUNC] + '…' if len(name) > FieldLength.DISPLAY_NAME_TRUNC else name


def show_clipped_title_tooltip(label: QLabel, event: QEvent) -> bool:
    """Show the full clipped title with tooltip rows of at most 50 characters."""
    if event.type() != QEvent.Type.ToolTip or not isinstance(event, QHelpEvent):
        return False

    title           = label.text()
    full_title      = label.toolTip()
    available_width = label.contentsRect().width() - 2 * label.margin()
    if len(full_title) > FieldLength.DISPLAY_NAME_TRUNC and truncate_name(full_title) in title:
        title = full_title
    elif label.fontMetrics().horizontalAdvance(title) <= available_width:
        return False

    # Prefer word boundaries, but split long words without dropping nickname characters.
    wrapped_title = fill(title, width=FieldLength.DISPLAY_NAME_TRUNC, replace_whitespace=False, drop_whitespace=False)

    # Escape nicknames and preserve the explicit line breaks without Qt's automatic wrapping.
    tooltip = f'<qt><pre>{escape(wrapped_title)}</pre></qt>'
    QToolTip.showText(event.globalPos(), tooltip, label)
    event.accept()
    return True


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def logo_label(size       : int,
               *,
               clickable  : bool   = False,
               tint_color : O[str] = None,
               ) -> QLabel:
    """Return a logo label scaled to size."""
    label = ClickableLabel() if clickable else QLabel()
    _configure_logo(label, size, tint_color)
    return label


def _configure_logo(label      : QLabel,
                    size       : int,
                    tint_color : O[str],
                    ) -> None:
    """Size a label and fill it with an optional tinted TFC logo."""
    # Create the fixed square used by program headers and About controls.
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    label.setFixedSize(size, size)

    # Load, optionally recolor, and smoothly scale the logo into that square.
    pixmap = QPixmap(str(TFC_LOGO_PATH))
    if not pixmap.isNull():
        if tint_color is not None:
            pixmap = tinted_pixmap(pixmap, tint_color)
        label.setPixmap(pixmap.scaled(size,
                                      size,
                                      Qt.AspectRatioMode.KeepAspectRatio,
                                      Qt.TransformationMode.SmoothTransformation))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ProgramTitleHeader(QWidget):
    """Shared clickable logo/title pair for top-level program headers."""

    def __init__(self,
                 title          : str,
                 about_callback : Callable[[], None],
                 *,
                 logo_size      : int = 28,
                 tooltip        : str = 'About Tinfoil Chat',
                 ) -> None:
        """Create a compact program title header."""
        super().__init__()

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self.logo_label = ClickableLabel()
        _configure_logo(self.logo_label, logo_size, PROGRAM_ROLE_COLOR)
        self.logo_label.setToolTip(tooltip)
        self.logo_label.clicked.connect(about_callback)
        layout.addWidget(self.logo_label)

        self.title_label = ClickableLabel(title)
        self.title_label.setObjectName('pageTitle')
        self.title_label.setProperty('role', 'programTitle')
        self.title_label.setToolTip(tooltip)
        self.title_label.clicked.connect(about_callback)
        layout.addWidget(self.title_label)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class Panel(QFrame):
    """Reusable framed surface for dense GUI content."""

    def __init__(self) -> None:
        """Create a new panel."""
        super().__init__()
        self.setProperty('role', 'panel')


class Page(QWidget):
    """Base page with consistent margins."""

    def __init__(self) -> None:
        """Create a page with a standard root layout."""
        super().__init__()
        self._page_layout = QVBoxLayout(self)
        self._page_layout.setContentsMargins(32, 28, 32, 28)
        self._page_layout.setSpacing(18)


class PageHeader(QWidget):
    """Common page title/subtitle block."""

    def __init__(self, title: str, subtitle: str = '') -> None:
        """Create a page header."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        title_label = QLabel(title)
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)

        if subtitle:
            subtitle_label = QLabel(subtitle)
            subtitle_label.setObjectName('pageSubtitle')
            subtitle_label.setWordWrap(True)
            layout.addWidget(subtitle_label)


def row(*widgets: QWidget) -> QWidget:
    """Return a horizontal row containing widgets."""
    container = QWidget()
    layout    = QHBoxLayout(container)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(10)

    for widget in widgets:
        layout.addWidget(widget)

    return container
