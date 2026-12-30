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
from dataclasses import dataclass
from typing import cast, Optional as O, Protocol, runtime_checkable, TypeAlias

from PySide6.QtCore import QPoint, SignalInstance
from PySide6.QtWidgets import QDialog, QWidget

from src.gui.common.widgets.popover import PopoverBase


PopoverPositioner      : TypeAlias = Callable[[QWidget, QWidget], QWidget]
PopoverClearedCallback : TypeAlias = Callable[[QWidget], None]

POPOVER_EDGE_MARGIN  = 8
POPOVER_VERTICAL_GAP = 2


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@runtime_checkable
class ArrowTipPopover(Protocol):
    """Expose arrow positioning for popovers that render an anchor pointer."""

    def set_arrow_tip_x(self, arrow_tip_x: int) -> None:
        """Point the popover arrow at its owner-relative anchor position."""


@dataclass(frozen=True, slots=True)
class PopoverPlacement:
    """Owner-relative position and arrow tip for an anchored popover."""

    position    : QPoint
    arrow_tip_x : int


def show_anchored_popover(owner   : QWidget,
                          popover : QWidget,
                          anchor  : QWidget,
                          ) -> QWidget:
    """Show a child popover below-left of the anchor widget."""
    # Measure the populated popover before calculating its owner-relative position.
    popover.adjustSize()
    anchor_tip   = _anchor_bottom_center(owner, anchor)
    arrow_margin = int(cast(PopoverBase, popover).ARROW_MARGIN)
    arrow_x      = popover.width() - arrow_margin
    preferred_x  = anchor_tip.x() - arrow_x
    preferred_y  = anchor_tip.y() + POPOVER_VERTICAL_GAP
    placement    = _fit_popover_to_owner(owner, popover, anchor_tip,
                                         preferred_x, preferred_y)

    _show_placed_popover(popover, placement)
    return popover


def show_top_left_anchored_popover(owner   : QWidget,
                                   popover : QWidget,
                                   anchor  : QWidget,
                                   ) -> QWidget:
    """Show a child popover below an anchor with a top arrow near the left edge."""
    # Measure the populated popover before calculating its owner-relative position.
    popover.adjustSize()
    anchor_tip   = _anchor_bottom_center(owner, anchor)
    arrow_margin = int(cast(PopoverBase, popover).ARROW_MARGIN)
    preferred_x  = anchor_tip.x() - arrow_margin
    preferred_y  = anchor_tip.y()
    placement    = _fit_popover_to_owner(owner, popover, anchor_tip,
                                         preferred_x, preferred_y)

    _show_placed_popover(popover, placement)
    return popover


def _anchor_bottom_center(owner  : QWidget,
                          anchor : QWidget,
                          ) -> QPoint:
    """Return the anchor's bottom center in the owner's coordinate system."""
    # Map the anchor point through the screen because owner and anchor may have
    # different immediate parents.
    anchor_point = QPoint(anchor.width() // 2, anchor.height())
    screen_point = anchor.mapToGlobal(anchor_point)
    return owner.mapFromGlobal(screen_point)


def _fit_popover_to_owner(owner       : QWidget,
                          popover     : QWidget,
                          anchor_tip  : QPoint,
                          preferred_x : int,
                          preferred_y : int,
                          ) -> PopoverPlacement:
    """Keep a preferred popover position inside its owner."""
    # Clamp the popover's top-left corner to an even margin inside the owner.
    maximum_x = owner.width()  - popover.width()  - POPOVER_EDGE_MARGIN
    maximum_y = owner.height() - popover.height() - POPOVER_EDGE_MARGIN
    x         = max(POPOVER_EDGE_MARGIN, min(preferred_x, maximum_x))
    y         = max(POPOVER_EDGE_MARGIN, min(preferred_y, maximum_y))

    return PopoverPlacement(position    = QPoint(x, y),
                            arrow_tip_x = anchor_tip.x() - x)


def _show_placed_popover(popover   : QWidget,
                         placement : PopoverPlacement,
                         ) -> None:
    """Apply an owner-relative placement and show the popover."""
    # Point the popover arrow back to its anchor when the widget supports one.
    if isinstance(popover, ArrowTipPopover):
        popover.set_arrow_tip_x(placement.arrow_tip_x)

    # Move the popover above sibling widgets and make it visible to the user.
    popover.move(placement.position)
    popover.show()
    popover.raise_()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class AnchoredPopoverHandle:
    """Track one anchored popover and clear ownership when it closes."""

    def __init__(self,
                 owner      : QWidget,
                 positioner : O[PopoverPositioner] = None,
                 on_cleared : O[PopoverClearedCallback] = None,
                 ) -> None:
        """Create a handle that positions popovers relative to owner."""
        self._popover    : O[QWidget]                = None
        self._anchor     : O[QWidget]                = None
        self._on_cleared : O[PopoverClearedCallback] = on_cleared
        self._positioner : PopoverPositioner         = positioner or (
            lambda popover, anchor: show_anchored_popover(owner, popover, anchor))

    @property
    def popover(self) -> O[QWidget]:
        """Return the currently owned popover."""
        return self._popover

    def is_open(self) -> bool:
        """Return True when the handle owns a popover."""
        return self._popover is not None

    def is_open_for(self, anchor: QWidget) -> bool:
        """Return True when the current popover is anchored to anchor."""
        return self._popover is not None and self._anchor is anchor

    def open(self, popover: QWidget, anchor: QWidget) -> QWidget:
        """Own, position, and show a new popover."""
        self.close()
        self._popover = popover
        self._anchor  = anchor

        # Release ownership when a dialog-like popover reports that it closed.
        if isinstance(popover, (QDialog, PopoverBase)):
            finished: object = popover.finished
            cast(SignalInstance, finished).connect(
                lambda _result, active_popover=popover: self.clear_if_same(active_popover))

        self.position()
        return popover

    def toggle(self,
               popover_factory : Callable[[], QWidget],
               anchor          : QWidget,
               ) -> O[QWidget]:
        """Close the current popover for anchor, or open a new one."""
        if self.is_open_for(anchor):
            self.close()
            return None

        return self.open(popover_factory(), anchor)

    def position(self) -> None:
        """Reposition the current popover, if one is open."""
        if self._popover is None or self._anchor is None:
            return

        self._positioner(self._popover, self._anchor)

    def close(self) -> None:
        """Close and release the current popover."""
        popover = self._popover
        if popover is None:
            return

        self._release(popover)
        popover.close()

    def clear_if_same(self, popover: QWidget) -> None:
        """Release ownership if popover is still the current popover."""
        if self._popover is popover:
            self._release(popover)

    def _release(self, popover: QWidget) -> None:
        """Release the current popover and notify the owner."""
        self._popover = None
        self._anchor  = None
        if self._on_cleared is not None:
            self._on_cleared(popover)
