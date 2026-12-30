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

from typing import Literal, Optional as O, TypeAlias

from PySide6.QtCore import QPointF, QRectF, Qt, Signal, SignalInstance
from PySide6.QtGui import QCloseEvent, QColor, QPainter, QPainterPath, QPaintEvent, QPen
from PySide6.QtWidgets import QDialog, QWidget

from src.gui.common.theme.colors import POPOVER_BACKGROUND


PopoverArrowEdge: TypeAlias = Literal['top', 'bottom', 'left', 'none']


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class PopoverBase(QWidget):
    """Base class for non-modal popovers with a reusable bubble shell."""

    accepted = Signal()
    rejected = Signal()
    finished = Signal(int)

    ARROW_HEIGHT  = 12
    ARROW_WIDTH   = 22
    ARROW_MARGIN  = 42
    POPOVER_WIDTH = 440

    ARROW_EDGE   : PopoverArrowEdge = 'top'

    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND
    DRAW_ARROW_JOIN   = False

    BUBBLE_BORDER : O[str] = None

    EMIT_REJECTED_ON_CLOSE = False

    def preferred_arrow_x(self) -> int:
        """Return the default local arrow position used by anchored layouts."""
        return self.ARROW_MARGIN

    # --------------------------------------------------------------------------

    def __init__(self,
                 parent      : QWidget,
                 *,
                 title       : str    = '',
                 object_name : str    = '',
                 arrow_tip_x : O[int] = None,
                 translucent : bool   = True,
                 ) -> None:
        """Create a popover shell while leaving content to subclasses."""
        super().__init__(parent)
        self._arrow_tip_x : int    = self.ARROW_MARGIN if arrow_tip_x is None else arrow_tip_x
        self._arrow_tip_y : O[int] = None

        self._result          = QDialog.DialogCode.Rejected
        self._finished        = False
        self._outcome_emitted = False

        if title:
            self.setWindowTitle(title)
        if object_name:
            self.setObjectName(object_name)
        if translucent:
            self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
            self.setAutoFillBackground(False)

    def set_arrow_tip_x(self, arrow_tip_x: int) -> None:
        """Set the local x-position of the arrow tip."""
        self._arrow_tip_x = max(self.ARROW_WIDTH, min(arrow_tip_x, self.width() - self.ARROW_WIDTH))
        self.update()

    def set_arrow_tip_y(self, arrow_tip_y: int) -> None:
        """Set the local y-position of the left arrow tip."""
        self._arrow_tip_y = max(self.ARROW_WIDTH, min(arrow_tip_y, self.height() - self.ARROW_WIDTH))
        self.update()

    def _left_arrow_y(self) -> int:
        """Return the left arrow's position, centered by default."""
        return self.height() // 2 if self._arrow_tip_y is None else self._arrow_tip_y

    def result(self) -> QDialog.DialogCode:
        """Return the popover result as a QDialog.DialogCode."""
        return self._result

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def accept(self) -> None:
        """Close the popover as accepted."""
        self._emit_outcome(self.accepted, QDialog.DialogCode.Accepted)
        self.close()

    def reject(self) -> None:
        """Close the popover as rejected."""
        self._emit_outcome(self.rejected, QDialog.DialogCode.Rejected)
        self.close()

    def dismiss(self) -> None:
        """Close without emitting accepted or rejected."""
        self._outcome_emitted = True
        self.close()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Send accepted, rejected, and finished signals when the popover closes."""
        if self.EMIT_REJECTED_ON_CLOSE and not self._outcome_emitted:
            self._emit_outcome(self.rejected, QDialog.DialogCode.Rejected)

        if not self._finished:
            self._finished = True
            self.finished.emit(int(self._result))
        super().closeEvent(event)
        self.deleteLater()

    def _emit_outcome(self,
                      signal : SignalInstance,
                      result : QDialog.DialogCode,
                      ) -> None:
        """Emit accepted/rejected once."""
        self._result = result
        if self._outcome_emitted:
            return

        self._outcome_emitted = True
        signal.emit()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw the popover background and optional anchor pointer."""
        # Paint the rounded body and its configured arrow as one path.
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        path       = self._bubble_path()
        border_pen = (Qt.PenStyle.NoPen if self.BUBBLE_BORDER is None else QColor(self.BUBBLE_BORDER))
        painter.setPen(border_pen)
        painter.setBrush(QColor(self.BUBBLE_BACKGROUND))
        painter.drawPath(path)

        if self.DRAW_ARROW_JOIN and self.ARROW_EDGE != 'none':
            self._draw_arrow_join(painter)

    def _bubble_path(self) -> QPainterPath:
        """Return a rounded bubble path with the configured arrow edge."""
        # Reserve the arrow strip on the configured edge of the rounded body.
        body_rect = QRectF(self.rect())
        if self.ARROW_EDGE == 'top':
            body_rect = body_rect.adjusted(0, self.ARROW_HEIGHT, 0, 0)
        elif self.ARROW_EDGE == 'bottom':
            body_rect = body_rect.adjusted(0, 0, 0, -self.ARROW_HEIGHT)
        elif self.ARROW_EDGE == 'left':
            body_rect = body_rect.adjusted(self.ARROW_HEIGHT, 0, 0, 0)

        path = QPainterPath()
        path.addRoundedRect(body_rect, self.BORDER_RADIUS, self.BORDER_RADIUS)

        # Join the arrow to the same filled shape.
        arrow_half = self.ARROW_WIDTH / 2
        if self.ARROW_EDGE == 'top':
            path.moveTo(QPointF(self._arrow_tip_x - arrow_half, self.ARROW_HEIGHT))
            path.lineTo(QPointF(self._arrow_tip_x, 0))
            path.lineTo(QPointF(self._arrow_tip_x + arrow_half, self.ARROW_HEIGHT))
            path.closeSubpath()
        elif self.ARROW_EDGE == 'bottom':
            arrow_y = self.height() - self.ARROW_HEIGHT
            path.moveTo(QPointF(self._arrow_tip_x - arrow_half, arrow_y))
            path.lineTo(QPointF(self._arrow_tip_x, self.height()))
            path.lineTo(QPointF(self._arrow_tip_x + arrow_half, arrow_y))
            path.closeSubpath()
        elif self.ARROW_EDGE == 'left':
            arrow_y = self._left_arrow_y()
            path.moveTo(QPointF(self.ARROW_HEIGHT, arrow_y - arrow_half))
            path.lineTo(QPointF(0, arrow_y))
            path.lineTo(QPointF(self.ARROW_HEIGHT, arrow_y + arrow_half))
            path.closeSubpath()

        return path

    def _draw_arrow_join(self, painter: QPainter) -> None:
        """Cover the body/arrow seam for bordered popovers."""
        arrow_half = self.ARROW_WIDTH / 2
        painter.setPen(QPen(QColor(self.BUBBLE_BACKGROUND), 2))
        if self.ARROW_EDGE == 'left':
            y = self._left_arrow_y()
            painter.drawLine(QPointF(self.ARROW_HEIGHT, y - arrow_half + 1),
                             QPointF(self.ARROW_HEIGHT, y + arrow_half - 1))
            return

        y = self.ARROW_HEIGHT if self.ARROW_EDGE == 'top' else self.height() - self.ARROW_HEIGHT
        painter.drawLine(QPointF(self._arrow_tip_x - arrow_half + 1, y),
                         QPointF(self._arrow_tip_x + arrow_half - 1, y))
