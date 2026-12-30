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

from PySide6.QtCore import QPointF, QRectF, QSizeF, Qt
from PySide6.QtGui import QColor, QImage, QMouseEvent, QPaintEvent, QPainter, QResizeEvent, QWheelEvent
from PySide6.QtWidgets import QApplication, QDialog, QWidget

from src.gui.common.theme.colors import DARK, HELP_IMAGE_MARGIN


class HelpImageViewer(QDialog):
    """Show a help illustration at screen size with zoom and drag-to-pan."""

    def __init__(self, parent: QWidget, image: QImage) -> None:
        """Create an image dialog owned by the help pane."""
        super().__init__(parent, Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        self._image  = image
        self._zoom   = 1.0
        self._offset = QPointF()

        self._press_position : O[QPointF] = None
        self._last_position               = QPointF()
        self._dragging                    = False

        self.setWindowTitle('Help image')
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def _viewport_rect(self) -> QRectF:
        """Reserve five percent of the screen along each edge."""
        bounds   = QRectF(self.rect())
        margin_x = bounds.width()  * 0.02
        margin_y = bounds.height() * 0.02
        return bounds.adjusted(margin_x, margin_y, -margin_x, -margin_y)

    def _fit_scale(self, viewport: QRectF) -> float:
        """Return the scale that fits the whole image inside the margins."""
        return min(viewport.width() / self._image.width(), viewport.height() / self._image.height())

    def _image_rect(self, viewport: QRectF) -> QRectF:
        """Center the scaled image in the viewport and apply the pan offset."""
        size = QSizeF(self._image.size()) * (self._fit_scale(viewport) * self._zoom)
        rect = QRectF(QPointF(), size)
        rect.moveCenter(viewport.center() + self._offset)
        return rect

    def _clamp_offset(self) -> None:
        """Keep the image filling each axis where it exceeds the viewport."""
        viewport = self._viewport_rect()
        size     = self._image_rect(viewport).size()

        horizontal_limit = max(0.0, (size.width()  - viewport.width())  / 2)
        vertical_limit   = max(0.0, (size.height() - viewport.height()) / 2)
        self._offset.setX(max(-horizontal_limit, min(self._offset.x(), horizontal_limit)))
        self._offset.setY(max(-vertical_limit,   min(self._offset.y(), vertical_limit)))

    def paintEvent(self, event: QPaintEvent) -> None:
        """Keep a translucent margin around the dark image viewport."""
        viewport = self._viewport_rect()
        painter  = QPainter(self)
        # Replace the previous frame's margin so its opacity stays constant.
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_Source)
        painter.fillRect(event.rect(), QColor(*HELP_IMAGE_MARGIN))
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceOver)

        painter.setClipRect(viewport)
        painter.fillRect(viewport, QColor(DARK))
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        painter.drawImage(self._image_rect(viewport), self._image)
        painter.end()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the pan offset within the resized window's image limits."""
        super().resizeEvent(event)
        self._clamp_offset()

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Zoom towards the pointer when Ctrl is held."""
        steps = event.angleDelta().y() / 120
        if not event.modifiers() & Qt.KeyboardModifier.ControlModifier or not steps:
            event.ignore()
            return

        viewport       = self._viewport_rect()
        pointer_offset = event.position() - self._image_rect(viewport).center()
        # Large illustrations can still zoom to their original pixel size.
        limit = max(8.0, 1 / self._fit_scale(viewport))
        zoom  = max(1.0, min(limit, self._zoom * 1.2 ** steps))
        self._offset += pointer_offset * (1 - zoom / self._zoom)
        self._zoom = zoom

        self._clamp_offset()
        self._set_idle_cursor()
        self.update()
        event.accept()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Start tracking a potential dismissal click or drag."""
        if event.button() != Qt.MouseButton.LeftButton:
            super().mousePressEvent(event)
            return

        self._press_position = event.position()
        self._last_position  = event.position()
        self._dragging       = False
        event.accept()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Pan once the left-button movement reaches the system drag threshold."""
        if self._press_position is None or not event.buttons() & Qt.MouseButton.LeftButton:
            super().mouseMoveEvent(event)
            return

        position = event.position()
        distance = (position - self._press_position).manhattanLength()
        if self._dragging or distance >= QApplication.startDragDistance():
            self._dragging = True
            if self._zoom > 1:
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
                self._offset += position - self._last_position
                self._last_position = position
                self._clamp_offset()
                self.update()

        event.accept()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Dismiss on a click and keep the viewer open at the end of a drag."""
        if event.button() != Qt.MouseButton.LeftButton or self._press_position is None:
            super().mouseReleaseEvent(event)
            return

        distance = (event.position() - self._press_position).manhattanLength()
        self._press_position = None
        self._set_idle_cursor()
        event.accept()
        if not self._dragging and distance < QApplication.startDragDistance():
            self.reject()

    def _set_idle_cursor(self) -> None:
        """Show when the image can be dragged."""
        cursor = Qt.CursorShape.OpenHandCursor if self._zoom > 1 else Qt.CursorShape.PointingHandCursor
        self.setCursor(cursor)
