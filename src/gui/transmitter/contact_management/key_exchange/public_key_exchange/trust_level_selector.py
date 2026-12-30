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

from PySide6.QtCore import QEvent, QObject, QPoint, QRectF, QSignalBlocker, QSize, Qt, Signal
from PySide6.QtGui import QHideEvent, QKeyEvent, QMouseEvent, QPainter, QPaintEvent, QWheelEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from src.backend.transmitter.key_exchanges.key_trust_level import KEX_STATUS_DISPLAY_NAMES, TRUST_LEVEL_EXPLANATIONS, TrustLevel
from src.common.statics import KexStatus
from src.gui.common.theme.colors import ACCENT, accent_palette, CARD_OUTLINE, CONTROL_BACKGROUND, SCROLL_BAR_DARK_TRACK, TEXT_NORMAL
from src.gui.transmitter.common import trust_level_color


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Discrete slider interaction                        │
# └───────────────────────────────────────────────────────────────────────────┘

class TrustLevelSlider(QWidget):
    """Small discrete slider with explicitly bounded custom painting."""

    value_changed = Signal(int)

    HANDLE_DIAMETER = 16
    HANDLE_RADIUS   = HANDLE_DIAMETER / 2
    HANDLE_EDGE_GAP = 2
    GROOVE_HEIGHT   = 6
    CONTROL_HEIGHT  = 26

    def __init__(self, accent_color: str = ACCENT) -> None:
        """Create a slider whose handle never relies on platform-style geometry."""
        super().__init__()

        self._minimum = 0
        self._maximum = 10
        self._value   = 0
        self._pressed = False

        self._accent, self._accent_highlight, _muted = accent_palette(accent_color)

        # Expose standard slider interaction without platform-dependent painting.
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(self.CONTROL_HEIGHT)
        self.setAccessibleName('Trust level')

    def set_range(self,
                  minimum : int,
                  maximum : int,
                  ) -> None:
        """Set the selectable integer range."""
        if minimum > maximum:
            minimum, maximum = maximum, minimum
        self._minimum = minimum
        self._maximum = maximum
        self.set_value(self._value)

    def set_minimum(self, minimum: int) -> None:
        """Set the minimum selectable value."""
        self.set_range(minimum, self._maximum)

    def set_maximum(self, maximum: int) -> None:
        """Set the maximum selectable value."""
        self.set_range(self._minimum, maximum)

    def minimum(self) -> int:
        """Return the minimum selectable value."""
        return self._minimum

    def maximum(self) -> int:
        """Return the maximum selectable value."""
        return self._maximum

    def set_value(self, value: int) -> None:
        """Set and repaint the clamped integer value."""
        clamped = max(self._minimum, min(value, self._maximum))
        if clamped == self._value:
            self.update()
            return
        self._value = clamped
        self.update()
        self.value_changed.emit(clamped)

    def value(self) -> int:
        """Return the current integer value."""
        return self._value

    def set_accent_color(self, accent_color: str) -> None:
        """Update the custom handle colors."""
        self._accent, self._accent_highlight, _muted = accent_palette(accent_color)
        self.update()

    def sizeHint(self) -> QSize:
        """Return a compact but fully painted control size."""
        return QSize(160, self.CONTROL_HEIGHT)

    def minimumSizeHint(self) -> QSize:
        """Keep enough horizontal room for useful pointer interaction."""
        return QSize(60, self.CONTROL_HEIGHT)

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Paint a bounded groove and circular handle."""
        # Draw the complete groove inside the handle-safe horizontal bounds.
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)

        groove = self.groove_rect()
        painter.setBrush(CARD_OUTLINE)
        painter.drawRoundedRect(groove, self.GROOVE_HEIGHT / 2, self.GROOVE_HEIGHT / 2)

        # Highlight the handle only while the user is dragging it.
        painter.setBrush(self._accent_highlight if self._pressed else self._accent)
        painter.drawEllipse(self.handle_rect())

    def groove_rect(self) -> QRectF:
        """Return the complete painted groove inside the handle-safe bounds."""
        left, right = self._track_bounds()
        center_y    = self.height() / 2
        return QRectF(left,
                      center_y - self.GROOVE_HEIGHT / 2,
                      max(0.0, right - left),
                      self.GROOVE_HEIGHT)

    def handle_rect(self) -> QRectF:
        """Return the fully in-widget handle bounds for the current value."""
        center_x = self._position_for_value(self._value)
        center_y = self.height() / 2
        return QRectF(center_x - self.HANDLE_RADIUS,
                      center_y - self.HANDLE_RADIUS,
                      self.HANDLE_DIAMETER,
                      self.HANDLE_DIAMETER)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Select the nearest discrete value and begin pointer tracking."""
        if event.button() != Qt.MouseButton.LeftButton:
            event.ignore()
            return
        self._pressed = True
        self.setFocus(Qt.FocusReason.MouseFocusReason)
        self._set_value_from_x(event.position().x())
        self.update()
        event.accept()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Track a held primary pointer across the bounded groove."""
        if not self._pressed:
            event.ignore()
            return
        self._set_value_from_x(event.position().x())
        event.accept()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Finish pointer tracking without changing the selected value."""
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed = False
            self.update()
            event.accept()
            return
        event.ignore()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Support standard keyboard slider navigation."""
        if   event.key() in (Qt.Key.Key_Left,  Qt.Key.Key_Down): self.set_value(self._value - 1)
        elif event.key() in (Qt.Key.Key_Right, Qt.Key.Key_Up):   self.set_value(self._value + 1)
        elif event.key() == Qt.Key.Key_Home:                     self.set_value(self._minimum)
        elif event.key() == Qt.Key.Key_End:                      self.set_value(self._maximum)
        else:
            super().keyPressEvent(event)
            return
        event.accept()

    def wheelEvent(self, event: QWheelEvent) -> None:
        """Leave wheel input to an enclosing scroll area."""
        event.ignore()

    def _track_bounds(self) -> tuple[float, float]:
        """Return handle-center endpoints with guaranteed paint clearance."""
        inset = self.HANDLE_RADIUS + self.HANDLE_EDGE_GAP
        left  = inset
        right = max(left, self.width() - inset)
        return left, right

    def _position_for_value(self, value: int) -> float:
        """Map a discrete value to its bounded horizontal handle center."""
        left, right = self._track_bounds()
        if self._maximum == self._minimum:
            return left
        ratio = (value - self._minimum) / (self._maximum - self._minimum)
        return left + ratio * (right - left)

    def _set_value_from_x(self, x: float) -> None:
        """Map a pointer coordinate to the nearest integer value."""
        left, right = self._track_bounds()
        if right <= left or self._maximum == self._minimum:
            self.set_value(self._minimum)
            return
        ratio = max(0.0, min(1.0, (x - left) / (right - left)))
        self.set_value(round(self._minimum + ratio * (self._maximum - self._minimum)))


class TrustLevelSelector(QWidget):
    """Slider for selecting an authentication trust level."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 initial_level    : TrustLevel,
                 status_by_level  : dict[TrustLevel, KexStatus],
                 label_prefix     : str = 'Trust level: ',
                 tooltip_by_level : O[dict[TrustLevel, str]] = None,
                 center_summary   : bool = False,
                 tooltip_parent   : O[QWidget] = None,
                 accent_color     : str = ACCENT,
                 ) -> None:
        """Create a trust level selector."""
        super().__init__()

        self._status_by_level  = status_by_level
        self._allowed_levels   = tuple(sorted(status_by_level, key=int))
        self._label_prefix     = label_prefix
        self._tooltip_by_level = tooltip_by_level if tooltip_by_level is not None else TRUST_LEVEL_EXPLANATIONS
        self._trust_level      = self._nearest_allowed(initial_level)
        self._tooltip_parent   = tooltip_parent if tooltip_parent is not None else self

        self._tooltip : QLabel
        self._number  : QLabel
        self._label   : QLabel
        self._slider  : TrustLevelSlider

        # Keep the explanation inside the application instead of using a native tooltip.
        self._create_tooltip()

        # Stack the current trust summary above its discrete slider.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        summary = self._create_summary(center_summary)
        if center_summary:
            layout.addWidget(summary, alignment=Qt.AlignmentFlag.AlignHCenter)
        else:
            layout.addWidget(summary)

        self._slider = TrustLevelSlider(accent_color)
        self._slider.setProperty('role', 'trustLevel')
        self._slider.set_minimum(int(self._allowed_levels[0]))
        self._slider.set_maximum(int(self._allowed_levels[-1]))
        self._slider.value_changed.connect(self._slider_changed)
        layout.addWidget(self._slider)

        self._set_trust_level(self._trust_level)

    def _create_tooltip(self) -> None:
        """Create the in-app trust explanation tooltip."""
        self._tooltip = QLabel('', self._tooltip_parent)
        self._tooltip.setTextFormat(Qt.TextFormat.PlainText)
        self._tooltip.setWordWrap(True)
        self._tooltip.setMaximumWidth(460)
        self._tooltip.setStyleSheet(f'''
            QLabel {{
                background: {SCROLL_BAR_DARK_TRACK};
                border: 1px solid {CONTROL_BACKGROUND};
                border-radius: 4px;
                color: {TEXT_NORMAL};
                font-size: 10pt;
                font-weight: 400;
                padding: 6px 8px;
            }}
        ''')
        self._tooltip.hide()
        self.destroyed.connect(self._tooltip.deleteLater)

    def _create_summary(self, center_summary: bool) -> QWidget:
        """Create the number and status summary above the slider."""
        # Keep the summary transparent inside each workflow that reuses the selector.
        summary = QWidget()
        summary.setObjectName('trustLevelSummary')
        summary_layout = QHBoxLayout(summary)
        summary_layout.setContentsMargins(0, 0, 0, 0)
        summary_layout.setSpacing(10)
        summary.setStyleSheet('QWidget#trustLevelSummary { background: transparent; }')

        # Give the numeric trust level a stable column beside the explanatory status.
        self._number = QLabel()
        self._number.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._number.setFixedWidth(48)
        summary_layout.addWidget(self._number)

        # Center compact summaries while allowing full-width variants to wrap.
        self._label = QLabel()
        self._label.setTextFormat(Qt.TextFormat.PlainText)
        self._label.setWordWrap(not center_summary)
        summary_lines = 1 if center_summary else 2
        self._label.setMinimumHeight(self.fontMetrics().lineSpacing() * summary_lines + 4)
        if center_summary:
            self._label.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            summary.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        else:
            self._label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)
        summary_layout.addWidget(self._label, stretch=0 if center_summary else 1)

        # Hovering either part of the summary explains the selected trust level.
        self._number.installEventFilter(self)
        self._label.installEventFilter(self)

        return summary

    @property
    def trust_level(self) -> TrustLevel:
        """Return the selected trust level."""
        return self._trust_level

    def set_accent_color(self, accent_color: str) -> None:
        """Update the custom slider accent."""
        self._slider.set_accent_color(accent_color)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         GUI explanation visibility                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def eventFilter(self,
                    watched : QObject,
                    event   : QEvent,
                    ) -> bool:
        """Show a compact in-app tooltip for trust-level explanation."""
        # Resolve only the two summary fields that own trust explanations.
        if   watched is self._number: anchor = self._number
        elif watched is self._label:  anchor = self._label
        else: return super().eventFilter(watched, event)

        # Show the explanation on hover and clear it before leaving or clicking.
        if event.type() == QEvent.Type.Enter:
            self._show_trust_tooltip(anchor)
        elif event.type() in (QEvent.Type.Leave, QEvent.Type.MouseButtonPress):
            self._tooltip.hide()

        return super().eventFilter(watched, event)

    def hideEvent(self, event: QHideEvent) -> None:
        """Hide the custom tooltip when the selector is hidden."""
        self._tooltip.hide()
        super().hideEvent(event)

    def _show_trust_tooltip(self, anchor: QWidget) -> None:
        """Show the trust-level explanation in a normal-sized tooltip."""
        if not self._tooltip.text():
            return

        # Prefer the space above the hovered summary field.
        self._tooltip.adjustSize()
        anchor_top_left = self._tooltip_parent.mapFromGlobal(anchor.mapToGlobal(QPoint(0, 0)))
        tooltip_x       = anchor_top_left.x()
        tooltip_y       = anchor_top_left.y() - self._tooltip.height() - 6

        if tooltip_y < 8:
            tooltip_y = anchor_top_left.y() + anchor.height() + 4

        # Clamp the explanation to its application-owned parent surface.
        parent_rect = self._tooltip_parent.rect()
        tooltip_x   = max(parent_rect.left() + 8, min(tooltip_x, parent_rect.right()  - self._tooltip.width()  - 8))
        tooltip_y   = max(parent_rect.top()  + 8, min(tooltip_y, parent_rect.bottom() - self._tooltip.height() - 8))

        self._tooltip.move(tooltip_x, tooltip_y)
        self._tooltip.show()
        self._tooltip.raise_()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Backend-defined trust presentation                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _slider_changed(self, value: int) -> None:
        """Snap the slider to the closest allowed trust level."""
        trust_level = self._nearest_allowed(TrustLevel(value))
        self._set_trust_level(trust_level)

    def _set_trust_level(self, trust_level: TrustLevel) -> None:
        """Render the current trust level."""
        # Keep the custom slider snapped to the domain's selectable trust levels.
        self._trust_level = trust_level
        with QSignalBlocker(self._slider):
            self._slider.set_value(int(trust_level))

        # Bind the number, status, and explanation to the same selected level.
        color = trust_level_color(trust_level)
        self._tooltip.setText(self._tooltip_by_level[trust_level])
        self._number.setText(str(int(trust_level)))
        self._number.setStyleSheet(f'background: transparent; color: {color}; font-size: 28px; font-weight: 700;')
        self._label.setText(f'{self._label_prefix}{KEX_STATUS_DISPLAY_NAMES[self._status_by_level[trust_level]]}')
        self._label.setStyleSheet(f'background: transparent; color: {TEXT_NORMAL};')

    def _nearest_allowed(self, trust_level: TrustLevel) -> TrustLevel:
        """Return the closest selectable trust level."""
        return min(self._allowed_levels, key=lambda allowed: abs(int(allowed) - int(trust_level)))
