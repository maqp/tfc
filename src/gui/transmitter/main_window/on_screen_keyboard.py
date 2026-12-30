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

from functools import partial
from random import SystemRandom
from typing import Optional as O, TYPE_CHECKING

from PySide6.QtCore import QEvent, QObject, QPoint, Qt
from PySide6.QtGui import QColor, QCursor, QKeyEvent, QMouseEvent, QPainter, QPen, QPixmap, QPolygon
from PySide6.QtWidgets import (
    QApplication, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
    QPushButton, QTextEdit, QToolTip, QVBoxLayout, QWidget,
)

from src.common.exceptions import SoftError, ValidationError
from src.common.statics import TFCSettingKey
from src.database.db_settings import Settings
from src.gui.common.theme.colors import DARK, WHITE, mix_color, rgb
from src.gui.common.theme.fonts import atkinson_mono_qss, register_application_fonts
from src.gui.common.widgets.no_wheel import NoWheelSlider
from src.gui.transmitter.settings.settings_controls import SettingsToggleSwitch

if TYPE_CHECKING:
    from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend


class _AppearanceSlider(NoWheelSlider):
    """Preview appearance changes during mouse input and commit on release."""

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Finish editing after releasing the slider handle or groove."""
        was_dragging = self.isSliderDown()
        super().mouseReleaseEvent(event)
        if not was_dragging:
            self.sliderReleased.emit()


class OnScreenKeyboard(QWidget):
    """Type into focused Transmitter fields without taking their keyboard focus."""

    def __init__(self,
                 parent  : QWidget,
                 backend : O['TransmitterBackend'] = None,
                 ) -> None:
        """Create a floating keyboard with optional shuffled character positions."""
        super().__init__(parent, Qt.WindowType.Tool | Qt.WindowType.WindowDoesNotAcceptFocus)
        register_application_fonts()
        self.setWindowTitle('On-Screen Keyboard')
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        parent.installEventFilter(self)

        self._backend = backend
        settings      = backend.settings if backend is not None else None

        self._character_buttons : list[QPushButton] = []
        self._key_panel         : QWidget           = QWidget()
        self._key_grid          : QGridLayout       = QGridLayout()
        self._shift             : QPushButton       = QPushButton('Shift')
        self._panel_shade       : _AppearanceSlider = _AppearanceSlider(Qt.Orientation.Horizontal)
        self._background        : _AppearanceSlider = _AppearanceSlider(Qt.Orientation.Horizontal)
        self._contrast          : _AppearanceSlider = _AppearanceSlider(Qt.Orientation.Horizontal)
        self._font_size         : _AppearanceSlider = _AppearanceSlider(Qt.Orientation.Horizontal)
        self._cursor_fill       : _AppearanceSlider = _AppearanceSlider(Qt.Orientation.Horizontal)
        self._cursor_outline    : _AppearanceSlider = _AppearanceSlider(Qt.Orientation.Horizontal)

        self._randomize = SettingsToggleSwitch()
        self._randomize.setAccessibleName('Randomize')
        self._randomize.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._randomize.setChecked(settings is not None and settings.osk_randomize)

        self._animate = SettingsToggleSwitch()
        self._animate.setAccessibleName('Animate')
        self._animate.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._animate.setChecked(settings is None or settings.osk_animate)

        layout  = QVBoxLayout(self)
        options = QHBoxLayout()
        options.addWidget(QLabel('Randomize'))
        options.addWidget(self._randomize)
        options.addSpacing(16)
        options.addWidget(QLabel('Animate'))
        options.addWidget(self._animate)
        options.addStretch()
        layout.addLayout(options)

        self._key_panel.setObjectName('onScreenKeyboardKeys')
        key_panel_layout = QVBoxLayout(self._key_panel)
        key_panel_layout.addLayout(self._key_grid)
        layout.addWidget(self._key_panel)

        characters = '~!@#$%^&*()_+{`1234567890-=}qwertyuiop[]\\|asdfghjkl;:\'\"€zxcvbnm,.<>/?£'
        for character in characters:
            # Escape Qt's mnemonic marker while retaining the literal input value.
            button = QPushButton(character.replace('&', '&&'))
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            button.setMinimumSize(44, 40)
            button.clicked.connect(partial(self._type_character, character))
            self._character_buttons.append(button)
        self._arrange_keys(self._randomize.isChecked())

        controls = QHBoxLayout()
        self._shift.setCheckable(True)
        self._shift.toggled.connect(self._set_uppercase)
        controls.addWidget(self._shift)
        for label, key, text in (('Space', Qt.Key.Key_Space, ' '),
                                 ('Backspace', Qt.Key.Key_Backspace, ''),
                                 ('Enter', Qt.Key.Key_Return, '\r')):
            button = QPushButton(label)
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            button.clicked.connect(partial(self._send_key, key, text))
            controls.addWidget(button)
        self._shift.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        key_panel_layout.addLayout(controls)
        self._randomize.toggled.connect(self._arrange_keys)
        self._randomize.clicked.connect(partial(self._save_setting, TFCSettingKey.OSK_RANDOMIZE, self._randomize))
        self._animate.clicked.connect(partial(self._save_setting, TFCSettingKey.OSK_ANIMATE, self._animate))
        for button in self._key_panel.findChildren(QPushButton):
            button.clicked.connect(self._shuffle_after_press)

        self._panel_shade.setAccessibleName('Keyboard panel shade')
        self._panel_shade.setToolTip('Keyboard panel shade (black to white)')

        self._background.setAccessibleName('Key background shade')
        self._background.setToolTip('Key background shade (black to white)')

        self._contrast.setAccessibleName('Key label and outline contrast')
        self._contrast.setToolTip('Key label and outline contrast')

        self._font_size.setAccessibleName('Key font size')
        self._font_size.setToolTip('Key font size (points)')

        self._cursor_fill.setAccessibleName('Cursor fill shade')
        self._cursor_fill.setToolTip('Cursor fill shade (black to white)')

        self._cursor_outline.setAccessibleName('Cursor outline contrast')
        self._cursor_outline.setToolTip('Cursor outline contrast relative to its fill')

        appearance_sliders = (
            ('Shade (OSK)',       self._panel_shade,    TFCSettingKey.OSK_SHADE_OSK,       36, self._apply_panel_style),
            ('Shade (keys)',      self._background,     TFCSettingKey.OSK_SHADE_KEYS,      32, self._apply_key_style),
            ('Shade (cursor)',    self._cursor_fill,    TFCSettingKey.OSK_SHADE_CURSOR,    28, self._apply_cursor_style),
            ('Contrast (keys)',   self._contrast,       TFCSettingKey.OSK_CONTRAST_KEYS,    9, self._apply_key_style),
            ('Contrast (cursor)', self._cursor_outline, TFCSettingKey.OSK_CONTRAST_CURSOR, 19, self._apply_cursor_style),
            ('Font size',         self._font_size,      TFCSettingKey.OSK_FONT_SIZE,       20, self._apply_key_style),
        )

        sliders = QGridLayout()
        sliders.setColumnStretch(1, 1)
        for row, (title, slider, setting_key, default, apply_style) in enumerate(appearance_sliders):
            slider_label = QLabel(title)
            slider_label.setBuddy(slider)
            slider.setRange(*Settings.get_int_setting_limits(setting_key))
            slider.setValue(default if settings is None else int(settings.get_setting_value(setting_key)))
            slider.setProperty('role', 'trustLevel')
            slider.setFixedHeight(24)
            slider.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            slider.valueChanged.connect(apply_style)
            slider.sliderReleased.connect(partial(self._save_setting, setting_key, slider))
            sliders.addWidget(slider_label, row, 0)
            sliders.addWidget(slider, row, 1)
        layout.addSpacing(12)
        layout.addLayout(sliders)
        self._animate.toggled.connect(self._apply_key_style)
        self._apply_panel_style()
        self._apply_key_style()
        self._apply_cursor_style()

    def _shuffle_after_press(self) -> None:
        """Reshuffle character positions after typing or pressing a control key."""
        if self._randomize.isChecked():
            self._arrange_keys(True)

    def _apply_panel_style(self) -> None:
        """Apply the selected shade to the surface behind the keys."""
        shade = self._panel_shade.value()

        background = rgb((shade, shade, shade))

        self._key_panel.setStyleSheet(f'QWidget#onScreenKeyboardKeys {{ background: {background}; }}')

    def _apply_key_style(self) -> None:
        """Apply the selected shade, label and outline contrast, and font size."""
        shade           = self._background.value()
        contrast        = self._contrast.value() / 100
        contrast_target = WHITE if shade < 128 else DARK

        background = rgb((shade, shade, shade))
        foreground = mix_color(background, contrast_target, contrast)

        if self._animate.isChecked():
            if shade >= 204:  # Darken at 80% brightness to keep feedback visible near white.
                hover_shade   = shade - 20
                pressed_shade = hover_shade - 10
            else:
                hover_shade   = shade + 20
                pressed_shade = max(shade - 10, 0)

            hover_background   = rgb((hover_shade,   hover_shade,   hover_shade))
            pressed_background = rgb((pressed_shade, pressed_shade, pressed_shade))

            hover_foreground   = mix_color(hover_background,   contrast_target, contrast)
            pressed_foreground = mix_color(pressed_background, contrast_target, contrast)

            feedback_style = (f'QPushButton:hover {{ background: {hover_background}; '
                              f'color: {hover_foreground}; border-color: {hover_foreground}; }}'
                              f'QPushButton:pressed {{ background: {pressed_background}; '
                              f'color: {pressed_foreground}; border-color: {pressed_foreground}; }}')
        else:
            feedback_style = (f'QPushButton:hover, QPushButton:pressed '
                              f'{{ background: {background}; color: {foreground}; border-color: {foreground}; }}')

        font_style = atkinson_mono_qss(self._font_size.value())
        key_style  = (f'QPushButton {{ {font_style} background-color: {background}; '
                      f'color: {foreground}; border: 1px solid {foreground}; }}'
                      f'{feedback_style}')
        for button in self._key_panel.findChildren(QPushButton):
            button.setStyleSheet(key_style)
            button.setMinimumHeight(max(40, button.sizeHint().height()))

    def _apply_cursor_style(self) -> None:
        """Draw the keyboard's arrow cursor with the selected fill and outline."""
        shade           = self._cursor_fill.value()
        contrast        = self._cursor_outline.value() / 100
        contrast_target = WHITE if shade < 128 else DARK

        fill    = rgb((shade, shade, shade))
        outline = mix_color(fill, contrast_target, contrast)

        tip   = QPoint(2, 2)
        arrow = QPolygon([tip, QPoint(2, 24), QPoint(8, 18), QPoint(12, 27),
                         QPoint(16, 25), QPoint(12, 16), QPoint(21, 16)])

        pixmap = QPixmap(32, 32)
        pixmap.fill(Qt.GlobalColor.transparent)

        pen = QPen(QColor(outline))
        pen.setWidthF(1.5)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)

        with QPainter(pixmap) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(pen)
            painter.setBrush(QColor(fill))
            painter.drawPolygon(arrow)

        self._key_panel.setCursor(QCursor(pixmap, tip.x(), tip.y()))

    def _save_setting(self,
                      key     : TFCSettingKey,
                      control : _AppearanceSlider | SettingsToggleSwitch,
                      ) -> None:
        """Save a completed edit or restore the last value if the write fails."""
        backend = self._backend
        if backend is None:
            return

        previous_value = backend.settings.get_setting_value(key)
        value          = control.value() if isinstance(control, _AppearanceSlider) else control.isChecked()
        if value == previous_value:
            return

        try:
            backend.change_system_setting(key, str(value))
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            if isinstance(control, _AppearanceSlider):
                control.setValue(int(previous_value))
            else:
                control.setChecked(bool(previous_value))
            QToolTip.showText(control.mapToGlobal(control.rect().bottomLeft()),
                              f'Could not save keyboard setting. {error}', control)

    def _arrange_keys(self, randomize: bool) -> None:
        """Shuffle character positions or restore the original keyboard order."""
        buttons = list(self._character_buttons)
        if randomize:
            SystemRandom().shuffle(buttons)
        for index, button in enumerate(buttons):
            self._key_grid.addWidget(button, index // 14, index % 14)

    def _set_uppercase(self, checked: bool) -> None:
        """Show uppercase letters while Shift is enabled."""
        for button in self._character_buttons:
            text = button.text()
            button.setText(text.upper() if checked else text.lower())

    def _type_character(self, character: str) -> None:
        """Send the character printed on a key, respecting Shift for letters."""
        text = character.upper() if self._shift.isChecked() else character
        self._send_key(Qt.Key(ord(character.upper())), text)

    def _send_key(self, key: Qt.Key, text: str) -> None:
        """Send a key directly to the focused editable Transmitter field."""
        target = QApplication.focusWidget()
        parent = self.parentWidget()
        # Some window systems activate tool windows despite the no-focus flag.
        if parent is not None and QApplication.activeWindow() is self:
            target = parent.focusWidget()
        if (parent is None
                or not parent.isVisible()
                or not isinstance(target, (QLineEdit, QTextEdit, QPlainTextEdit))
                or not parent.isAncestorOf(target)
                or not target.isVisible() or not target.isEnabled() or target.isReadOnly()):
            return

        # Enter may close and destroy the receiving dialog before key release.
        try:
            # Direct Qt events keep text inside this application and avoid the clipboard.
            for event_type in (QEvent.Type.KeyPress, QEvent.Type.KeyRelease):
                event = QKeyEvent(event_type, key, Qt.KeyboardModifier.NoModifier, text)
                QApplication.sendEvent(target, event)
        except RuntimeError:
            return

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Close the keyboard when its Transmitter page is hidden or closed."""
        if watched is self.parentWidget() and event.type() in (QEvent.Type.Hide, QEvent.Type.Close):
            self.close()
        return super().eventFilter(watched, event)
