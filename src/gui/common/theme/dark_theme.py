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

---

Build and apply the shared dark Qt stylesheet.
"""

import re

from typing import Optional as O

from PySide6.QtCore import Property, QEvent, QObject, Qt, Slot
from PySide6.QtGui import QColor, QPaintEvent, QPainter, QPen
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.theme.colors import (
    ACCENT,
    ACCENT_HIGHLIGHT,
    ACCENT_MUTED,
    accent_palette,
    BG_0_CANVAS,
    BG_1_CARDS,
    BG_1_PANEL,
    BG_2_RAISED,
    BG_INPUT_FIELD,
    BUTTON_CANVAS,
    BUTTON_CARD,
    BUTTON_DROP_MENU,
    CARD_OUTLINE,
    contrast_color,
    DANGER,
    DANGER_HIGHLIGHT,
    DANGER_PRESSED,
    DARK,
    DISABLED_BACKGROUND,
    DOCS_HIGHLIGHT_COLOR,
    LIGHT,
    POSITIVE,
    POSITIVE_HIGHLIGHT,
    PROGRAM_ROLE_COLOR,
    scrollbar_colors,
    TEXT_CAUTION,
    TEXT_DISABLED,
    TEXT_DROP_MENU,
    TEXT_HEADER,
    TEXT_MUTED,
    TEXT_NORMAL,
    USE_DOCS_HIGHLIGHT,
    WHITE,
    ZEBRA_DARK,
    ZEBRA_LIGHT,
)
from src.gui.common.theme.fonts import register_application_fonts
from src.gui.common.theme.qss import settings_input_qss


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

_CANVAS_SCROLL_GROOVE, _CANVAS_SCROLL_HANDLE = scrollbar_colors(BG_0_CANVAS)
_FIELD_SCROLL_GROOVE,  _FIELD_SCROLL_HANDLE  = scrollbar_colors(BG_INPUT_FIELD)
_PANEL_SCROLL_GROOVE,  _PANEL_SCROLL_HANDLE  = scrollbar_colors(BG_1_PANEL)
_TABLE_SCROLL_GROOVE,  _TABLE_SCROLL_HANDLE  = scrollbar_colors(ZEBRA_DARK)


APP_STYLESHEET = f"""
QWidget {{
    background: {BG_0_CANVAS};
    color: {TEXT_NORMAL};
    font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
    font-size: 14px;
}}

QWidget#keyboardFocusOutline {{
    qproperty-outlineColor: {DOCS_HIGHLIGHT_COLOR if USE_DOCS_HIGHLIGHT else ACCENT};
}}

QAbstractButton,
QTabBar {{
    outline: 0;
}}

QMainWindow,
QStackedWidget {{
    background: {BG_0_CANVAS};
}}

QLabel#appTitle {{
    color: {TEXT_HEADER};
    font-size: 30px;
    font-weight: 700;
}}

QLabel#pageTitle {{
    color: {TEXT_HEADER};
    font-size: 22px;
    font-weight: 700;
}}

QLabel#pageTitle[role="programTitle"] {{
    color: {PROGRAM_ROLE_COLOR};
}}

QLabel#pageTitle[role="programTitle"]:hover {{
    color: {PROGRAM_ROLE_COLOR};
}}

QLabel#pageSubtitle,
QLabel#mutedLabel {{
    color: {TEXT_MUTED};
}}

QFrame[role="panel"] {{
    background: {BG_1_PANEL};
    border: 1px solid {CARD_OUTLINE};
    border-radius: 8px;
}}

QFrame#relayWorkspaceContentPanel {{
    border-top-left-radius: 0px;
}}

QLabel[role="navigationSectionLabel"] {{
    background: {BG_1_PANEL};
    color: {PROGRAM_ROLE_COLOR};
    font-weight: 600;
}}

QWidget[role="profileContactBox"],
QWidget[role="profileListOuterBox"],
QWidget[role="contactListOuterBox"] {{
    background: {BG_1_PANEL};
}}

QWidget[role="panelFill"],
QLabel[role="panelFill"],
QLabel[role="infoLabel"],
QLabel[role="infoValue"],
QLabel[role="contactRequestGuide"],
QLabel[role="contactRequestChunk"] {{
    background: {BG_1_PANEL};
}}

QSplitterHandle[role="composerResizeHandle"] {{
    background: {BG_1_PANEL};
    color: {ACCENT};
    selection-background-color: {ACCENT_HIGHLIGHT};
}}

QLabel[role="infoLabel"] {{
    color: {TEXT_HEADER};
    font-weight: 700;
}}

QLabel[role="infoValue"] {{
    color: {TEXT_NORMAL};
    font-weight: 400;
}}

QLabel[role="contactRequestGuide"] {{
    color: {TEXT_MUTED};
    font-weight: 700;
}}

QLabel[role="contactRequestChunk"] {{
    color: {TEXT_NORMAL};
    font-weight: 400;
}}

QLineEdit,
QAbstractSpinBox,
QSpinBox,
QDoubleSpinBox,
QPlainTextEdit,
QTextEdit,
QListWidget,
QComboBox {{
    background: {BG_INPUT_FIELD};
    border: 1px solid {CARD_OUTLINE};
    border-radius: 6px;
    color: {TEXT_NORMAL};
    selection-background-color: {ACCENT_MUTED};
    selection-color: {LIGHT};
}}

QLineEdit,
QAbstractSpinBox,
QSpinBox,
QDoubleSpinBox,
QComboBox {{
    min-height: 36px;
    padding: 4px 10px;
}}

QLineEdit[role="relayAddress"][waiting="true"] {{
    color: {TEXT_MUTED};
}}

QPlainTextEdit,
QTextEdit {{
    padding: 8px;
}}

QLineEdit:focus,
QAbstractSpinBox:focus,
QSpinBox:focus,
QDoubleSpinBox:focus,
QPlainTextEdit:focus,
QTextEdit:focus,
QComboBox:focus {{
    border: 1px solid {ACCENT_HIGHLIGHT};
}}

QLineEdit[role="localKeyInput"] {{
    background: {BG_1_CARDS};
    border: 1px solid {CARD_OUTLINE};
    color: {LIGHT};
    selection-background-color: {ACCENT_MUTED};
    selection-color: {LIGHT};
}}

QLineEdit[role="localKeyInput"]:focus {{
    border: 1px solid {ACCENT_HIGHLIGHT};
}}

QLineEdit[role="localKeyChunkInput"] {{
    background: {BG_2_RAISED};
    border: 1px solid {CARD_OUTLINE};
    color: {LIGHT};
    selection-background-color: {ACCENT_MUTED};
    selection-color: {LIGHT};
}}

QLineEdit[role="localKeyChunkInput"]:focus {{
    border: 1px solid {ACCENT_HIGHLIGHT};
}}

QCheckBox {{
    spacing: 8px;
}}

QCheckBox::indicator {{
    background: {BG_INPUT_FIELD};
    border: 1px solid {CARD_OUTLINE};
    border-radius: 4px;
    height: 18px;
    width: 18px;
}}

QCheckBox::indicator:hover {{
    border: 1px solid {ACCENT};
}}

QCheckBox::indicator:checked {{
    background: {ACCENT};
    border: 1px solid {ACCENT_HIGHLIGHT};
}}

QCheckBox::indicator:checked:hover {{
    background: {ACCENT_HIGHLIGHT};
    border: 1px solid {ACCENT_HIGHLIGHT};
}}

QCheckBox#serialInterfaceEnabled {{
    selection-background-color: {ACCENT};
}}

QMenu {{
    background: {BUTTON_DROP_MENU};
    border: 0;
    border-radius: 6px;
    color: {TEXT_DROP_MENU};
    padding: 4px;
}}

QMenu[role="roundedPopup"] {{
    background: {BUTTON_DROP_MENU};
    border: 0;
    border-radius: 6px;
}}

QMenu::item {{
    border-radius: 4px;
    padding: 7px 26px 7px 12px;
}}

QMenu::item:selected {{
    background: {ACCENT_MUTED};
    color: {LIGHT};
}}

QMenu::item:disabled {{
    color: {TEXT_MUTED};
}}

QListWidget {{
    outline: 0;
    padding: 4px;
}}

QListWidget[role="relayGroupList"] {{
    background: {BG_1_PANEL};
}}

QListWidget::item {{
    border-radius: 6px;
    min-height: 36px;
    padding: 8px;
}}

QListWidget::item:selected {{
    background: {ACCENT_MUTED};
    color: {LIGHT};
}}

QListWidget::item:hover,
QListWidget::item:selected:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QListWidget::item:pressed,
QListWidget::item:selected:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QListWidget[contactFlash="true"]::item:selected,
QListWidget[contactFlash="true"]::item:selected:hover,
QListWidget[contactFlash="true"]::item:selected:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QListWidget[role="passiveContactList"]::item {{
    background: transparent;
    color: {TEXT_NORMAL};
}}

QListWidget[role="passiveContactList"]::item:hover,
QListWidget[role="passiveContactList"]::item:pressed {{
    background: transparent;
    color: {TEXT_NORMAL};
}}

QListWidget[role="passiveContactList"]::item:selected,
QListWidget[role="passiveContactList"]::item:selected:hover,
QListWidget[role="passiveContactList"]::item:selected:pressed {{
    background: {ACCENT_MUTED};
    color: {LIGHT};
}}

QTableView[role="packetTracking"] {{
    background: {ZEBRA_DARK};
    border: 1px solid {CARD_OUTLINE};
    border-radius: 8px;
    color: {TEXT_NORMAL};
    gridline-color: {CARD_OUTLINE};
    outline: 0;
    selection-background-color: {ACCENT_MUTED};
    selection-color: {LIGHT};
}}

QTableView[role="packetTracking"]::item {{
    border: 0;
    padding: 2px 8px;
}}

QTableView[role="packetTracking"]::item:selected {{
    background: {ACCENT_MUTED};
    color: {LIGHT};
}}

QTableView[role="packetTracking"] QHeaderView::section {{
    background: {BG_2_RAISED};
    border: 0;
    border-bottom: 1px solid {CARD_OUTLINE};
    border-right: 1px solid {CARD_OUTLINE};
    color: {TEXT_HEADER};
    font-weight: 700;
    min-height: 26px;
    padding: 3px 8px;
}}

QTableView[role="packetTracking"] QTableCornerButton::section {{
    background: {BG_2_RAISED};
    border: 0;
}}

QWidget[role="packetResendCell"] {{
    background: transparent;
}}

QPushButton {{
    background: {BUTTON_CANVAS};
    border: 1px solid {BUTTON_CARD};
    border-radius: 6px;
    color: {TEXT_NORMAL};
    min-height: 34px;
    padding: 4px 14px;
}}

QPushButton:hover {{
    background: {BUTTON_CARD};
}}

QPushButton:pressed {{
    background: {BG_2_RAISED};
}}

QPushButton:disabled {{
    background: {BG_1_CARDS};
    border-color: {CARD_OUTLINE};
    color: {TEXT_MUTED};
}}

QPushButton[role="packetResend"] {{
    background: {BG_2_RAISED};
    border: 0;
    border-radius: 4px;
    color: {TEXT_NORMAL};
    font-weight: 600;
    max-height: 22px;
    min-height: 22px;
    padding: 1px 7px;
}}

QPushButton[role="packetResend"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="packetResend"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="packetResend"]:disabled,
QPushButton[role="packetResend"]:disabled:hover,
QPushButton[role="packetResend"]:disabled:pressed {{
    background: {BG_2_RAISED};
    border: 0;
    color: {TEXT_MUTED};
}}

QPushButton[role="primary"] {{
    background: {ACCENT};
    border-color: {ACCENT_HIGHLIGHT};
    color: {DARK};
    font-weight: 600;
}}

QPushButton[role="primary"]:hover {{
    background: {ACCENT_HIGHLIGHT};
}}

QPushButton#submitEditButton:enabled {{
    color: {WHITE};
}}

QPushButton[role="loginUnlock"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="loginUnlock"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="loginUnlock"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="systemLog"],
QPushButton[role="emojiSort"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="systemLog"]:checked,
QPushButton[role="emojiSort"]:checked {{
    background: {ACCENT_MUTED};
    border: 0;
    color: {LIGHT};
}}

QPushButton[role="emojiSort"] {{
    min-height: 28px;
    padding: 0;
    font-size: 22px;
}}

QPushButton[role="systemLog"]:hover,
QPushButton[role="systemLog"]:checked:hover,
QPushButton[role="emojiSort"]:hover,
QPushButton[role="emojiSort"]:checked:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="systemLog"]:pressed,
QPushButton[role="systemLog"]:checked:pressed,
QPushButton[role="emojiSort"]:pressed,
QPushButton[role="emojiSort"]:checked:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="infoPopoverClose"],
QPushButton[role="neutralAction"],
QPushButton[role="waiverProceed"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="infoPopoverClose"]:hover,
QPushButton[role="neutralAction"]:hover,
QPushButton[role="waiverProceed"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="infoPopoverClose"]:pressed,
QPushButton[role="neutralAction"]:pressed,
QPushButton[role="neutralAction"][clickFlash="true"],
QPushButton[role="neutralAction"][clickFlash="true"]:hover,
QPushButton[role="neutralAction"][clickFlash="true"]:pressed,
QPushButton[role="waiverProceed"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="neutralAction"][variant="danger"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="neutralAction"][variant="danger"]:hover,
QPushButton[role="neutralAction"][variant="danger"]:focus {{
    background: {DANGER};
    color: {LIGHT};
}}

QPushButton[role="neutralAction"][variant="danger"]:pressed {{
    background: {DANGER_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="waiverProceed"]:disabled,
QPushButton[role="waiverProceed"]:disabled:hover,
QPushButton[role="waiverProceed"]:disabled:pressed {{
    background: {DISABLED_BACKGROUND};
    border: 0;
    color: {TEXT_DISABLED};
}}

QPushButton[role="menuAction"] {{
    background: {BUTTON_DROP_MENU};
    border: 0;
    border-radius: 4px;
    color: {TEXT_DROP_MENU};
    font-weight: 400;
    min-height: 34px;
    padding: 4px 26px 4px 12px;
    text-align: left;
}}

QPushButton[role="menuAction"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="menuAction"]:pressed,
QPushButton[role="menuAction"][clickFlash="true"],
QPushButton[role="menuAction"][clickFlash="true"]:hover,
QPushButton[role="menuAction"][clickFlash="true"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="danger"] {{
    background: {BUTTON_DROP_MENU};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="danger"]:hover {{
    background: {DANGER};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="danger"]:pressed {{
    background: {DANGER_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="caution"]:hover {{
    background: {TEXT_CAUTION};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="caution"]:pressed {{
    background: {contrast_color(25, TEXT_CAUTION)};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="positive"]:hover {{
    background: {POSITIVE};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="positive"]:pressed {{
    background: {POSITIVE_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="gray"]:hover {{
    background: {BUTTON_CARD};
    color: {LIGHT};
}}

QPushButton[role="menuAction"][variant="gray"]:pressed {{
    background: {TEXT_MUTED};
    color: {LIGHT};
}}

QPushButton[role="menuAction"]:disabled,
QPushButton[role="menuAction"]:disabled:hover,
QPushButton[role="menuAction"]:disabled:pressed {{
    background: {BUTTON_DROP_MENU};
    color: {TEXT_MUTED};
}}

QPushButton[role="settingsAction"] {{
    background: {BUTTON_CARD};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="settingsAction"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="settingsAction"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="dataDiodeSettingsAction"],
QPushButton[role="dataDiodeFaultAction"] {{
    background: {BG_1_PANEL};
    border: 0;
    color: {TEXT_MUTED};
    font-weight: 600;
}}

QPushButton[role="dataDiodeSettingsAction"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="dataDiodeSettingsAction"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="dataDiodeFaultAction"]:hover {{
    background: {DANGER};
    color: {LIGHT};
}}

QPushButton[role="dataDiodeFaultAction"]:pressed {{
    background: {DANGER_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="dataDiodeFaultAction"]:disabled,
QPushButton[role="dataDiodeFaultAction"]:disabled:hover,
QPushButton[role="dataDiodeFaultAction"]:disabled:pressed {{
    background: {BG_1_PANEL};
    border: 0;
    color: {TEXT_MUTED};
}}

QPushButton[role="relayAddressAction"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="relayAddressAction"]:hover {{
    background: {ACCENT};
    border: 0;
    color: {LIGHT};
}}

QPushButton[role="relayAddressAction"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    border: 0;
    color: {LIGHT};
}}

QPushButton[role="relayAddressAction"]:disabled {{
    background: {DISABLED_BACKGROUND};
    border: 0;
    color: {TEXT_DISABLED};
}}

QPushButton[role="send"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="send"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="send"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="send"][readyToSend="false"],
QPushButton[role="send"][readyToSend="false"]:hover,
QPushButton[role="send"][readyToSend="false"]:pressed {{
    background: {DISABLED_BACKGROUND};
    border: 0;
    color: {TEXT_DISABLED};
}}

QPushButton[role="send"][sendFlash="true"],
QPushButton[role="send"][readyToSend="false"][sendFlash="true"] {{
    background: {ACCENT_HIGHLIGHT};
    border: 0;
    color: {LIGHT};
}}

QPushButton[role="danger"] {{
    background: {DANGER};
    border-color: {DANGER_HIGHLIGHT};
    color: {LIGHT};
    font-weight: 600;
}}

QPushButton[role="danger"]:hover,
QPushButton[role="danger"]:focus {{
    background: {DANGER_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="danger"]:pressed {{
    background: {DANGER_PRESSED};
    border-color: {DANGER_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="primary"]:disabled,
QPushButton[role="systemLog"]:disabled,
QPushButton[role="emojiSort"]:disabled,
QPushButton[role="neutralAction"]:disabled,
QPushButton[role="settingsAction"]:disabled,
QPushButton[role="send"]:disabled,
QPushButton[role="danger"]:disabled {{
    background: {BG_1_CARDS};
    border: 0;
    color: {TEXT_MUTED};
}}

QPushButton[role="send"]:disabled,
QPushButton[role="send"]:disabled:hover,
QPushButton[role="send"][readyToSend="false"]:disabled,
QPushButton[role="send"][readyToSend="false"]:disabled:hover,
QPushButton#trafficMaskingButton:disabled,
QPushButton#trafficMaskingButton:disabled:hover {{
    background: {DISABLED_BACKGROUND};
    border: 0;
    color: {TEXT_DISABLED};
}}

QPushButton[role="icon"] {{
    background: {BUTTON_CANVAS};
    border: 0;
    color: {LIGHT};
    font-size: 20px;
    font-weight: 700;
    max-width: 36px;
    min-width: 36px;
    padding: 0;
}}

QPushButton[role="icon"][contactHeaderAction="true"] {{
    padding: 4px 0;
}}

QPushButton[role="icon"]:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton[role="icon"]:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton[role="icon"][variant="danger"]:hover {{
    background: {DANGER};
    color: {LIGHT};
}}

QPushButton[role="icon"][variant="danger"]:pressed {{
    background: {DANGER_PRESSED};
    color: {LIGHT};
}}

QPushButton[role="icon"][packetWarning="true"][packetWarningBlink="true"] {{
    background: {TEXT_CAUTION};
    color: {LIGHT};
}}

QPushButton[role="icon"][packetWarning="true"]:hover {{
    background: {TEXT_CAUTION};
    color: {LIGHT};
}}

QPushButton[role="icon"][packetWarning="true"]:pressed {{
    background: {contrast_color(25, TEXT_CAUTION)};
    color: {LIGHT};
}}

QPushButton#trafficMaskingButton[trafficMaskingActive="true"]:enabled,
QPushButton#trafficMaskingButton[trafficMaskingActive="true"]:enabled:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QPushButton#trafficMaskingButton[trafficMaskingActive="true"]:enabled:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QPushButton#emojiBrowserButton,
QPushButton#attachmentButton,
QPushButton#scheduledMessagesButton {{
    max-height: 44px;
    max-width: 44px;
    min-height: 44px;
    min-width: 44px;
    padding: 0;
}}

QScrollArea[role="emojiCard"] {{
    background: {BG_INPUT_FIELD};
    border: 1px solid {CARD_OUTLINE};
    border-radius: 6px;
}}

QScrollArea[role="emojiCard"] .QWidget,
QScrollArea[role="emojiCard"] QLabel,
QWidget[role="emojiFavoritesGrid"] {{
    background: {BG_INPUT_FIELD};
}}

QPushButton[role="emoji"] {{
    background: {BUTTON_CARD};
}}

QPushButton[role="emoji"]:hover {{
    background: {contrast_color(10, BUTTON_CARD)};
}}

QPushButton[role="emoji"]:focus,
QPushButton[role="emoji"][keyboardSelected="true"] {{
    background: {contrast_color(22, BUTTON_CARD)};
}}

QPushButton[role="emoji"]:pressed {{
    background: {BUTTON_CANVAS};
}}

QPushButton[favoriteHighlighted="true"],
QPushButton[favoriteHighlighted="true"]:hover,
QPushButton[favoriteHighlighted="true"]:pressed {{
    border: 2px solid {ACCENT};
}}

QWidget[role="emojiFavoritesGrid"] {{
    color: {ACCENT};
}}

QPushButton#emojiBrowserButton:disabled,
QPushButton#emojiBrowserButton:disabled:hover,
QPushButton#emojiBrowserButton:disabled:pressed,
QPushButton#attachmentButton:disabled,
QPushButton#attachmentButton:disabled:hover,
QPushButton#attachmentButton:disabled:pressed {{
    background: {DISABLED_BACKGROUND};
    border: 0;
    color: {TEXT_DISABLED};
}}

QProgressBar {{
    background: {DARK};
    border: 1px solid {CARD_OUTLINE};
    border-radius: 6px;
    color: {TEXT_NORMAL};
    min-height: 18px;
    text-align: center;
}}

QProgressBar[role="onionStatus"] {{
    background: {BG_0_CANVAS};
    color: {WHITE};
}}

QProgressBar::chunk {{
    background: {ACCENT};
    border-radius: 5px;
}}

QSlider {{
    background: transparent;
}}

QSlider::groove:horizontal {{
    background: {CARD_OUTLINE};
    border-radius: 3px;
    height: 6px;
}}

QSlider::handle:horizontal {{
    background: {TEXT_NORMAL};
    border: 1px solid {ACCENT_HIGHLIGHT};
    border-radius: 8px;
    margin: -6px 0;
    width: 16px;
}}

QSlider[role="trustLevel"]::handle:horizontal {{
    background: {ACCENT};
    border: 0;
    border-radius: 8px;
    margin: -6px 0;
    width: 16px;
}}

QSlider[role="trustLevel"]::handle:horizontal:hover {{
    background: {ACCENT};
}}

QSlider[role="trustLevel"]::handle:horizontal:pressed {{
    background: {ACCENT_HIGHLIGHT};
}}

QStatusBar {{
    background: transparent;
    color: {TEXT_MUTED};
}}

QTabWidget::pane {{
    border: 1px solid {CARD_OUTLINE};
    border-radius: 8px;
    top: -1px;
}}

QWidget[role="relayWorkspace"],
QTabBar#relayProfileTabs {{
    background: {BG_0_CANVAS};
    border: 0;
}}

QTabBar::tab {{
    background: {BG_1_CARDS};
    border: 1px solid {CARD_OUTLINE};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    color: {TEXT_MUTED};
    min-height: 32px;
    padding: 4px 16px;
}}

QTabBar::tab:selected {{
    background: {ACCENT_MUTED};
    color: {LIGHT};
}}

QTabBar::tab:hover,
QTabBar::tab:selected:hover {{
    background: {ACCENT};
    color: {LIGHT};
}}

QTabBar::tab:pressed,
QTabBar::tab:selected:pressed {{
    background: {ACCENT_HIGHLIGHT};
    color: {LIGHT};
}}

QScrollBar:vertical,
QScrollBar:horizontal {{
    background: {_CANVAS_SCROLL_GROOVE};
    border: none;
    margin: 0;
}}

QScrollBar:vertical {{
    width: 10px;
}}

QScrollBar:horizontal {{
    height: 10px;
}}

QScrollBar::handle:vertical,
QScrollBar::handle:horizontal {{
    background: {_CANVAS_SCROLL_HANDLE};
    border-radius: 4px;
    min-height: 24px;
    min-width: 24px;
}}

QListWidget QScrollBar:vertical,
QListWidget QScrollBar:horizontal,
QPlainTextEdit QScrollBar:vertical,
QPlainTextEdit QScrollBar:horizontal,
QTextEdit QScrollBar:vertical,
QTextEdit QScrollBar:horizontal,
QScrollArea[role="emojiCard"] QScrollBar:vertical,
QScrollArea[role="emojiCard"] QScrollBar:horizontal {{
    background: {_FIELD_SCROLL_GROOVE};
}}

QListWidget QScrollBar::handle:vertical,
QListWidget QScrollBar::handle:horizontal,
QPlainTextEdit QScrollBar::handle:vertical,
QPlainTextEdit QScrollBar::handle:horizontal,
QTextEdit QScrollBar::handle:vertical,
QTextEdit QScrollBar::handle:horizontal,
QScrollArea[role="emojiCard"] QScrollBar::handle:vertical,
QScrollArea[role="emojiCard"] QScrollBar::handle:horizontal {{
    background: {_FIELD_SCROLL_HANDLE};
}}

QListWidget[role="relayGroupList"] QScrollBar:vertical,
QListWidget[role="relayGroupList"] QScrollBar:horizontal {{
    background: {_PANEL_SCROLL_GROOVE};
}}

QListWidget[role="relayGroupList"] QScrollBar::handle:vertical,
QListWidget[role="relayGroupList"] QScrollBar::handle:horizontal {{
    background: {_PANEL_SCROLL_HANDLE};
}}

QTableView[role="packetTracking"] QScrollBar:vertical,
QTableView[role="packetTracking"] QScrollBar:horizontal {{
    background: {_TABLE_SCROLL_GROOVE};
}}

QScrollBar::handle:vertical:hover,
QScrollBar::handle:horizontal:hover {{
    background: {ZEBRA_LIGHT};
}}

QListWidget QScrollBar::handle:vertical:hover,
QListWidget QScrollBar::handle:horizontal:hover,
QScrollArea[role="emojiCard"] QScrollBar::handle:vertical:hover,
QScrollArea[role="emojiCard"] QScrollBar::handle:horizontal:hover,
QScrollArea#dataDiodeScroll QScrollBar::handle:vertical:hover,
QScrollArea#dataDiodeScroll QScrollBar::handle:horizontal:hover {{
    background: {ACCENT};
}}

QListWidget QScrollBar::handle:vertical:pressed,
QListWidget QScrollBar::handle:horizontal:pressed,
QScrollArea[role="emojiCard"] QScrollBar::handle:vertical:pressed,
QScrollArea[role="emojiCard"] QScrollBar::handle:horizontal:pressed,
QScrollArea#dataDiodeScroll QScrollBar::handle:vertical:pressed,
QScrollArea#dataDiodeScroll QScrollBar::handle:horizontal:pressed {{
    background: {ACCENT_HIGHLIGHT};
}}

QWidget#relayRoot QScrollBar::handle:vertical:hover,
QWidget#relayRoot QScrollBar::handle:horizontal:hover {{
    background: {ACCENT};
}}

QWidget#relayRoot QScrollBar::handle:vertical:pressed,
QWidget#relayRoot QScrollBar::handle:horizontal:pressed {{
    background: {ACCENT_HIGHLIGHT};
}}

QTableView[role="packetTracking"] QScrollBar::handle:vertical,
QTableView[role="packetTracking"] QScrollBar::handle:horizontal {{
    background: {_TABLE_SCROLL_HANDLE};
}}

QTableView[role="packetTracking"] QScrollBar::handle:vertical:hover,
QTableView[role="packetTracking"] QScrollBar::handle:horizontal:hover {{
    background: {ACCENT};
}}

QTableView[role="packetTracking"] QScrollBar::handle:vertical:pressed,
QTableView[role="packetTracking"] QScrollBar::handle:horizontal:pressed {{
    background: {ACCENT_HIGHLIGHT};
}}

QScrollBar::add-line,
QScrollBar::sub-line,
QScrollBar::add-page,
QScrollBar::sub-page {{
    background: transparent;
    border: none;
}}
""" + settings_input_qss('QFrame#serialSettingsPanel', ACCENT, ACCENT_HIGHLIGHT)


def build_dark_stylesheet(accent_color: O[str] = None) -> str:
    """Return the dark stylesheet with an optional custom accent color."""
    accent, accent_highlight, accent_muted = accent_palette(accent_color)
    replacements = {ACCENT: accent, ACCENT_HIGHLIGHT: accent_highlight, ACCENT_MUTED: accent_muted}
    # Replace template colors once so a derived color cannot be replaced again.
    # PyCharm incorrectly combines the str and bytes callback overloads.
    # noinspection PyTypeChecker
    return re.sub('|'.join(replacements), lambda match: replacements[match.group()], APP_STYLESHEET)


class _KeyboardFocusOutline(QWidget):
    """Draw the themed outline inside the focused widget's edges."""

    def __init__(self, widget: QWidget) -> None:
        """Show a transparent outline without changing the widget's layout or hit area."""
        super().__init__()
        self._color = QColor(ACCENT)

        self.setObjectName('keyboardFocusOutline')
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WidgetAttribute.WA_NoChildEventsForParent)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground)
        self.setParent(widget)
        self.setGeometry(widget.rect())
        widget.installEventFilter(self)
        self.show()

    def _outline_color(self) -> QColor:
        """Return the accent used to draw the outline."""
        return self._color

    def _set_outline_color(self, color: QColor) -> None:
        """Repaint the outline when the scoped theme changes its accent."""
        self._color = color
        self.update()

    outlineColor = Property(QColor, _outline_color, _set_outline_color)

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Paint the dashes independently of the focused widget's stylesheet."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(self._color, 2, Qt.PenStyle.DashLine, Qt.PenCapStyle.FlatCap))
        painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 4, 4)

    def eventFilter(self, watched : QObject,
                          event   : QEvent,
                          ) -> bool:
        """Follow the widget's size and remove the outline when focus leaves."""
        if event.type() == QEvent.Type.FocusOut:
            watched.removeEventFilter(self)
            self.hide()
            self.deleteLater()
        elif event.type() == QEvent.Type.Resize and isinstance(watched, QWidget):
            self.setGeometry(watched.rect())
        return False


class _KeyboardFocus(QObject):
    """Watch the application's keyboard focus changes."""

    def __init__(self, app: QApplication) -> None:
        """Listen for focus changes for the life of the application."""
        super().__init__(app)
        app.focusChanged.connect(self.show_outline)

    @Slot(QWidget, QWidget)
    def show_outline(self, _previous : O[QWidget],
                           current   : O[QWidget],
                           ) -> None:
        """Show the outline when Qt marks the new focus as keyboard-driven."""
        if (current is not None and current.hasFocus()
                and current.window().testAttribute(Qt.WidgetAttribute.WA_KeyboardFocusChange)):
            _KeyboardFocusOutline(current)


def apply_dark_theme(target       : QApplication | QWidget,
                     accent_color : O[str] = None,
                     ) -> None:
    """Apply TFC's dark theme to an application or individual widget."""
    register_application_fonts()

    if isinstance(target, QApplication):
        target.setStyle('Fusion')
        if target.findChild(_KeyboardFocus) is None:
            _KeyboardFocus(target)

    target.setStyleSheet(build_dark_stylesheet(accent_color))
