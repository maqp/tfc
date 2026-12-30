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
from operator import itemgetter
from typing import Callable, cast, Optional as O

from PySide6.QtCore import QPoint, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QCloseEvent, QDesktopServices, QFont, QResizeEvent
from PySide6.QtWidgets import (
    QBoxLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayoutItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.key_exchanges.key_trust_level import PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS, TrustLevel
from src.common.statics import KexStatus
from src.gui.common.fp_paper_printing import FingerprintPrintEntry, write_temporary_fingerprint_pdf
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    BG_INPUT_DARK,
    CARD_OUTLINE,
    CONTROL_HOVER,
    POPOVER_BACKGROUND,
    POPOVER_BACKGROUND_RAISED,
    SCROLL_BAR_DARK_TRACK,
    TEXT_DISABLED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.qss import scrollbar_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverArrowEdge, PopoverBase
from src.gui.transmitter.common import configure_round_help_button, fingerprint_column
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.trust_level_selector import TrustLevelSelector
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_FINGERPRINTS_PAGE
from src.gui.transmitter.statics import PRINTED_FINGERPRINT_VERIFICATION_PROMPT, PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS, PSK_TRUST_LEVEL_TOOLTIPS


class PrintedFingerprintReminderPopover(PopoverBase):
    """Anchored reminder shown before closing after Relay export."""
    confirmed = Signal()
    forgotten = Signal()

    ARROW_EDGE: PopoverArrowEdge = 'bottom'

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND_RAISED
    BUBBLE_BORDER     = CARD_OUTLINE
    DRAW_ARROW_JOIN   = True
    POPOVER_WIDTH     = 390

    def __init__(self, parent: QWidget, accent_color: str = ACCENT) -> None:
        """Create the printed-fingerprint reminder popover."""
        super().__init__(parent,
                         title       = 'Verify Printed Fingerprint',
                         object_name = 'printedFingerprintReminderPopover',
                         arrow_tip_x = self.POPOVER_WIDTH - self.ARROW_MARGIN)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.set_accent_color(accent_color)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, self.ARROW_HEIGHT + 18)
        layout.setSpacing(12)

        title = QLabel('Verify Printed Fingerprint')
        title.setObjectName('pageTitle')
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        message = QLabel(PRINTED_FINGERPRINT_VERIFICATION_PROMPT)
        message.setWordWrap(True)
        message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(message)

        buttons = QWidget()
        buttons.setObjectName('printedFingerprintReminderButtons')
        button_layout = QHBoxLayout(buttons)
        button_layout.setContentsMargins(0, 0, 0, 0)
        button_layout.setSpacing(8)

        forgot_button = QPushButton('I forgot')
        forgot_button.setCursor(Qt.CursorShape.PointingHandCursor)
        forgot_button.clicked.connect(self._emit_forgotten)
        button_layout.addWidget(forgot_button)

        done_button = QPushButton('Already done!')
        done_button.setCursor(Qt.CursorShape.PointingHandCursor)
        done_button.clicked.connect(self._emit_confirmed)
        button_layout.addWidget(done_button)

        layout.addWidget(buttons, alignment=Qt.AlignmentFlag.AlignHCenter)

    def _emit_forgotten(self, _checked: bool = False) -> None:
        """Emit that printed-fingerprint verification still needs to be completed."""
        self.forgotten.emit()

    def _emit_confirmed(self, _checked: bool = False) -> None:
        """Emit that printed-fingerprint verification is complete."""
        self.confirmed.emit()

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to reminder actions."""
        accent, accent_highlight, _accent_muted = accent_palette(accent_color)
        self.setStyleSheet(f'''
            QWidget#printedFingerprintReminderPopover,
            QWidget#printedFingerprintReminderButtons {{
                background: transparent;
            }}
            QWidget#printedFingerprintReminderPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#printedFingerprintReminderPopover QLabel#pageTitle {{
                color: {WHITE};
                font-weight: 700;
            }}
            QWidget#printedFingerprintReminderPopover QPushButton {{
                background: {CONTROL_HOVER};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QWidget#printedFingerprintReminderPopover QPushButton:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QWidget#printedFingerprintReminderPopover QPushButton:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
        ''')


class KeyVerificationPopover(PopoverBase):
    """Contact key trust-level popover."""
    export_requested     = Signal(str)
    help_requested       = Signal(str)
    psk_import_requested = Signal(str)
    save_requested       = Signal()

    ARROW_HEIGHT                     = 12
    ARROW_WIDTH                      = 22
    ARROW_MARGIN                     = 42
    BORDER_RADIUS                    = 8
    BUBBLE_BACKGROUND                = POPOVER_BACKGROUND
    BUBBLE_BORDER                    = CARD_OUTLINE
    DRAW_ARROW_JOIN                  = True
    CONTENT_MAX_WIDTH                = 960
    PSK_TRUST_POPOVER_WIDTH          = 560
    FINGERPRINT_BOX_DECORATION_WIDTH = 18
    MIN_FINGERPRINT_FONT_SIZE        = 8.0
    MIN_FINGERPRINT_COLUMN_WIDTH     = 210

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent       : QWidget,
                 contact      : ContactDisplay,
                 user_address : str,
                 accent_color : str = ACCENT,
                 ) -> None:
        """Create a key verification popover."""
        super().__init__(parent, object_name='keyVerificationPopover', arrow_tip_x=0)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setMinimumSize(0, 0)

        self._header         : QWidget
        self._header_spacer  : QWidget
        self._title          : QLabel
        self._help_button    : QPushButton
        self._scroll         : QScrollArea
        self._body           : QWidget
        self._content_panel  : QWidget
        self._content_layout : QVBoxLayout
        self._footer         : QWidget
        self._footer_layout  : QHBoxLayout
        self._buttons        : QWidget
        self._close_button   : ActionButton
        self._save_button    : ActionButton

        self._contact_address           = contact.address
        self._user_address              = user_address
        self._user_fingerprint_value    = contact.user_fingerprint_value
        self._contact_fingerprint_value = contact.contact_fingerprint_value
        self._uses_psk                  = contact.uses_psk
        self._psk_pending               = self._uses_psk and not contact.psk_available
        self._accent_color              = accent_palette(accent_color)[0]

        self._trust_selector                       : O[TrustLevelSelector]                = None
        self._start_psk_import_button              : O[QPushButton]                       = None
        self._export_button                        : O[ActionButton]                      = None
        self._print_button                         : O[ActionButton]                      = None
        self._fingerprints_layout                  : O[QBoxLayout]                        = None
        self._fingerprint_columns                  : O[tuple[QWidget, QWidget]]           = None
        self._user_fingerprint                     : O[QLabel]                            = None
        self._contact_fingerprint                  : O[QLabel]                            = None
        self._user_fingerprint_text                : str                                  = ''
        self._contact_fingerprint_text             : str                                  = ''
        self._compact_footer_centered              : bool                                 = False
        self._printed_fingerprint_reminder_popover : O[PrintedFingerprintReminderPopover] = None
        self._printed_fingerprint_reminder_anchor  : O[QWidget]                           = None
        self.prompt_verification_of_printed_fps    : bool                                 = False

        self.setWindowTitle(self._window_title_for_state())
        self._apply_accent_stylesheet()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22,
                                  self.ARROW_HEIGHT + (18 if self.compact_psk_trust_level else 22),
                                  22,
                                  18 if self.compact_psk_trust_level else 22)
        layout.setSpacing(10 if self.compact_psk_trust_level else 12)

        header       = QWidget()
        self._header = header
        header.setObjectName('keyVerificationContent')
        header_layout = QGridLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)
        header_layout.setColumnStretch(0, 0)
        header_layout.setColumnStretch(1, 1)
        header_layout.setColumnStretch(2, 0)

        header_spacer       = QWidget()
        self._header_spacer = header_spacer
        header_spacer.setObjectName('keyVerificationHeaderSpacer')
        header_spacer.setFixedSize(34, 34)
        header_layout.addWidget(header_spacer, 0, 0)

        title       = QLabel(self._header_title_for_state())
        self._title = title
        title.setObjectName('pageTitle')
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header_layout.addWidget(title, 0, 1, alignment=Qt.AlignmentFlag.AlignCenter)

        help_button       = QPushButton('?')
        self._help_button = help_button
        configure_round_help_button(help_button, 'fingerprintHelpButton', self._accent_color)
        help_button.clicked.connect(self._open_fingerprint_help)
        header_layout.addWidget(help_button, 0, 2, alignment=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        header_spacer.setVisible(not self._uses_psk)
        help_button.setVisible(not self._uses_psk)
        layout.addWidget(header)
        header.setVisible(bool(title.text()))

        scroll       = QScrollArea()
        self._scroll = scroll
        scroll.setObjectName('keyVerificationScroll')
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        body       = QWidget()
        self._body = body
        body.setObjectName('keyVerificationBody')
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 0 if self.compact_psk_trust_level else 14, 0)
        body_layout.setSpacing(12)
        body_layout.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)

        content             = QWidget()
        self._content_panel = content
        content.setObjectName('keyVerificationContentPanel')
        content.setMaximumWidth(self.CONTENT_MAX_WIDTH)
        content.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        content_layout       = QVBoxLayout(content)
        self._content_layout = content_layout
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(12)

        if contact.fingerprints_visible and not self._uses_psk:
            self._user_fingerprint_text    = contact.user_fingerprint
            self._contact_fingerprint_text = contact.contact_fingerprint
            user_fingerprint               = self._fingerprint_value_label(self._user_fingerprint_text)
            contact_fingerprint            = self._fingerprint_value_label(self._contact_fingerprint_text)
            self._user_fingerprint         = user_fingerprint
            self._contact_fingerprint      = contact_fingerprint

            fingerprints = QWidget()
            fingerprints.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            fingerprints_layout = QHBoxLayout(fingerprints)
            fingerprints_layout.setContentsMargins(0, 0, 0, 0)
            fingerprints_layout.setSpacing(12)
            user_column    = fingerprint_column('Your fingerprint (you read)',            user_fingerprint)
            contact_column = fingerprint_column('Contact\'s fingerprint (contact reads)', contact_fingerprint)

            fingerprints_layout.addWidget(user_column,    stretch=1)
            fingerprints_layout.addWidget(contact_column, stretch=1)

            self._fingerprints_layout = fingerprints_layout
            self._fingerprint_columns = (user_column, contact_column)
            content_layout.addWidget(fingerprints)

        if not self._psk_pending:
            self._add_trust_selector(contact.trust_level)
        if self.compact_psk_trust_level:
            body_layout.addWidget(content)
        else:
            body_layout.addWidget(content, alignment=Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)

        scroll.setWidget(body)
        layout.addWidget(scroll, stretch=1)

        footer       = QWidget()
        self._footer = footer
        footer.setObjectName('keyVerificationFooterWrapper')
        footer_layout       = QHBoxLayout(footer)
        self._footer_layout = footer_layout
        footer_layout.setContentsMargins(0, 0, body_layout.contentsMargins().right(), 0)
        footer_layout.setSpacing(0)

        buttons       = QWidget()
        self._buttons = buttons
        buttons.setObjectName('keyVerificationFooter')
        buttons.setProperty('role', 'keyVerificationFooter')
        buttons.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        button_layout = QHBoxLayout(buttons)
        button_layout.setContentsMargins(0, 0, 0, 0)
        button_layout.setSpacing(0)

        left_actions = QWidget()
        left_actions.setObjectName('keyVerificationFooterLeftActions')
        left_action_layout = QHBoxLayout(left_actions)
        left_action_layout.setContentsMargins(0, 0, 0, 0)
        left_action_layout.setSpacing(8)

        right_actions = QWidget()
        right_actions.setObjectName('keyVerificationFooterRightActions')
        right_action_layout = QHBoxLayout(right_actions)
        right_action_layout.setContentsMargins(0, 0, 0, 0)
        right_action_layout.setSpacing(8)

        if contact.fingerprints_visible and not self._uses_psk:
            export_button       = ActionButton('Export To Relay')
            self._export_button = export_button
            export_button.clicked.connect(self._export_to_relay)
            left_action_layout.addWidget(export_button)

            print_button       = ActionButton('Print')
            self._print_button = print_button
            print_button.clicked.connect(self._print_fingerprints)
            left_action_layout.addWidget(print_button)

        if self._psk_pending:
            start_psk_import_button       = ActionButton('Start Contact PSK Import')
            self._start_psk_import_button = start_psk_import_button
            start_psk_import_button.clicked.connect(self._start_psk_import)
            left_action_layout.addWidget(start_psk_import_button)

        button_layout.addWidget(left_actions)
        button_layout.addStretch(1)

        self._close_button = ActionButton('Close')
        self._close_button.clicked.connect(self.request_reject)
        right_action_layout.addWidget(self._close_button)
        self._close_button.setVisible(not self.compact_psk_trust_level)

        self._save_button = ActionButton('Save')
        self._save_button.clicked.connect(self._save_clicked)
        right_action_layout.addWidget(self._save_button)
        self._save_button.setVisible(not self._psk_pending)
        button_layout.addWidget(right_actions)

        if self.compact_psk_trust_level:
            button_layout.addStretch(1)
            self._compact_footer_centered = True

        footer_layout.addWidget(buttons)
        layout.addWidget(footer)
        self._sync_responsive_widths()
        QTimer.singleShot(0, self, self._sync_responsive_widths)

    def _window_title_for_state(self) -> str:
        """Return the accessible window title for the current verification state."""
        if self._uses_psk:
            return 'Contact PSK Import' if self._psk_pending else 'PSK Trust Level'

        return 'Fingerprint verification'

    def _header_title_for_state(self) -> str:
        """Return the visible header title for the current verification state."""
        if self._uses_psk:
            return '' if self._psk_pending else 'PSK Trust Level'

        return 'Public Key Verification'

    def _add_trust_selector(self, initial_level: TrustLevel) -> None:
        """Add the trust-level selector for the current key-exchange type."""
        status_by_level: dict[TrustLevel, KexStatus]
        if self._uses_psk:
            status_by_level                         = {level: status  for level, status  in PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS.items()}
            tooltip_by_level: dict[TrustLevel, str] = {level: tooltip for level, tooltip in PSK_TRUST_LEVEL_TOOLTIPS.items()
            }
            label_prefix = ''
            self._content_layout.setSpacing(8)
            trust_selector = TrustLevelSelector(initial_level,
                                                status_by_level,
                                                label_prefix     = label_prefix,
                                                tooltip_by_level = tooltip_by_level,
                                                center_summary   = True,
                                                tooltip_parent   = self,
                                                accent_color     = self._accent_color)
        else:
            status_by_level = {level: status for level, status in PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS.items()}
            label_prefix    = 'Trust level: '
            trust_selector  = TrustLevelSelector(initial_level,
                                                 status_by_level,
                                                 label_prefix   = label_prefix,
                                                 tooltip_parent = self,
                                                 accent_color   = self._accent_color)

        self._trust_selector = trust_selector
        trust_selector.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._content_layout.addWidget(trust_selector)

    def _clear_content_layout(self) -> None:
        """Remove current body content before replacing it with the next PSK step."""
        self._trust_selector = None
        while self._content_layout.count():
            item = cast(QLayoutItem, self._content_layout.takeAt(0))
            # This content layout contains widgets exclusively.
            widget = cast(QWidget, item.widget())
            widget.deleteLater()

    def preferred_height(self) -> int:
        """Return popover height that fits content without needing a scrollbar."""
        layout = cast(QVBoxLayout, self.layout())

        margins        = layout.contentsMargins()
        spacing        = layout.spacing()
        header_visible = not self._header.isHidden()
        header_height  = self._header.sizeHint().height() if header_visible else 0
        header_spacing = spacing if header_visible else 0
        body_layout    = cast(QVBoxLayout, self._body.layout())
        body_margins   = body_layout.contentsMargins()
        body_height    = self._content_panel.height()

        body_height += body_margins.top() + body_margins.bottom()

        return (margins.top()
                + header_height
                + header_spacing
                + body_height
                + spacing
                + self._footer.sizeHint().height()
                + margins.bottom())

    @property
    def compact_psk_trust_level(self) -> bool:
        """Return True when this is the compact PSK trust-level popover."""
        return self._uses_psk and not self._psk_pending

    @property
    def save_button(self) -> ActionButton:
        """Return the control that anchors trust-level authentication."""
        return self._save_button

    def set_traffic_masking_restricted(self, restricted: bool) -> None:
        """Disable export and PSK import actions while Traffic Masking is active."""
        if not restricted:
            return

        for button in (self._export_button, self._start_psk_import_button):
            if button is not None:
                button.setEnabled(False)
                button.setToolTip('Disabled during Traffic Masking')

    def _apply_accent_stylesheet(self) -> None:
        """Apply accent-sensitive styling for local controls."""
        accent, accent_highlight, accent_muted = accent_palette(self._accent_color)
        self.setStyleSheet(f'''
            QWidget#keyVerificationPopover {{
                background: transparent;
            }}
            QWidget#keyVerificationContent,
            QWidget#keyVerificationBody,
            QWidget#keyVerificationContentPanel,
            QWidget#keyVerificationFooterWrapper,
            QWidget#keyVerificationHeaderSpacer,
            QWidget#keyVerificationFooterLeftActions,
            QWidget#keyVerificationFooterRightActions,
            QWidget#keyVerificationFooter,
            QWidget[role="keyVerificationFooter"] {{
                background: transparent;
            }}
            QWidget#keyVerificationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#keyVerificationPopover QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#keyVerificationPopover QLabel#mutedLabel {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QScrollArea#keyVerificationScroll {{
                background: transparent;
                border: 0;
            }}
            QScrollArea#keyVerificationScroll QWidget {{
                background: transparent;
            }}
            QScrollArea#keyVerificationScroll > QWidget,
            QScrollArea#keyVerificationScroll > QWidget > QWidget {{
                background: transparent;
            }}
            QWidget#keyVerificationPopover QLabel#keyVerificationFingerprint {{
                background: {BG_INPUT_DARK};
                border: 1px solid {SCROLL_BAR_DARK_TRACK};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                padding: 6px 8px;
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            QWidget#keyVerificationFooter QPushButton,
            QWidget[role="keyVerificationFooter"] QPushButton[role="neutralAction"] {{
                background: {CONTROL_HOVER};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QWidget#keyVerificationFooter QPushButton:hover,
            QWidget[role="keyVerificationFooter"] QPushButton[role="neutralAction"]:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QWidget#keyVerificationFooter QPushButton:pressed,
            QWidget[role="keyVerificationFooter"] QPushButton[role="neutralAction"]:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
            {scrollbar_qss('QScrollArea#keyVerificationScroll, QPlainTextEdit',
                           self._accent_color,
                           background=self.BUBBLE_BACKGROUND)}
        ''')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def request_reject(self) -> None:
        """Close as rejected after any pending printed-fingerprint reminder."""
        self._close_with_printed_fingerprint_reminder(self.reject, self._close_button)

    @property
    def trust_level(self) -> TrustLevel:
        """Return the desired trust level."""
        if self._trust_selector is None:
            return TrustLevel.COMPROMISED

        return self._trust_selector.trust_level

    @property
    def psk_import_pending(self) -> bool:
        """Return True when this popover is confirming a pending contact PSK."""
        return self._psk_pending

    def psk_import_anchor_button(self) -> O[QWidget]:
        """Return the button that opens the Contact PSK import popover."""
        if not self._psk_pending:
            return None

        return self._start_psk_import_button

    def show_psk_trust_level(self, contact: ContactDisplay) -> None:
        """Replace the pending PSK import content with the PSK trust-level selector."""
        if not self._uses_psk:
            return

        self._psk_pending = False
        self.setWindowTitle(self._window_title_for_state())
        self._title.setText(self._header_title_for_state())
        self._header.setVisible(True)
        self._header_spacer.setVisible(False)
        self._help_button.setVisible(False)

        layout = cast(QVBoxLayout, self.layout())
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 18, 22, 18)
        layout.setSpacing(10)

        body_layout = cast(QVBoxLayout, self._body.layout())
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setAlignment(self._content_panel, Qt.AlignmentFlag.AlignTop)

        self._clear_content_layout()
        self._add_trust_selector(contact.trust_level)

        if self._start_psk_import_button is not None:
            self._start_psk_import_button.setVisible(False)

        self._close_button.setVisible(False)
        self._save_button.setVisible(True)
        button_layout = cast(QHBoxLayout, self._buttons.layout())

        if not self._compact_footer_centered:
            button_layout.addStretch(1)
            self._compact_footer_centered = True

        self._sync_responsive_widths()
        self.adjustSize()
        self.updateGeometry()
        QTimer.singleShot(0, self, self._sync_responsive_widths)

    def _start_psk_import(self) -> None:
        """Request Receiver-side contact PSK import."""
        self.psk_import_requested.emit(self._contact_address)

    def _save_clicked(self) -> None:
        """Run normal trust-level save."""
        if self._trust_selector is None:
            return

        self._close_with_printed_fingerprint_reminder(self.save_requested.emit, self._save_button)

    def _export_to_relay(self) -> None:
        """Export fingerprints to Relay and remind the user to verify the printout."""
        self._prompt_for_printed_fingerprint_verification()
        self.export_requested.emit(self._contact_address)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                 Backend connection: printable fingerprints                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _print_fingerprints(self) -> None:
        """Create a printable fingerprint PDF and open it with OS services."""
        try:
            pdf_path = write_temporary_fingerprint_pdf(self._ordered_fingerprint_entries())
        except (OSError, RuntimeError, ValueError) as error:
            QMessageBox.warning(self, 'Fingerprint PDF export failed', str(error))
            return

        if not QDesktopServices.openUrl(QUrl.fromLocalFile(pdf_path)):
            QMessageBox.information(self,
                                    'Fingerprint PDF created',
                                    f'Fingerprint PDF was written to {pdf_path}')

    def _prompt_for_printed_fingerprint_verification(self) -> None:
        """Enable the printed-fingerprint verification reminder."""
        self.prompt_verification_of_printed_fps = True

    def _close_with_printed_fingerprint_reminder(self,
                                                 close_action : Callable[[], None],
                                                 anchor       : QWidget,
                                                 ) -> None:
        """Confirm printed fingerprints before closing the verification window."""
        if not self.prompt_verification_of_printed_fps:
            close_action()
            return

        self._open_printed_fingerprint_reminder(close_action, anchor)

    def _open_printed_fingerprint_reminder(self,
                                           close_action : Callable[[], None],
                                           anchor       : QWidget,
                                           ) -> None:
        """Open the printed-fingerprint reminder anchored to a footer button."""
        if self._printed_fingerprint_reminder_popover is not None:
            self._printed_fingerprint_reminder_popover.close()

        reminder = PrintedFingerprintReminderPopover(self, self._accent_color)
        self._printed_fingerprint_reminder_popover = reminder
        self._printed_fingerprint_reminder_anchor = anchor
        reminder.forgotten.connect(partial(self._dismiss_printed_fingerprint_reminder, reminder))
        reminder.confirmed.connect(
            partial(self._confirm_printed_fingerprint_reminder, reminder, close_action))
        reminder.finished.connect(partial(self._clear_printed_fingerprint_reminder, reminder))

        self._position_printed_fingerprint_reminder()
        reminder.show()
        reminder.raise_()

    def _dismiss_printed_fingerprint_reminder(self, reminder: PrintedFingerprintReminderPopover) -> None:
        """Close the reminder while keeping printed-fingerprint verification pending."""
        if self._printed_fingerprint_reminder_popover is reminder:
            reminder.close()

    def _confirm_printed_fingerprint_reminder(self,
                                              reminder     : PrintedFingerprintReminderPopover,
                                              close_action : Callable[[], None],
                                              ) -> None:
        """Clear the print reminder and continue the original close action."""
        if self._printed_fingerprint_reminder_popover is reminder:
            self.prompt_verification_of_printed_fps = False
            reminder.close()
            close_action()

    def _clear_printed_fingerprint_reminder(self,
                                            reminder : PrintedFingerprintReminderPopover,
                                            _result  : int = 0,
                                            ) -> None:
        """Release the printed-fingerprint reminder reference."""
        if self._printed_fingerprint_reminder_popover is reminder:
            self._printed_fingerprint_reminder_popover = None
            self._printed_fingerprint_reminder_anchor  = None

    def _position_printed_fingerprint_reminder(self) -> None:
        """Place the printed-fingerprint reminder above its footer-button anchor."""
        reminder = self._printed_fingerprint_reminder_popover
        anchor   = self._printed_fingerprint_reminder_anchor
        if reminder is None or anchor is None:
            return

        width = min(reminder.POPOVER_WIDTH, max(300, self.width() - 44))
        reminder.setFixedWidth(width)
        reminder.adjustSize()

        overlay_height = reminder.height()
        anchor_tip     = anchor.mapTo(self, QPoint(anchor.width() // 2, 0))
        anchor_top     = anchor.mapTo(self, QPoint(0, 0))
        arrow_margin   = reminder.ARROW_MARGIN

        x = anchor_tip.x() - (width - arrow_margin)
        x = max(8, min(x, max(8, self.width() - width - 8)))
        y = max(8, anchor_top.y() - overlay_height)

        reminder.setGeometry(x, y, width, overlay_height)
        reminder.set_arrow_tip_x(anchor_tip.x() - x)

    def _ordered_fingerprint_entries(self) -> list[FingerprintPrintEntry]:
        """Return fingerprint rows ordered for aligned paper comparison."""
        entries = [(self._user_fingerprint_value,    'You',     self._user_address,    self._user_fingerprint_text),
                   (self._contact_fingerprint_value, 'Contact', self._contact_address, self._contact_fingerprint_text)]
        entries.sort(key=itemgetter(0))
        return [FingerprintPrintEntry(role, address, fingerprint) for _value, role, address, fingerprint in entries]

    def _sync_footer_width(self, content_width: int) -> None:
        """Keep footer actions within the same visible width as the body content."""
        body_layout = cast(QVBoxLayout, self._body.layout())

        body_margins    = body_layout.contentsMargins()
        viewport_width  = self._scroll.viewport().width()
        available_width = max(1, viewport_width - body_margins.left() - body_margins.right())
        target_width    = min(max(1, content_width), available_width)

        viewport_left = self._scroll.viewport().mapTo(self, QPoint(0, 0)).x()
        left = (viewport_left
                + body_margins.left()
                + max(0, (available_width - target_width) // 2))

        footer_left  = self._footer.mapTo(self, QPoint(0, 0)).x()
        left_margin  = max(0, left - footer_left)
        target_width = min(target_width, max(1, self._footer.width() - left_margin))
        right_margin = max(0, self._footer.width() - left_margin - target_width)

        self._footer_layout.setContentsMargins(left_margin, 0, right_margin, 0)
        self._footer_layout.activate()

    def _sync_responsive_widths(self) -> None:
        """Constrain body, slider, and footer to one viewport-safe content width."""
        body_layout = cast(QVBoxLayout, self._body.layout())
        margins = body_layout.contentsMargins()
        viewport_width = self._scroll.viewport().width()
        target_width = min(
            self.CONTENT_MAX_WIDTH,
            max(1, viewport_width - margins.left() - margins.right()))

        fingerprint_layout  = self._fingerprints_layout
        fingerprint_columns = self._fingerprint_columns
        if fingerprint_layout is not None and fingerprint_columns is not None:
            two_column_width = 2 * self.MIN_FINGERPRINT_COLUMN_WIDTH + fingerprint_layout.spacing()

            direction = (QBoxLayout.Direction.TopToBottom
                         if target_width < two_column_width
                         else QBoxLayout.Direction.LeftToRight)
            fingerprint_layout.setDirection(direction)
            column_width = (target_width
                            if direction == QBoxLayout.Direction.TopToBottom
                            else (target_width - fingerprint_layout.spacing()) // 2)
            self._fit_fingerprint_fonts(column_width)

        self._content_panel.setFixedWidth(target_width)
        self._content_layout.invalidate()
        content_height = self._content_layout.heightForWidth(target_width)

        if content_height < 0:
            content_height = self._content_layout.sizeHint().height()

        self._content_panel.setFixedHeight(max(1, content_height))
        self._content_layout.activate()
        body_layout.activate()
        self._sync_footer_width(target_width)

    def _fit_fingerprint_fonts(self, column_width: int) -> None:
        """Fit each complete fingerprint row inside its responsive column."""
        available_text_width = max(
            1, column_width - self.FINGERPRINT_BOX_DECORATION_WIDTH)
        for label, text in ((self._user_fingerprint, self._user_fingerprint_text),
                            (self._contact_fingerprint, self._contact_fingerprint_text)):
            # Called only for the paired fingerprint columns built together.
            label = cast(QLabel, label)
            font  = self._mono_font()
            label.setFont(font)
            longest_line_width = max(
                (label.fontMetrics().horizontalAdvance(line) for line in text.splitlines()),
                default=1)
            if longest_line_width > available_text_width:
                current_size = max(self.MIN_FINGERPRINT_FONT_SIZE, font.pointSizeF())
                scaled_size  = current_size * available_text_width / longest_line_width
                font.setPointSizeF(max(self.MIN_FINGERPRINT_FONT_SIZE, scaled_size))
                label.setFont(font)
            label.setFixedHeight(label.fontMetrics().lineSpacing() * 3 + 20)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep transient child popovers sized to the verification popover."""
        super().resizeEvent(event)
        self._sync_responsive_widths()
        QTimer.singleShot(0, self, self._sync_responsive_widths)
        self._position_printed_fingerprint_reminder()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Emit a dialog-like finished signal when the popover closes."""
        if self._printed_fingerprint_reminder_popover is not None:
            self._printed_fingerprint_reminder_popover.close()
            self._printed_fingerprint_reminder_popover = None
            self._printed_fingerprint_reminder_anchor  = None

        super().closeEvent(event)

    def _open_fingerprint_help(self) -> None:
        """Ask the transmitter page to open fingerprint verification help."""
        self.help_requested.emit(TRANSMITTER_HELP_FINGERPRINTS_PAGE)

    def set_accent_color(self, accent_color: str) -> None:
        """Refresh accent-sensitive local controls."""
        self._accent_color = accent_palette(accent_color)[0]
        self._apply_accent_stylesheet()
        configure_round_help_button(self._help_button, 'fingerprintHelpButton', self._accent_color)
        if self._trust_selector is not None:
            self._trust_selector.set_accent_color(self._accent_color)
        if self._printed_fingerprint_reminder_popover is not None:
            self._printed_fingerprint_reminder_popover.set_accent_color(self._accent_color)

    def _mono_font(self) -> QFont:
        """Return the monospace font used for fingerprints."""
        font = QFont('DejaVu Sans Mono')
        font.setStyleHint(QFont.StyleHint.Monospace)
        if self.font().pointSizeF() > 0:
            font.setPointSizeF(self.font().pointSizeF())
        return font

    def _fingerprint_value_label(self, text: str) -> QLabel:
        """Return a selectable fingerprint value box without editor scrolling artifacts."""
        label = QLabel(text)
        label.setObjectName('keyVerificationFingerprint')
        label.setFont(self._mono_font())
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        label.setMinimumWidth(0)
        label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        label.setFixedHeight(label.fontMetrics().lineSpacing() * 3 + 20)
        return label
