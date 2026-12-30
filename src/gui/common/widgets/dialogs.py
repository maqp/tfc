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

from collections.abc import Callable, Sequence
from typing import cast, Literal, Optional as O, TypeVar
from weakref import WeakKeyDictionary

from PySide6.QtCore import QPoint, Qt, QTimer, Signal, SignalInstance
from PySide6.QtWidgets import (
    QAbstractButton,
    QApplication,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from src.common.statics import MAX_PASSWORD_INPUT_LENGTH, ProgramLiterals
from src.gui.common.theme.colors import (
    ACCENT,
    accent_palette,
    AUTHENTICATION_BACKGROUND,
    BG_INPUT_FIELD,
    CARD_INPUT,
    CARD_OUTLINE,
    CONTROL_BACKGROUND,
    CONTROL_BORDER,
    DISABLED_BACKGROUND,
    POPOVER_BACKGROUND,
    TEXT_CAUTION,
    TEXT_DISABLED,
    TEXT_HEADER,
    TEXT_MUTED,
    TEXT_NEW,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import PageHeader
from src.gui.common.widgets.gateway_info import InfoLine, InfoNotice
from src.gui.common.widgets.popover import PopoverBase


_MODELESS_DIALOGS: WeakKeyDictionary[QWidget, list[QWidget]] = WeakKeyDictionary()
DialogWidgetT = TypeVar('DialogWidgetT', bound=QDialog | PopoverBase)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class ChangeMasterPasswordPopover(PopoverBase):
    """Let the user replace the current master password from an anchored form."""
    submitted          = Signal(str, str)
    SUCCESS_DISMISS_MS = 1500
    ARROW_HEIGHT       = 12
    ARROW_WIDTH        = 22
    ARROW_MARGIN       = 42
    BORDER_RADIUS      = 8
    BUBBLE_BACKGROUND  = POPOVER_BACKGROUND
    BUBBLE_BORDER      = CARD_OUTLINE
    DRAW_ARROW_JOIN    = True

    # --------------------------------------------------------------------------

    def __init__(self,
                 parent     : QWidget,
                 *,
                 arrow_edge : Literal['top', 'bottom'] = 'top',
                 ) -> None:
        """Create the change-master-password popover."""
        self._current_password : QLineEdit
        self._new_password     : QLineEdit
        self._confirm_password : QLineEdit
        self._status           : QLabel
        self._actions          : QWidget
        self._success_timer    : QTimer

        self.ARROW_EDGE = arrow_edge
        super().__init__(parent,
                         title       = 'Change Master Password',
                         object_name = 'changeMasterPasswordPopover',
                         arrow_tip_x = 0)
        self.setMinimumWidth(460)
        self._apply_style()

        layout = self._create_content_layout(arrow_edge)

        self._add_title(layout)
        self._add_password_form(layout)
        self._add_status_label(layout)
        self._add_action_buttons(layout)
        self._success_timer = QTimer(self)
        self._success_timer.setSingleShot(True)
        self._success_timer.timeout.connect(self.accept)
        self._current_password.setFocus()

    def _apply_style(self) -> None:
        """Apply the fixed password-form palette."""
        self.setStyleSheet(f'''
            QWidget#changeMasterPasswordPopover,
            QWidget#changeMasterPasswordActions {{
                background: transparent;
            }}
            QWidget#changeMasterPasswordPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#changeMasterPasswordPopover QLabel#pageTitle {{
                color: {TEXT_NORMAL};
                font-size: 22px;
                font-weight: 700;
            }}
            QWidget#changeMasterPasswordPopover QLabel#changeMasterPasswordStatus {{
                color: {TEXT_DISABLED};
            }}
            QWidget#changeMasterPasswordPopover QLineEdit {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {AUTHENTICATION_BACKGROUND};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 34px;
                padding: 4px 10px;
                selection-background-color: {CARD_INPUT};
                selection-color: {WHITE};
            }}
        ''')

    def _create_content_layout(self,
                               arrow_edge : Literal['top', 'bottom'],
                               ) -> QVBoxLayout:
        """Create body margins that reserve space for the arrow above or below."""
        layout        = QVBoxLayout(self)
        top_margin    = self.ARROW_HEIGHT + 20 if arrow_edge == 'top' else 20
        bottom_margin = self.ARROW_HEIGHT + 20 if arrow_edge == 'bottom' else 20
        layout.setContentsMargins(22, top_margin, 22, bottom_margin)
        layout.setSpacing(12)
        return layout

    @staticmethod
    def _add_title(layout: QVBoxLayout) -> None:
        """Add the password form title."""
        title = QLabel('Change Master Password')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

    def _add_password_form(self, layout: QVBoxLayout) -> None:
        """Create the three password fields and their keyboard flow."""
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setFormAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(10)

        self._current_password = QLineEdit()
        self._current_password.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow('Current password', self._current_password)

        self._new_password = QLineEdit()
        self._new_password.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow('New password', self._new_password)

        self._confirm_password = QLineEdit()
        self._confirm_password.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm_password.returnPressed.connect(self._accept_if_valid)
        form.addRow('Confirm password', self._confirm_password)

        self._current_password.returnPressed.connect(self._new_password.setFocus)
        self._new_password.returnPressed.connect(self._confirm_password.setFocus)
        layout.addLayout(form)

    def _add_status_label(self, layout: QVBoxLayout) -> None:
        """Add the initially hidden progress and result message."""
        self._status = QLabel('')
        self._status.setObjectName('changeMasterPasswordStatus')
        self._status.setWordWrap(True)
        self._status.hide()
        layout.addWidget(self._status)

    def _add_action_buttons(self, layout: QVBoxLayout) -> None:
        """Add Cancel and OK controls below the password form."""
        self._actions = QWidget()
        self._actions.setObjectName('changeMasterPasswordActions')
        actions_layout = QHBoxLayout(self._actions)
        actions_layout.setContentsMargins(0, 8, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)

        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(cancel_button)

        ok_button = ActionButton('OK')
        ok_button.clicked.connect(self._accept_if_valid)
        actions_layout.addWidget(ok_button)

        layout.addWidget(self._actions)

    @property
    def current_password(self) -> str:
        """Return entered current password."""
        return self._current_password.text()

    @property
    def new_password(self) -> str:
        """Return entered replacement password."""
        return self._new_password.text()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _accept_if_valid(self) -> None:
        """Reject oversized credentials, then submit matching new passwords."""
        for field in (self._current_password, self._new_password, self._confirm_password):
            if len(field.text()) > MAX_PASSWORD_INPUT_LENGTH:
                self.show_caution(f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
                field.selectAll()
                field.setFocus()
                return

        if self._new_password.text() != self._confirm_password.text():
            self.show_caution('Error: New passwords do not match.')
            self._new_password.selectAll()
            self._new_password.setFocus()
            return

        self._set_form_enabled(False)
        self.submitted.emit(self.current_password, self.new_password)

    def show_caution(self, message: str) -> None:
        """Show a caution-colored validation error without closing."""
        self._show_status(message, TEXT_CAUTION, form_enabled=True)

    def show_success(self) -> None:
        """Show successful completion briefly before accepting the popover."""
        self._show_status('Master password successfully changed.',
                          TEXT_NEW,
                          form_enabled=False)
        self._success_timer.start(self.SUCCESS_DISMISS_MS)

    def show_progress(self, message: str) -> None:
        """Show muted progress while password replacement is running."""
        self._show_status(message, TEXT_MUTED, form_enabled=False)

    def _show_status(self,
                     message      : str,
                     color        : str,
                     *,
                     form_enabled : bool,
                     ) -> None:
        """Show one password-change status and set the form's matching state."""
        self._set_form_enabled(form_enabled)
        self._status.setText(message)
        self._status.setStyleSheet(f'background: transparent; color: {color};')
        self._status.show()
        self.adjustSize()

    def _set_form_enabled(self, enabled: bool) -> None:
        """Enable or disable password submission controls."""
        for field in (self._current_password, self._new_password, self._confirm_password):
            field.setEnabled(enabled)
        self._actions.setEnabled(enabled)


class InfoDialog(PopoverBase):
    """Show program, connection, or packet information beside its menu control."""

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    # --------------------------------------------------------------------------

    def __init__(self,
                 parent : QWidget,
                 title  : str,
                 lines  : Sequence[InfoLine],
                 notice : O[InfoNotice] = None,
                 ) -> None:
        """Create a new information popover."""
        super().__init__(parent,
                         title       = title,
                         object_name = 'infoPopover',
                         arrow_tip_x = 0)
        self.setMinimumWidth(520)
        self._apply_style()

        layout = self._create_content_layout()

        self._add_header(layout, title)
        self._add_information(layout, lines)
        self._add_notice(layout, notice)
        self._add_close_button(layout)

    def _apply_style(self) -> None:
        """Apply the information popover palette."""
        self.setStyleSheet(f'''
            QWidget#infoPopover {{
                background: transparent;
            }}
            QWidget#infoPopoverContent {{
                background: transparent;
            }}
            QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QLabel[role="infoLabel"] {{
                background: transparent;
                color: {TEXT_HEADER};
                font-weight: 700;
            }}
            QLabel[role="infoValue"] {{
                background: transparent;
                color: {TEXT_NORMAL};
                font-weight: 400;
            }}
            QLabel[role="infoNotice"] {{
                background: transparent;
                font-weight: 400;
            }}
        ''')

    def _create_content_layout(self) -> QVBoxLayout:
        """Create the information popover's body layout."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 22, 22, 22)
        layout.setSpacing(14)
        return layout

    @staticmethod
    def _add_header(layout : QVBoxLayout,
                    title  : str,
                    ) -> None:
        """Add the information title."""
        header = PageHeader(title)
        header.setObjectName('infoPopoverContent')
        layout.addWidget(header)

    @staticmethod
    def _add_information(layout : QVBoxLayout,
                         lines  : Sequence[InfoLine],
                         ) -> None:
        """Add the labeled information rows and separators."""
        # Create the two-column surface shared by connection and packet details.
        content = QWidget()
        content.setObjectName('infoPopoverContent')
        panel_layout = QGridLayout(content)
        panel_layout.setContentsMargins(0, 0, 0, 0)
        panel_layout.setHorizontalSpacing(18)
        panel_layout.setVerticalSpacing(10)

        # Add each label/value pair, using an empty pair as a section divider.
        for row_index, line in enumerate(lines):
            if not line.label and not line.value:
                separator = QFrame()
                separator.setFrameShape(QFrame.Shape.NoFrame)
                separator.setFixedHeight(1)
                separator.setStyleSheet(f'background-color: {TEXT_NORMAL};')
                panel_layout.addWidget(separator, row_index, 0, 1, 2)
                continue

            label = QLabel(line.label)
            label.setProperty('role', 'infoLabel')

            value = QLabel(line.value)
            value.setProperty('role', 'infoValue')
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setWordWrap(True)

            panel_layout.addWidget(label, row_index, 0, alignment=Qt.AlignmentFlag.AlignTop)
            panel_layout.addWidget(value, row_index, 1)

        panel_layout.setColumnStretch(1, 1)
        layout.addWidget(content)

    @staticmethod
    def _add_notice(layout : QVBoxLayout,
                    notice : O[InfoNotice],
                    ) -> None:
        """Add an optional security notice below the information rows."""
        if notice is None:
            return

        notice_label = QLabel(notice.text)
        notice_label.setProperty('role', 'infoNotice')
        notice_label.setStyleSheet(f'background: transparent; color: {notice.color};')
        notice_label.setWordWrap(True)
        notice_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        layout.addWidget(notice_label)

    def _add_close_button(self, layout: QVBoxLayout) -> None:
        """Add the button that closes the information popover."""
        close_button = QPushButton('Close')
        close_button.setProperty('role', 'infoPopoverClose')
        close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        close_button.clicked.connect(self.close)
        layout.addWidget(close_button, alignment=Qt.AlignmentFlag.AlignHCenter)


class AboutPopover(PopoverBase):
    """Show application information and optionally copy project links for Relay users."""

    COPY_FEEDBACK_MS     = 1400
    COPY_FEEDBACK_GAP    = 6
    COPY_FEEDBACK_MARGIN = 8

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 36
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    STANDARD_SPACING       = 14
    IDENTITY_SPACING       = 4
    SECURITY_NOTICE_MARGIN = 10

    # --------------------------------------------------------------------------

    def __init__(self,
                 parent       : QWidget,
                 accent_color : str           = ACCENT,
                 notice       : O[InfoNotice] = None,
                 *,
                 copy_links   : bool          = False,
                 ) -> None:
        """Create the About popover."""
        self._copy_feedback       : QLabel
        self._copy_feedback_timer : QTimer

        super().__init__(parent,
                         title       = 'About Tinfoil Chat',
                         object_name = 'aboutPopover')
        self._accent_color = accent_color
        self._copy_links   = copy_links

        self.setMinimumWidth(500)
        self._apply_style()

        layout = self._create_content_layout()

        self._add_title_row(layout)
        self._add_version_information(layout)
        self._add_project_links(layout)
        self._add_security_notice(layout, notice)
        self._create_copy_feedback()

    def _create_content_layout(self) -> QVBoxLayout:
        """Create the About popover's body layout."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, self.ARROW_HEIGHT + 22, 22, 22)
        layout.setSpacing(0)
        return layout

    def _add_title_row(self, layout: QVBoxLayout) -> None:
        """Add the application title and close button."""
        title = QLabel('Tinfoil Chat')
        title.setObjectName('pageTitle')
        title.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

        close_button = QPushButton('Close')
        close_button.setProperty('role', 'aboutPopoverClose')
        close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        close_button.clicked.connect(self.close)

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(10)
        title_row.addWidget(title, alignment=Qt.AlignmentFlag.AlignVCenter)
        title_row.addStretch(1)
        title_row.addWidget(close_button, alignment=Qt.AlignmentFlag.AlignVCenter)
        layout.addLayout(title_row)
        layout.addSpacing(self.IDENTITY_SPACING)

    def _add_version_information(self, layout: QVBoxLayout) -> None:
        """Add the application version and copyright."""
        version = QLabel(f'Version {ProgramLiterals.VERSION}')
        version.setObjectName('pageSubtitle')
        version.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        layout.addWidget(version)
        layout.addSpacing(self.IDENTITY_SPACING)

        copyright_label = QLabel('Copyright © Markus Ottela 2013-2027')
        copyright_label.setObjectName('pageSubtitle')
        copyright_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        layout.addWidget(copyright_label)
        layout.addSpacing(self.STANDARD_SPACING)

    def _add_project_links(self, layout: QVBoxLayout) -> None:
        """Add selectable links or Relay clipboard buttons."""
        form_content = QWidget()
        form_content.setObjectName('aboutPopoverContent')
        form_content.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        form = QFormLayout(form_content)
        form.setContentsMargins(0, 0, 0, 0)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setHorizontalSpacing(self.STANDARD_SPACING)
        form.setVerticalSpacing(self.STANDARD_SPACING)
        form.addRow('Website', self._link_widget('https://github.com/maqp/tfc/', form_content))
        wiki_link = self._link_widget('https://github.com/maqp/tfc/wiki', form_content)
        form.addRow('Wiki page', wiki_link)
        if not self._copy_links:
            form_content.setFixedHeight(form.sizeHint().height())
        layout.addWidget(form_content)

    def _add_security_notice(self,
                             layout : QVBoxLayout,
                             notice : O[InfoNotice],
                             ) -> None:
        """Add an optional endpoint-security notice below the project links."""
        if notice is None:
            return

        layout.addSpacing(self.SECURITY_NOTICE_MARGIN)
        notice_label = QLabel(notice.text)
        notice_label.setProperty('role', 'aboutSecurityNotice')
        notice_label.setStyleSheet(f'background: transparent; color: {notice.color};')
        notice_label.setWordWrap(True)

        # Size the wrapped notice to the popover's final content width.
        margins      = layout.contentsMargins()
        notice_width = self.minimumWidth() - margins.left() - margins.right()
        notice_label.setFixedWidth(notice_width)
        notice_label.ensurePolished()
        notice_label.setFixedHeight(max(notice_label.fontMetrics().lineSpacing(),
                                        notice_label.heightForWidth(notice_width)))
        notice_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        layout.addWidget(notice_label)

    def _create_copy_feedback(self) -> None:
        """Create the transient confirmation shown after copying a Relay link."""
        self._copy_feedback = QLabel('Copied to clipboard', self)
        self._copy_feedback.setProperty('role', 'aboutCopyFeedback')
        self._copy_feedback.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._copy_feedback.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._copy_feedback.hide()

        self._copy_feedback_timer = QTimer(self)
        self._copy_feedback_timer.setSingleShot(True)
        self._copy_feedback_timer.setInterval(self.COPY_FEEDBACK_MS)
        self._copy_feedback_timer.timeout.connect(self._copy_feedback.hide)

    def set_accent_color(self, accent_color: str) -> None:
        """Apply the active accent color to the popover buttons."""
        self._accent_color = accent_color
        self._apply_style()

    def _apply_style(self) -> None:
        """Apply accent-aware popover styling."""
        accent, accent_highlight, _accent_muted = accent_palette(self._accent_color)
        self.setStyleSheet(f'''
            QWidget#aboutPopover,
            QWidget#aboutPopoverContent {{
                background: transparent;
            }}
            QWidget#aboutPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#aboutPopover QLabel#pageTitle {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#aboutPopover QLabel#pageSubtitle {{
                background: transparent;
                color: {TEXT_DISABLED};
            }}
            QWidget#aboutPopover QPushButton[role="aboutCopyLink"] {{
                background: {AUTHENTICATION_BACKGROUND};
                border: 0;
                border-radius: 5px;
                color: {WHITE};
                padding: 5px 9px;
                text-align: left;
            }}
            QWidget#aboutPopover QPushButton[role="aboutCopyLink"]:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QWidget#aboutPopover QPushButton[role="aboutCopyLink"]:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
            QWidget#aboutPopover QLabel[role="aboutCopyFeedback"] {{
                background: {CONTROL_BACKGROUND};
                border: 1px solid {CONTROL_BORDER};
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                padding: 7px 12px;
            }}
            QWidget#aboutPopover QPushButton[role="aboutPopoverClose"] {{
                background: {DISABLED_BACKGROUND};
                border: 0;
                border-radius: 6px;
                color: {WHITE};
                font-weight: 600;
                min-height: 34px;
                padding: 4px 14px;
            }}
            QWidget#aboutPopover QPushButton[role="aboutPopoverClose"]:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QWidget#aboutPopover QPushButton[role="aboutPopoverClose"]:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
        ''')

    def _link_widget(self, text: str, parent: QWidget) -> QWidget:
        """Return a selectable URL or a Relay clipboard button."""
        if not self._copy_links:
            return self._link_label(text)

        button = QPushButton(text, parent)
        button.setProperty('role', 'aboutCopyLink')
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setAccessibleName(f'Copy {text} to clipboard')
        button.clicked.connect(
            lambda _checked=False, url=text, anchor=button: self._copy_link(url, anchor))
        return button

    def _copy_link(self, text: str, anchor: QWidget) -> None:
        """Copy an About URL and briefly show an in-popover confirmation."""
        # Copy the selected project link and measure the confirmation label.
        QApplication.clipboard().setText(text)
        self._copy_feedback.adjustSize()

        # Place the confirmation above its link while keeping it inside the popover.
        anchor_top_left = anchor.mapTo(self, QPoint(0, 0))
        x = anchor_top_left.x() + (anchor.width() - self._copy_feedback.width()) // 2
        y = anchor_top_left.y() - self._copy_feedback.height() - self.COPY_FEEDBACK_GAP
        x = max(self.COPY_FEEDBACK_MARGIN,
                min(x, self.width() - self._copy_feedback.width() - self.COPY_FEEDBACK_MARGIN))
        y = max(self.ARROW_HEIGHT + self.COPY_FEEDBACK_MARGIN, y)

        # Show the confirmation until its timer expires.
        self._copy_feedback.move(x, y)
        self._copy_feedback.show()
        self._copy_feedback.raise_()
        self._copy_feedback_timer.start()

    @staticmethod
    def _link_label(text: str) -> QLabel:
        """Return a selectable label for an About URL."""
        label = QLabel(text)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return label


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    GUI interaction / state transitions                    │
# └───────────────────────────────────────────────────────────────────────────┘

def show_modeless_dialog(owner    : QWidget,
                         dialog   : DialogWidgetT,
                         *,
                         activate : bool = True,
                         ) -> DialogWidgetT:
    """Show a dialog without blocking input to the parent window."""
    # Only QDialog has modal behavior; PopoverBase is already a modeless QWidget.
    if isinstance(dialog, QDialog):
        dialog.setModal(False)
    dialog.setWindowModality(Qt.WindowModality.NonModal)
    if not activate:
        dialog.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)

    # Keep a strong reference until the dialog emits its dialog-like finished signal.
    open_dialogs = _MODELESS_DIALOGS.setdefault(owner, [])
    open_dialogs.append(dialog)

    def forget_dialog(_result: int, tracked_dialog: QWidget = dialog) -> None:
        """Stop tracking the dialog after it closes."""
        _forget_modeless_dialog(owner, tracked_dialog)

    finished_attribute: object = dialog.finished
    finished = cast(SignalInstance, finished_attribute)
    finished.connect(forget_dialog)

    # Show above the owner and optionally give the dialog keyboard focus.
    dialog.show()
    dialog.raise_()
    if activate:
        dialog.activateWindow()
    return dialog


def close_modeless_dialogs(owner: QWidget) -> None:
    """Close every modeless dialog currently tracked for an owner."""
    for dialog in list(_MODELESS_DIALOGS.get(owner, [])):
        dialog.close()


def _forget_modeless_dialog(owner  : QWidget,
                            dialog : QWidget,
                            ) -> None:
    """Release a modeless dialog after it closes."""
    open_dialogs = _MODELESS_DIALOGS.get(owner)
    if open_dialogs is None or dialog not in open_dialogs:
        return

    open_dialogs.remove(dialog)
    if not open_dialogs:
        del _MODELESS_DIALOGS[owner]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def show_modeless_question(owner    : QWidget,
                           title    : str,
                           text     : str,
                           accepted : Callable[[],   None],
                           rejected : O[Callable[[], None]] = None,
                           ) -> QMessageBox:
    """Show a non-modal yes/no question and run the selected action."""
    box = QMessageBox(owner)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Icon.Question)
    box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    box.setDefaultButton(QMessageBox.StandardButton.No)

    yes_button = box.button(QMessageBox.StandardButton.Yes)
    handled    = False

    def handle_button(button: QAbstractButton) -> None:
        """Run the selected question-dialog action once."""
        nonlocal handled
        handled = True
        if button is yes_button:
            accepted()
        elif rejected is not None:
            rejected()

    def handle_finished(_result: int) -> None:
        """Treat closing without a button selection as a rejected answer."""
        if not handled and rejected is not None:
            rejected()

    box.buttonClicked.connect(handle_button)
    box.finished.connect(handle_finished)
    return show_modeless_dialog(owner, box)
