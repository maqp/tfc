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

from dataclasses import dataclass
from functools import partial
from typing import cast, Optional as O

from PySide6.QtCore import QEvent, QObject, QPoint, QProcess, QSignalBlocker, Qt
from PySide6.QtGui import QMouseEvent, QResizeEvent
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QSlider,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from src.backend.transmitter.key_exchanges.pre_shared_key import PSKContactAddDisplay
from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import ACCENT, ACCENT_MUTED, BG_INPUT_FIELD, contrast_color, CONTROL_BACKGROUND, TEXT_CAUTION, TEXT_MUTED, TEXT_NEW
from src.gui.common.theme.fonts import atkinson_mono_font
from src.gui.common.theme.qss import status_label_qss
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.confirmation import ConfirmationCodeInput
from src.gui.common.widgets.resend_countdown import ResendCountdown
from src.gui.common.widgets.dialogs import show_modeless_dialog
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_delivery import PSKContactKeyDelivery
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_printing import write_temporary_psk_pdf


PSK_OPERATION_ERRORS = (OSError, RuntimeError, SoftError, ValidationError, ValueError)
PSK_PRINT_ERRORS     = (OSError, RuntimeError)


@dataclass(frozen=True, slots=True)
class PSKExportSelection:
    """Validated export method and optional removable-media directory."""
    printable : bool
    directory : O[str]


class PSKPasswordPopover(PopoverBase):
    """Popover that shows the PSK password."""
    ARROW_HEIGHT                = 12
    ARROW_WIDTH                 = 22
    ARROW_MARGIN                = 42
    BUBBLE_BACKGROUND           = CONTROL_BACKGROUND
    HORIZONTAL_CONTENT_MARGIN   = 32
    PASSWORD_HORIZONTAL_PADDING = 20
    PASSWORD_END_BUFFER         = 4

    def __init__(self, parent: QWidget, password: str) -> None:
        """Create a password display popover."""
        super().__init__(parent, object_name='pskPasswordPopover')
        self._password_color = contrast_color(0, BG_INPUT_FIELD)

        self._password_field  : QLineEdit
        self._contrast_slider : QSlider

        self._create_content(password, parent.width())
        self._apply_style()

    def _create_content(self, password: str, parent_width: int) -> None:
        """Create the passphrase field and its contrast control."""
        # Reserve the arrow area around one transparent password surface.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, self.ARROW_HEIGHT + 16, 16, 16)
        layout.setSpacing(8)

        # Keep the passphrase and its visibility control in one visual group.
        content = QWidget()
        content.setObjectName('pskPasswordPopoverContent')
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(8)

        # Show the complete generated passphrase without allowing edits.
        self._password_field = QLineEdit(password)
        self._password_field.setObjectName('pskPasswordValue')
        self._password_field.setReadOnly(True)
        self._password_field.setFont(atkinson_mono_font(12))
        self._password_field.setCursorPosition(0)
        content_layout.addWidget(self._password_field)

        # Let the user reveal the passphrase gradually for shoulder-surfing control.
        self._contrast_slider = QSlider(Qt.Orientation.Horizontal)
        self._contrast_slider.setProperty('role', 'trustLevel')
        self._contrast_slider.setFixedHeight(24)
        self._contrast_slider.setRange(0, 100)
        self._contrast_slider.setValue(0)
        self._contrast_slider.valueChanged.connect(self._contrast_changed)
        content_layout.addWidget(self._contrast_slider)

        layout.addWidget(content)

        # Begin at the width of the embedded setup pane; positioning may expand it later.
        self.setFixedWidth(max(1, parent_width))

    def set_display_width(self, width: int) -> None:
        """Set the available width for the password display."""
        self.setFixedWidth(max(1, width))
        self.set_arrow_tip_x(self._arrow_tip_x)

    def preferred_display_width(self) -> int:
        """Return the width needed to show the complete passphrase."""
        text_width = self._password_field.fontMetrics().horizontalAdvance(self._password_field.text())
        return (text_width
                + self.HORIZONTAL_CONTENT_MARGIN
                + self.PASSWORD_HORIZONTAL_PADDING
                + self.PASSWORD_END_BUFFER)

    def _contrast_changed(self, value: int) -> None:
        """Adjust visible and selected password contrast."""
        self._password_color = contrast_color(value, BG_INPUT_FIELD)
        self._apply_style()

    def _apply_style(self) -> None:
        """Apply popover and password field colors."""
        selection_color = contrast_color(self._contrast_slider.value(), ACCENT_MUTED)
        self.setStyleSheet(f'''
            QWidget#pskPasswordPopover,
            QWidget#pskPasswordPopoverContent {{
                background: transparent;
            }}
            QLineEdit#pskPasswordValue {{
                background: {BG_INPUT_FIELD};
                border: 0;
                border-radius: 6px;
                color: {self._password_color};
                min-height: 36px;
                padding: 4px 10px;
                selection-background-color: {ACCENT_MUTED};
                selection-color: {selection_color};
            }}
        ''')


class PSKKeyExchangeDialog(QDialog):
    """PSK contact creation workflow."""
    ACTION_BUTTON_WIDTH = 92
    MAX_WIDGET_HEIGHT   = 16777215

    def __init__(self,
                 parent  : QWidget,
                 backend : TransmitterBackend,
                 address : str,
                 nick    : str,
                 ) -> None:
        """Create the PSK key-exchange dialog."""
        super().__init__(parent)
        self._contact_key_delivery: PSKContactKeyDelivery = PSKContactKeyDelivery(backend)

        self._address: str = address
        self._nick   : str = nick

        self._psk_display      : O[PSKContactAddDisplay] = None
        self._password_popover : O[PSKPasswordPopover]   = None

        self._workflow_closed        : bool = False
        self._setup_controls_enabled : bool = True
        self._destination_writable   : bool = False
        self._destination_error      : str  = ''

        self._view_stack                 : QStackedWidget
        self._password                   : QLineEdit
        self._generate_password_button   : ActionButton
        self._password_confirm           : QLineEdit
        self._show_password_button       : ActionButton
        self._file_export_radio          : QRadioButton
        self._print_export_radio         : QRadioButton
        self._directory                  : QLineEdit
        self._browse_button              : ActionButton
        self._destination_label          : QLabel
        self._setup_status               : QLabel
        self._generate_psk_button        : ActionButton
        self._confirmation_view          : QWidget
        self._psk_file_label             : QLabel
        self._receiver_confirmation_code : ConfirmationCodeInput
        self._delivery_status            : QLabel
        self._receiver_status            : QLabel
        self._receiver_widgets           : tuple[QWidget, ...]

        self._receiver_delivery_countdown: ResendCountdown

        self._configure_dialog()
        self._create_content()
        self.finished.connect(self._receiver_delivery_countdown.stop)
        self._initialize_form_state()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _configure_dialog(self) -> None:
        """Configure the embedded PSK workflow window."""
        self.setWindowTitle(f'PSK - {self._nick}')
        self.setModal(False)
        self.resize(720, 240)

    def _create_content(self) -> None:
        """Create the setup and Receiver-confirmation pages."""
        # Host both PSK stages inside the embedded workflow margins.
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        # Keep setup and confirmation alive while showing only the active stage.
        self._view_stack = QStackedWidget()
        self._view_stack.addWidget(self._create_setup_view())

        self._confirmation_view = self._create_confirmation_view()
        self._view_stack.addWidget(self._confirmation_view)

        layout.addWidget(self._view_stack)

    def _create_setup_view(self) -> QWidget:
        """Create the password and export-destination page."""
        # Give the setup form and its final action a shared vertical rhythm.
        setup_view   = QWidget()
        setup_layout = QVBoxLayout(setup_view)
        setup_layout.setContentsMargins(0, 0, 0, 0)
        setup_layout.setSpacing(12)

        # Keep field alignment separate from the status and generation action row.
        setup_layout.addLayout(self._create_setup_form())
        setup_layout.addWidget(self._create_setup_actions())

        return setup_view

    def _create_setup_form(self) -> QGridLayout:
        """Create the aligned password and export controls."""
        form = QGridLayout()
        form.setContentsMargins(0, 0, 0, 0)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(8)
        form.setColumnStretch(1, 1)

        self._add_password_rows(form)
        self._add_export_method_row(form)
        self._add_destination_row(form)

        return form

    def _add_password_rows(self, form: QGridLayout) -> None:
        """Add matching PSK passphrase fields and their actions."""
        # Collect the password or generate a strong passphrase through the backend.
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText('PSK password')
        self._password.textChanged.connect(self._password_text_changed)

        self._generate_password_button = ActionButton('Generate')
        self._generate_password_button.setFixedWidth(self.ACTION_BUTTON_WIDTH)
        self._generate_password_button.clicked.connect(self._generate_password)
        self._add_setup_form_row(form, 0, 'Password', self._password, self._generate_password_button)

        # Require a matching confirmation before enabling either export method.
        self._password_confirm = QLineEdit()
        self._password_confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._password_confirm.setPlaceholderText('Confirm PSK password')
        self._password_confirm.textChanged.connect(self._password_text_changed)

        self._show_password_button = ActionButton('Show')
        self._show_password_button.setFixedWidth(self.ACTION_BUTTON_WIDTH)
        self._show_password_button.clicked.connect(self._show_password_popover)
        self._add_setup_form_row(form, 1, 'Confirm', self._password_confirm, self._show_password_button)

    def _add_export_method_row(self, form: QGridLayout) -> None:
        """Add printable-PDF and removable-media export choices."""
        # Present both physical delivery formats as one exclusive choice row.
        export_method = QWidget()
        export_method.setObjectName('pskExportMethodRow')
        export_method_layout = QHBoxLayout(export_method)
        export_method_layout.setContentsMargins(0, 0, 0, 0)
        export_method_layout.setSpacing(14)

        # Default to printable export, which needs no removable-media directory.
        self._print_export_radio = QRadioButton('Printable PDF')
        self._print_export_radio.setChecked(True)
        self._print_export_radio.toggled.connect(self._export_method_toggled)
        export_method_layout.addWidget(self._print_export_radio)

        self._file_export_radio = QRadioButton('Removable media')
        self._file_export_radio.toggled.connect(self._export_method_toggled)
        export_method_layout.addWidget(self._file_export_radio)
        export_method_layout.addStretch(1)

        self._add_setup_form_row(form, 2, 'Export', export_method)

    def _add_destination_row(self, form: QGridLayout) -> None:
        """Add removable-media destination selection controls."""
        # Display the selected path without accepting manually typed destinations.
        self._directory = QLineEdit()
        self._directory.setReadOnly(True)
        self._directory.setPlaceholderText('Select removable media directory for the PSK')
        self._directory.textChanged.connect(self._destination_text_changed)

        # Open the modeless directory picker from the aligned action column.
        self._browse_button = ActionButton('Browse')
        self._browse_button.setFixedWidth(self.ACTION_BUTTON_WIDTH)
        self._browse_button.clicked.connect(self._browse_directory)
        self._destination_label = self._add_setup_form_row(form, 3, 'Destination',
                                                           self._directory, self._browse_button)

    def _create_setup_actions(self) -> QWidget:
        """Create setup status and PSK generation controls."""
        # Keep validation feedback beside the action it enables.
        setup_buttons = QWidget()
        setup_layout  = QHBoxLayout(setup_buttons)
        setup_layout.setContentsMargins(0, 0, 0, 0)

        # Reserve a flexible row for password and destination feedback.
        self._setup_status = QLabel('')
        self._setup_status.setTextFormat(Qt.TextFormat.PlainText)
        self._setup_status.setObjectName('mutedLabel')
        self._setup_status.setWordWrap(True)
        self._setup_status.setVisible(False)
        setup_layout.addWidget(self._setup_status, stretch=1)

        # Start generation only after the current setup state is valid.
        self._generate_psk_button = ActionButton('Generate PSK')
        self._generate_psk_button.clicked.connect(self._generate_psk)
        setup_layout.addWidget(self._generate_psk_button)

        return setup_buttons

    def _create_confirmation_view(self) -> QWidget:
        """Create the export result and Receiver confirmation page."""
        # Give the delivery step enough height for stable status rows.
        confirmation_view = QWidget()
        confirmation_view.setMinimumHeight(360)
        confirmation_layout = QVBoxLayout(confirmation_view)
        confirmation_layout.setContentsMargins(0, 8, 0, 0)
        confirmation_layout.setSpacing(8)

        # Show where the generated PSK was delivered before requesting confirmation.
        delivery_title = QLabel('Contact Key Delivery')
        delivery_title.setObjectName('pageTitle')
        delivery_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_layout.addWidget(delivery_title)

        self._psk_file_label = QLabel('Wrote PSK file')
        self._psk_file_label.setTextFormat(Qt.TextFormat.PlainText)
        self._psk_file_label.setObjectName('mutedLabel')
        self._psk_file_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._psk_file_label.setWordWrap(True)
        self._psk_file_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        confirmation_layout.addWidget(self._psk_file_label)

        # Collect the code that binds Receiver acceptance to this contact keyset.
        confirmation_label = QLabel('Confirmation code (from Receiver)')
        confirmation_label.setObjectName('pageSubtitle')
        confirmation_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        confirmation_layout.addWidget(confirmation_label)

        self._receiver_confirmation_code = ConfirmationCodeInput()
        self._receiver_confirmation_code.completed.connect(self._receiver_confirmation_code_completed)
        confirmation_layout.addWidget(self._receiver_confirmation_code, alignment=Qt.AlignmentFlag.AlignHCenter)

        confirmation_layout.addStretch(2)

        # Allow retransmission without regenerating or replacing the exported PSK.
        self._receiver_delivery_countdown = ResendCountdown(self, ACCENT)
        self._receiver_delivery_countdown.resend_requested.connect(self._resend_contact_data)
        confirmation_layout.addWidget(self._receiver_delivery_countdown)

        # Keep delivery and confirmation feedback in separate stable rows.
        self._delivery_status = QLabel('')
        self._delivery_status.setTextFormat(Qt.TextFormat.PlainText)
        self._delivery_status.setObjectName('mutedLabel')
        self._delivery_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._delivery_status.setWordWrap(True)
        self._delivery_status.setMinimumHeight(self._delivery_status.fontMetrics().lineSpacing())
        confirmation_layout.addWidget(self._delivery_status)

        self._receiver_status = QLabel('Waiting for Receiver confirmation code.')
        self._receiver_status.setTextFormat(Qt.TextFormat.PlainText)
        self._receiver_status.setObjectName('mutedLabel')
        self._receiver_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._receiver_status.setWordWrap(True)
        self._receiver_status.setMinimumHeight(self._receiver_status.fontMetrics().lineSpacing())
        confirmation_layout.addWidget(self._receiver_status)

        confirmation_layout.addStretch(1)

        return confirmation_view

    def _initialize_form_state(self) -> None:
        """Apply the initial setup and Receiver-control state."""
        self._receiver_widgets = (self._receiver_confirmation_code, self._receiver_delivery_countdown)
        self._set_receiver_enabled(False)
        self._sync_export_method()
        self._refresh_password_state()
        self._sync_current_view_height()

    @staticmethod
    def _add_setup_form_row(form          : QGridLayout,
                            row           : int,
                            label_text    : str,
                            field         : QWidget,
                            action_button : O[QPushButton] = None,
                            ) -> QLabel:
        """Add one PSK setup row with aligned field and action columns."""
        # Place the description and primary field in the shared form columns.
        label = QLabel(label_text)
        label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        form.addWidget(label, row, 0)
        form.addWidget(field, row, 1)

        # Preserve action-column width even when this row has no button.
        if action_button is None:
            spacer = QWidget()
            spacer.setFixedWidth(92)
            form.addWidget(spacer, row, 2)
            return label

        form.addWidget(action_button, row, 2)

        return label

    def _set_setup_status(self, text: str, color: str = TEXT_MUTED) -> None:
        """Show setup status text only when there is an actionable message."""
        self._setup_status.setStyleSheet(status_label_qss(color))
        self._setup_status.setText(text)
        self._setup_status.setVisible(bool(text))
        self._sync_current_view_height()

    def _sync_current_view_height(self) -> None:
        """Keep the embedded PSK view as short as the active step allows."""
        # Remove the previous page's cap before measuring the newly active page.
        self.setMaximumHeight(self.MAX_WIDGET_HEIGHT)
        self._view_stack.setMaximumHeight(self.MAX_WIDGET_HEIGHT)

        # Cap the stack and dialog to the active page's complete preferred height.
        current_view = self._view_stack.currentWidget()
        if current_view is None:
            return

        current_view_height = max(current_view.sizeHint().height(), current_view.minimumHeight())
        self._view_stack.setMaximumHeight(current_view_height)
        self.setMaximumHeight(self.sizeHint().height())

        self.updateGeometry()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _passwords_match(self) -> bool:
        """Return True when both PSK password fields are non-empty and equal."""
        return bool(self._password.text()) and self._password.text() == self._password_confirm.text()

    def _password_text_changed(self, _text: str) -> None:
        """Refresh passphrase-dependent controls after either field changes."""
        self._refresh_password_state()

    def _refresh_password_state(self) -> None:
        """Refresh password-match status and dependent controls."""
        self._close_password_popover()
        passwords_match  = self._passwords_match()
        both_entered     = bool(self._password.text()) and bool(self._password_confirm.text())
        can_generate_psk = passwords_match and (self._print_export_selected() or self._destination_writable)

        self._show_password_button.setEnabled(self._setup_controls_enabled and passwords_match)
        self._generate_psk_button .setEnabled(self._setup_controls_enabled and can_generate_psk)

        if both_entered and not passwords_match:
            self._set_setup_status('Passwords do not match', TEXT_CAUTION)
        elif passwords_match and self._destination_error:
            self._set_setup_status(self._destination_error, TEXT_CAUTION)
        elif passwords_match and self._print_export_selected():
            self._set_setup_status('Passwords match - printable PDF selected', TEXT_NEW)
        elif passwords_match:
            self._set_setup_status('Passwords match', TEXT_NEW)
        else:
            self._set_setup_status('')

    def _show_password_popover(self) -> None:
        """Show a popover containing the matching PSK password."""
        # Treat the Show button as a toggle while the passphrase is visible.
        if self._password_popover is not None:
            self._close_password_popover()
            return

        # Never expose a passphrase until both fields confirm the same value.
        if not self._passwords_match():
            return

        # Parent the popover to the window so it may expand left of the setup pane.
        popover_owner = self.window()
        popover       = PSKPasswordPopover(popover_owner, self._password.text())

        self._password_popover = popover
        self.destroyed.connect(popover.close)
        self._position_password_popover()

        # Observe application clicks while the modeless password popover is open.
        application = cast(QApplication, QApplication.instance())
        application.installEventFilter(self)

    def _position_password_popover(self) -> None:
        """Show the full passphrase, expanding left from the PSK setup pane."""
        if self._password_popover is None:
            return

        # Fit the complete passphrase within the owner window when possible.
        popover = self._password_popover
        owner = cast(QWidget, popover.parentWidget())
        display_width = min(owner.width(), max(self.width(), popover.preferred_display_width()))
        popover.set_display_width(display_width)
        popover.adjustSize()

        # Align the arrow with Show while keeping the popover on the setup pane's right edge.
        button_tip = owner.mapFromGlobal(self._show_password_button.mapToGlobal(QPoint(self._show_password_button.width() // 2,
                                                                                       self._show_password_button.height())))
        setup_right = owner.mapFromGlobal(self.mapToGlobal(QPoint(self.width(), 0))).x()
        x = max(0, min(setup_right - display_width, owner.width() - display_width))

        # Reveal the positioned popover above the embedded workflow.
        popover.set_arrow_tip_x(button_tip.x() - x)
        popover.move(x, button_tip.y() + 2)
        popover.show()
        popover.raise_()

    def _close_password_popover(self) -> None:
        """Close the password popover if it is open."""
        if self._password_popover is None:
            return

        application = cast(QApplication, QApplication.instance())
        application.removeEventFilter(self)
        self._password_popover.close()
        self._password_popover.deleteLater()
        self._password_popover = None

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Close the password popover when clicking outside it and the Show button."""
        # Leave unrelated application events to the normal Qt dispatch chain.
        popover = self._password_popover
        if event.type() != QEvent.Type.MouseButtonPress or popover is None:
            return super().eventFilter(watched, event)

        # Keep the popover open for clicks on Show or anywhere inside the popover.
        if self._password_controls_received_click(watched, popover):
            return False

        event = cast(QMouseEvent, event)

        # Account for events reported through a non-widget object but located inside the popover.
        global_pos  = event.globalPosition().toPoint()
        popover_pos = popover.mapFromGlobal(global_pos)
        if popover.rect().contains(popover_pos):
            return False

        self._close_password_popover()
        return False

    def _password_controls_received_click(self,
                                          watched : QObject,
                                          popover : PSKPasswordPopover,
                                          ) -> bool:
        """Return whether the clicked widget belongs to Show or the password popover."""
        if not isinstance(watched, QWidget):
            return False

        watched_widget: QWidget = watched
        show_button_clicked     = (watched_widget is self._show_password_button
                                   or self._show_password_button.isAncestorOf(watched_widget))
        popover_clicked = watched_widget is popover or popover.isAncestorOf(watched_widget)

        return show_button_clicked or popover_clicked

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the password popover aligned when the PSK setup area changes size."""
        super().resizeEvent(event)
        self._position_password_popover()

    @property
    def contact_address(self) -> str:
        """Return the contact address for selection after success."""
        if self._psk_display is not None:
            return self._psk_display.contact_address
        return self._address

    def _browse_directory(self) -> None:
        """Select PSK destination directory."""
        dialog = QFileDialog(self, 'Select removable media')
        dialog.setFileMode(QFileDialog.FileMode.Directory)
        dialog.setOption(QFileDialog.Option.ShowDirsOnly, True)
        dialog.setOption(QFileDialog.Option.DontUseNativeDialog, True)
        dialog.accepted.connect(partial(self._set_selected_directory, dialog))
        show_modeless_dialog(self, dialog)

    def _set_selected_directory(self, dialog: QFileDialog) -> None:
        """Apply selected PSK destination directory."""
        selected_files = dialog.selectedFiles()
        if selected_files:
            self._directory.setText(selected_files[0])

    def _export_method_toggled(self, _checked: bool) -> None:
        """Switch between removable-media PSK file export and printable PSK PDF export."""
        self._sync_export_method()
        self._refresh_password_state()

    def _sync_export_method(self) -> None:
        """Show destination controls only when removable-media export is selected."""
        # Keep removable-media controls out of the printable-PDF setup.
        file_export = not self._print_export_selected()
        self._destination_label.setVisible(file_export)
        self._directory.setVisible(file_export)
        self._browse_button.setVisible(file_export)

        # Recheck a file destination, or mark printable export ready without one.
        if file_export:
            self._verify_selected_directory()
        else:
            self._destination_writable = True
            self._destination_error    = ''

    def _print_export_selected(self) -> bool:
        """Return True when printable PDF export is selected."""
        return self._print_export_radio.isChecked()

    def _destination_text_changed(self, _text: str) -> None:
        """Test selected PSK destination writability and refresh setup controls."""
        if self._print_export_selected():
            return

        self._verify_selected_directory()
        self._refresh_password_state()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _verify_selected_directory(self) -> None:
        """Update cached write-access status for the selected PSK destination."""
        # Missing or stale destination state must not enable PSK generation.
        self._destination_writable = False
        self._destination_error    = ''

        directory_path = self._directory.text().strip()
        if not directory_path:
            return

        # Ask the backend to probe the external filesystem boundary.
        try:
            status = self._contact_key_delivery.check_export_directory(directory_path)
        except PSK_OPERATION_ERRORS as error:
            self._destination_error = str(error)
            return

        self._destination_writable = status.writable
        self._destination_error    = status.error

    def _generate_password(self) -> None:
        """Request and display a strong PSK password from the backend."""
        try:
            password = self._contact_key_delivery.generate_password()
        except PSK_OPERATION_ERRORS as error:
            self._set_setup_status(str(error), TEXT_CAUTION)
            return
        self._password.setText(password.password)
        self._password_confirm.setText(password.password)
        self._set_setup_status(f'Generated {password.bit_strength}-bit PSK password.', TEXT_NEW)

    def _generate_psk(self) -> None:
        """Generate and export PSK material before sending it to Receiver."""
        if self._workflow_closed:
            return

        # Validate the physical export path before generating fresh key material.
        export_selection = self._validated_export_selection()
        if export_selection is None:
            return

        # Export first so Receiver never receives keys the user could not deliver.
        psk_display = self._begin_contact_add(export_selection)
        if psk_display is None:
            return

        if not self._show_export_result(psk_display, export_selection):
            return

        if not self._activate_contact_add():
            return

        # Request confirmation only after export and Receiver delivery both succeed.
        self._show_receiver_confirmation()

    def _validated_export_selection(self) -> O[PSKExportSelection]:
        """Return the selected export target after validating current inputs."""
        # Require confirmation of the exact password used for PSK protection.
        if not self._passwords_match():
            self._set_setup_status('Passwords do not match', TEXT_CAUTION)
            self._password.selectAll()
            self._password.setFocus()
            return None

        # Printable export needs no removable-media directory.
        print_export = self._print_export_selected()
        if print_export:
            return PSKExportSelection(printable=True, directory=None)

        # Removable-media export requires an explicit destination.
        export_directory = self._directory.text()
        if not export_directory.strip():
            self._set_setup_status('Select removable media for the PSK file.')
            return None

        # Recheck immediately before generation so cached write access is not authoritative.
        self._verify_selected_directory()
        self._refresh_password_state()
        if not self._destination_writable:
            error = self._destination_error or 'Select writable removable media for the PSK file.'
            self._set_setup_status(error, TEXT_CAUTION)
            return None

        return PSKExportSelection(printable=False, directory=export_directory)

    def _begin_contact_add(self, export_selection: PSKExportSelection) -> O[PSKContactAddDisplay]:
        """Generate encrypted PSK material through the backend."""
        # Freeze setup input and expose the deliberately expensive derivation step.
        self._set_setup_enabled(False)
        status = ('Deriving PSK encryption key and creating printable PSK PDF...'
                  if export_selection.printable else
                  'Deriving PSK encryption key and writing PSK file...')
        self._set_setup_status(status)
        QApplication.processEvents()
        if self._workflow_closed:
            return None

        # Let the backend validate identity, derive keys, and write removable-media exports.
        try:
            psk_display = self._contact_key_delivery.begin_contact_add(self._address,
                                                                       self._nick,
                                                                       self._password.text(),
                                                                       export_selection.directory)
        except PSK_OPERATION_ERRORS as error:
            self._restore_setup_after_failure(str(error))
            return None

        # Keep the export result for feedback and final contact selection.
        self._psk_display = psk_display
        return psk_display

    def _show_export_result(self,
                            psk_display      : PSKContactAddDisplay,
                            export_selection : PSKExportSelection,
                            ) -> bool:
        """Show the exported file or open the printable PDF."""
        # A removable-media export is complete when the backend returns.
        if not export_selection.printable:
            self._psk_file_label.setText(f'Wrote PSK file\n{psk_display.file_path}')
            return True

        # Render printable encrypted material only after backend generation succeeds.
        try:
            pdf_path = write_temporary_psk_pdf(psk_display.printable_psk,
                                               psk_display.user_address,
                                               psk_display.contact_address)
        except PSK_PRINT_ERRORS as error:
            self._restore_setup_after_failure(f'Printable PSK PDF export failed: {error}')
            return False

        # Use the desktop's default PDF handler without Qt's portal application chooser.
        opened, _pid = QProcess.startDetached('xdg-open', [pdf_path])
        if not opened:
            QMessageBox.information(self,
                                    'Printable PSK PDF created',
                                    f'Printable PSK PDF was written to {pdf_path}')
        self._psk_file_label.setText(f'Opened printable PSK PDF\n{pdf_path}')

        return True

    def _activate_contact_add(self) -> bool:
        """Activate exported PSK material and queue contact data to Receiver."""
        try:
            self._contact_key_delivery.activate_contact_add()
        except PSK_OPERATION_ERRORS as error:
            self._restore_setup_after_failure(str(error))
            return False

        return True

    def _show_receiver_confirmation(self) -> None:
        """Switch to Receiver confirmation after contact data is queued."""
        # Reset delivery feedback for the newly activated contact keyset.
        self._delivery_status.setText(self._contact_key_delivery.contact_data_sent_status())
        self._receiver_status.setText('Waiting for Receiver confirmation code.')
        self._set_receiver_enabled(True)

        # Reveal and focus the Receiver acknowledgment step.
        self._view_stack.setCurrentWidget(self._confirmation_view)
        self._receiver_delivery_countdown.start()
        self._sync_current_view_height()
        self._receiver_confirmation_code.setFocus()

    def _restore_setup_after_failure(self, message: str) -> None:
        """Cancel unactivated PSK state and restore setup controls after failure."""
        try:
            self._contact_key_delivery.cancel_contact_add(self._address)
        except PSK_OPERATION_ERRORS as error:
            message = f'{message} (PSK cancellation failed: {error})'

        self._psk_display = None
        self._set_setup_enabled(True)
        self._set_setup_status(message, TEXT_CAUTION)

    def _resend_contact_data(self) -> None:
        """Resend encrypted contact data to Receiver."""
        if self._workflow_closed or self._view_stack.currentWidget() is not self._confirmation_view:
            self._receiver_delivery_countdown.stop()
            return
        if not self.isEnabled():
            return
        try:
            self._contact_key_delivery.resend_psk_contact_data()
        except PSK_OPERATION_ERRORS as error:
            self._delivery_status.setText(str(error))
        else:
            self._delivery_status.setText(self._contact_key_delivery.contact_data_sent_status())

    def _receiver_confirmation_code_completed(self, _code: str) -> None:
        """Complete contact creation as soon as the Receiver code is present."""
        if self._workflow_closed:
            return

        self._complete_contact_add()

    def _complete_contact_add(self) -> None:
        """Complete PSK contact creation."""
        # Do not call the backend until the complete short code is present.
        if len(self._receiver_confirmation_code.text()) != 2:
            self._receiver_status.setText('Enter the 2-character Receiver confirmation code.')
            return

        # Persist contact state only when Receiver confirms the pending identity.
        try:
            completed = self._contact_key_delivery.complete_psk_contact_add(self._receiver_confirmation_code.text())
        except PSK_OPERATION_ERRORS as error:
            self._receiver_status.setText(str(error))
            return

        # Keep the exchange open for another attempt when the code identifies another keyset.
        if not completed:
            self._receiver_status.setText('Incorrect Receiver confirmation code.')
            self._receiver_confirmation_code.selectAll()
            self._receiver_confirmation_code.setFocus()
            return

        # Prevent duplicate completion while the accepted workflow is closing.
        self._workflow_closed = True
        self._set_receiver_enabled(False)
        self._clear_passwords()
        self.accept()

    def _set_setup_enabled(self, enabled: bool) -> None:
        """Enable or disable PSK setup controls."""
        self._setup_controls_enabled = enabled
        for widget in (self._password,
                       self._password_confirm,
                       self._directory,
                       self._browse_button,
                       self._generate_password_button,
                       self._file_export_radio,
                       self._print_export_radio):
            widget.setEnabled(enabled)
        self._sync_export_method()
        self._refresh_password_state()

    def _set_receiver_enabled(self, enabled: bool) -> None:
        """Enable or disable Receiver confirmation controls."""
        for widget in self._receiver_widgets:
            widget.setEnabled(enabled)

    def _clear_passwords(self) -> None:
        """Release visible password copies after commitment or cancellation."""
        self._close_password_popover()
        with QSignalBlocker(self._password), QSignalBlocker(self._password_confirm):
            self._password.clear()
            self._password_confirm.clear()

    def reject(self) -> None:
        """Close only after discarding the uncommitted backend exchange."""
        if self._workflow_closed:
            return
        self._close_password_popover()
        try:
            self._contact_key_delivery.cancel_contact_add(self._address)
        except PSK_OPERATION_ERRORS as error:
            self._set_setup_status(str(error), TEXT_CAUTION)
            return
        self._workflow_closed = True
        self._clear_passwords()
        super().reject()
