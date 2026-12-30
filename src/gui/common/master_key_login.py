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

from typing import cast, Optional as O

from PySide6.QtCore import QObject, QPoint, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QHideEvent, QPixmap, QResizeEvent
from PySide6.QtWidgets import QLabel, QLineEdit, QPushButton, QVBoxLayout

from src.common.crypto.password import Password
from src.common.exceptions import InvalidPassword
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.common.utils.conversion import human_readable_size
from src.database.db_masterkey import MasterKey
from src.gui.common.registration_popovers import EmptyPasswordPopover, GeneratedPasswordPopover
from src.gui.common.widgets.chrome import ClickableLabel, logo_label, Page, Panel
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.common.widgets.gateway_info import InfoNotice
from src.gui.common.widgets.popover import PopoverBase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class MasterKeyLoginWorker(QObject):
    """Create or authenticate a master key without blocking the login page."""

    finished = Signal(object)
    failed   = Signal(str)
    progress = Signal(str)

    def __init__(self,
                 launch_arguments : LaunchArgumentsTCB,
                 password         : str,
                 master_key       : O[MasterKey] = None,
                 ) -> None:
        """Store the values required for one master-key login attempt."""
        super().__init__()
        self._launch_arguments = launch_arguments
        self._password = password
        self._master_key = master_key

    @Slot()
    def run(self) -> None:
        """Create or authenticate the master key and report the result."""
        try:
            master_key = self._create_or_authenticate_master_key()
        except InvalidPassword:
            self.failed.emit('Invalid master password.')
        except SystemExit as error:
            self.failed.emit(f'Login failed with exit code {error.code}.')
        except Exception as error:  # Report backend failures across the Qt worker boundary.
            self.failed.emit(str(error))
        else:
            self.finished.emit(master_key)

    def _create_or_authenticate_master_key(self) -> MasterKey:
        """Use the entered password to create or authenticate the master key."""
        if self._master_key is None:
            return MasterKey(self._launch_arguments,
                             password_provider      = self._password_provider,
                             cost_progress_callback = self._report_cost_progress)

        if not self._master_key.authenticate_password(self._password):
            raise InvalidPassword

        return self._master_key

    def _password_provider(self, _purpose: str) -> Password:
        """Provide the password already collected by the login page."""
        return Password(self._password)

    def _report_cost_progress(self, cost: str, value: int) -> None:
        """Format each parameter trial for delivery to the login page."""
        if cost == 'time':
            self.progress.emit(f'Trying time cost {value}…')
        else:
            memory = human_readable_size(value * 1024)
            self.progress.emit(f'Trying mem cost {memory}…')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class MasterKeyLoginPageBase(Page):
    """Let Transmitter and Receiver users create or unlock a master key."""

    COMPACT_HEIGHT_THRESHOLD = 540

    COMPACT_LOGO_SIZE = 80
    NORMAL_LOGO_SIZE  = 96

    unlocked = Signal(object)
    about_requested = Signal()

    # --------------------------------------------------------------------------

    def __init__(self,
                 launch_arguments : LaunchArgumentsTCB,
                 program_name     : str,
                 ) -> None:
        """Create the master-key login page for one TFC program."""
        super().__init__()
        self._launch_arguments = launch_arguments

        self._login_thread : O[QThread]              = None
        self._login_worker : O[MasterKeyLoginWorker] = None

        self._authenticated_master_key : O[MasterKey] = None
        self._locked_master_key        : O[MasterKey] = None
        self._pending_login_failure    : O[str]       = None

        self._new_install                   = not MasterKey.login_database_exists(launch_arguments)
        self._force_compact_login_layout    = bool(launch_arguments.local_test)
        self._compact_login_layout: O[bool] = None

        self._panel        : Panel
        self._panel_layout : QVBoxLayout

        self._logo        : ClickableLabel
        self._logo_pixmap : QPixmap

        self._password                 : QLineEdit
        self._password_confirm         : QLineEdit
        self._status                   : QLabel
        self._unlock_button            : QPushButton
        self._generate_password_button : QPushButton

        self._registration_popover : O[PopoverBase]  = None
        self._about_popover        : O[AboutPopover] = None

        self._create_login_panel()
        self._create_program_header(program_name)
        self._create_password_fields()
        self._create_login_actions()
        self._center_login_panel()

        compact = self._compact_layout_required(self.height())

        self._set_compact_layout(compact)

    def _create_login_panel(self) -> None:
        """Create the centered panel that contains the login form."""
        self._page_layout.addStretch(1)

        panel = Panel()
        panel.setMinimumWidth(220)
        panel.setMaximumWidth(460)
        self._panel = panel

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(28, 28, 28, 28)
        panel_layout.setSpacing(16)
        self._panel_layout = panel_layout

    def _create_program_header(self, program_name: str) -> None:
        """Add the About logo and current program name to the login panel."""
        # Create the clickable About logo.
        logo = cast(ClickableLabel,
                    logo_label(self.NORMAL_LOGO_SIZE, clickable=True))
        logo.setProperty('role', 'panelFill')
        logo.setToolTip('About Tinfoil Chat')
        logo.clicked.connect(self.about_requested.emit)
        self._panel_layout.addWidget(logo,
                                     alignment=Qt.AlignmentFlag.AlignHCenter)
        self._logo = logo
        self._logo_pixmap = QPixmap(logo.pixmap())

        # Add the TFC title and current program name.
        title = QLabel('TFC')
        title.setObjectName('appTitle')
        title.setProperty('role', 'panelFill')
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setMinimumHeight(title.sizeHint().height())
        self._panel_layout.addWidget(title)

        subtitle = QLabel(program_name)
        subtitle.setObjectName('pageSubtitle')
        subtitle.setProperty('role', 'panelFill')
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._panel_layout.addWidget(subtitle)

    def _create_password_fields(self) -> None:
        """Add the master-password inputs required by the startup mode."""
        # Create the primary password input.
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.NoEcho)
        self._password.setPlaceholderText('Master password')
        self._password.returnPressed.connect(self._password_return_pressed)
        self._password.textEdited.connect(self._clear_status)
        self._panel_layout.addWidget(self._password)

        # Add confirmation when the user is creating the login database.
        self._password_confirm = QLineEdit()
        self._password_confirm.setEchoMode(QLineEdit.EchoMode.NoEcho)
        self._password_confirm.setPlaceholderText('Confirm password')
        self._password_confirm.returnPressed.connect(self._unlock)
        self._password_confirm.textEdited.connect(self._clear_status)
        self._password_confirm.setVisible(self._requires_password_confirmation())
        self._panel_layout.addWidget(self._password_confirm)

    def _create_login_actions(self) -> None:
        """Add login feedback and the current startup action."""
        # Reserve one line for login progress and errors.
        self._status = QLabel()
        self._status.setObjectName('mutedLabel')
        self._status.setProperty('role', 'panelFill')
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setMinimumHeight(20)
        self._panel_layout.addWidget(self._status)

        self._generate_password_button = QPushButton('Generate Password')
        self._generate_password_button.setProperty('role', 'neutralAction')
        self._generate_password_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._generate_password_button.clicked.connect(self._show_generated_password)
        self._generate_password_button.setVisible(self._requires_password_confirmation())
        self._panel_layout.addWidget(self._generate_password_button)

        # Create the address or unlock action selected by the startup mode.
        self._unlock_button = QPushButton(self._unlock_button_text())
        self._unlock_button.setProperty('role', 'loginUnlock')
        self._unlock_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._unlock_button.clicked.connect(self._unlock)
        self._panel_layout.addWidget(self._unlock_button)

    def _center_login_panel(self) -> None:
        """Place the login panel between flexible vertical margins."""
        self._page_layout.addWidget(self._panel,
                                    alignment=Qt.AlignmentFlag.AlignHCenter)
        self._page_layout.addStretch(2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Use tighter login dimensions when the page becomes short."""
        super().resizeEvent(event)

        compact = self._compact_layout_required(event.size().height())

        self._set_compact_layout(compact)
        self._position_registration_popover()
        self._position_about_popover()

    def hideEvent(self, event: QHideEvent) -> None:
        """Close login information when navigation leaves the login page."""
        if self._about_popover is not None:
            self._about_popover.close()
        super().hideEvent(event)

    def _compact_layout_required(self, page_height: int) -> bool:
        """Check whether the page needs the compact login dimensions."""
        short_page = page_height < self.COMPACT_HEIGHT_THRESHOLD

        return self._force_compact_login_layout or short_page

    def _set_compact_layout(self, compact: bool) -> None:
        """Apply compact or normal dimensions to the login panel."""
        if compact == self._compact_login_layout:
            return

        self._compact_login_layout = compact

        margin    = 20 if compact else 28
        spacing   = 10 if compact else 16
        logo_size = self.COMPACT_LOGO_SIZE if compact else self.NORMAL_LOGO_SIZE

        self._panel_layout.setContentsMargins(margin, margin, margin, margin)
        self._panel_layout.setSpacing(spacing)
        self._logo.setFixedSize(logo_size, logo_size)

        # Scale the original logo so repeated resizing does not degrade it.
        if not self._logo_pixmap.isNull():
            aspect_ratio_mode   = Qt.AspectRatioMode.KeepAspectRatio
            transformation_mode = Qt.TransformationMode.SmoothTransformation

            scaled_logo = self._logo_pixmap.scaled(logo_size, logo_size,
                                                   aspect_ratio_mode,
                                                   transformation_mode)

            self._logo.setPixmap(scaled_logo)

        # Recalculate the page after changing the panel dimensions.
        self._panel.updateGeometry()
        self._page_layout.invalidate()
        self._page_layout.activate()
        self.updateGeometry()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def toggle_about(self,
                     accent_color : str,
                     notice       : O[InfoNotice],
                     ) -> None:
        """Toggle the standard About popover below the login logo."""
        if self._about_popover is not None:
            self._about_popover.close()
            return

        popover = AboutPopover(self, accent_color, notice)
        self._about_popover = popover
        popover.finished.connect(self._clear_about_popover)
        self._position_about_popover()
        popover.show()
        popover.raise_()

    def _clear_about_popover(self) -> None:
        """Release the closed login About popover."""
        self._about_popover = None

    def _position_about_popover(self) -> None:
        """Point the top-center arrow at the logo's bottom center."""
        popover = self._about_popover
        if popover is None:
            return

        popover.adjustSize()
        anchor = self._logo.mapTo(self, QPoint(self._logo.width() // 2, self._logo.height()))
        popover.set_arrow_tip_x(popover.width() // 2)
        popover.move(anchor.x() - popover.width() // 2, anchor.y())

    def _requires_password_confirmation(self) -> bool:
        """Check whether the user is creating the first master password."""
        return self._new_install and self._locked_master_key is None

    def _unlock_button_text(self) -> str:
        """Return the login button text for the current startup mode."""
        return ('Create Account'
                if self._requires_password_confirmation()
                else 'Unlock')

    def _password_return_pressed(self) -> None:
        """Move to password confirmation or submit the login form."""
        needs_confirmation = self._requires_password_confirmation()
        confirmation_empty = not self._password_confirm.text()

        if needs_confirmation and confirmation_empty:
            self._password_confirm.setFocus()
            return

        self._unlock()

    def _unlock(self) -> None:
        """Validate the login form and start master-key authentication."""
        if self._login_thread is not None or self._registration_popover is not None:
            return

        fields = ((self._password, self._password_confirm)
                  if self._requires_password_confirmation()
                  else (self._password,))
        for field in fields:
            if len(field.text()) > MAX_PASSWORD_INPUT_LENGTH:
                self._status.setText(f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
                field.selectAll()
                field.setFocus()
                return

        if not self._password_confirmation_matches():
            self._show_password_mismatch()
            return

        if self._requires_password_confirmation() and not self._password.text():
            popover = EmptyPasswordPopover(self.window())
            popover.accepted.connect(self._begin_login)
            self._show_registration_popover(popover)
            return

        self._begin_login()

    def _show_generated_password(self) -> None:
        """Generate a registration passphrase and request that the user record it."""
        popover = GeneratedPasswordPopover(self.window())
        popover.new_password_button.clicked.connect(self._generate_password)
        popover.accepted.connect(self._begin_login)
        popover.rejected.connect(self._clear_password_fields)
        self._show_registration_popover(popover)
        self._generate_password()

    def _generate_password(self) -> None:
        """Fill both fields and the popover from the bundled EFF generator."""
        try:
            password = Password.generate().password
        except OSError as error:
            if self._registration_popover is not None:
                self._registration_popover.reject()
            self._status.setText(f'Password generation failed: {error}')
            return
        self._password.setText(password)
        self._password_confirm.setText(password)
        self._clear_status()
        popover = self._registration_popover
        if isinstance(popover, GeneratedPasswordPopover):
            popover.set_password(password)

    def _show_registration_popover(self, popover: PopoverBase) -> None:
        """Block form submission until the registration decision is complete."""
        self._registration_popover = popover
        popover.finished.connect(self._registration_popover_closed)
        self._set_login_enabled(False)
        self._position_registration_popover()
        popover.show()
        popover.raise_()
        popover.setFocus()

    def _position_registration_popover(self) -> None:
        """Keep the bottom-center arrow directly above its registration action."""
        popover = self._registration_popover
        if popover is None:
            return

        button = (self._generate_password_button if isinstance(popover, GeneratedPasswordPopover)
                  else self._unlock_button)
        anchor = button.mapTo(self.window(), QPoint(button.width() // 2, 0))
        available_width = 2 * min(anchor.x(), self.window().width() - anchor.x()) - 16
        preferred_width = 760 if isinstance(popover, GeneratedPasswordPopover) else 520
        popover.setFixedWidth(max(1, min(preferred_width, available_width)))
        popover.adjustSize()
        popover.set_arrow_tip_x(popover.width() // 2)
        popover.move(anchor.x() - popover.width() // 2, anchor.y() - popover.height())

    def _registration_popover_closed(self) -> None:
        """Restore the form unless the accepted choice started key derivation."""
        self._registration_popover = None
        if self._login_thread is None:
            self._set_login_enabled(True)
            self._password.setFocus()

    def _begin_login(self) -> None:
        """Start key derivation after the registration choice is accepted."""
        self._prepare_login_attempt()
        self._start_login_worker()

    def _password_confirmation_matches(self) -> bool:
        """Check the repeated password when creating the login database."""
        if not self._requires_password_confirmation():
            return True

        return self._password.text() == self._password_confirm.text()

    def _show_password_mismatch(self) -> None:
        """Tell the user that the two new master passwords differ."""
        self._status.setText('Master passwords do not match.')
        self._password_confirm.selectAll()
        self._password_confirm.setFocus()

    def _prepare_login_attempt(self) -> None:
        """Disable the form and show the active master-key operation."""
        status_text = ('Authenticating…'
                       if self._locked_master_key is not None
                       else 'Deriving master key…')

        self._set_login_enabled(False)
        self._status.setText(status_text)

    def _start_login_worker(self) -> None:
        """Start master-key work outside the GUI thread."""
        login_thread = QThread(self)
        login_worker = MasterKeyLoginWorker(self._launch_arguments,
                                            self._password.text(),
                                            self._locked_master_key)
        self._login_thread = login_thread
        self._login_worker = login_worker

        login_worker.moveToThread(login_thread)
        self._connect_login_worker(login_thread, login_worker)
        login_thread.start()

    def _connect_login_worker(self,
                              login_thread : QThread,
                              login_worker : MasterKeyLoginWorker,
                              ) -> None:
        """Connect one login attempt to its GUI results and cleanup."""
        # Run the master-key operation and return either result to the page.
        login_thread.started.connect(login_worker.run)
        login_worker.progress.connect(self.set_status)
        login_worker.finished.connect(self._login_succeeded)
        login_worker.failed.connect(self._show_login_failure)

        # Stop the thread after either result, then release its Qt objects.
        login_worker.finished.connect(login_thread.quit)
        login_worker.failed.connect(login_thread.quit)
        login_thread.finished.connect(login_worker.deleteLater)
        login_thread.finished.connect(self._cleanup_login_worker)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _login_succeeded(self, master_key: MasterKey) -> None:
        """Show a successful login while its worker thread shuts down."""
        # Keep the key until thread cleanup can safely continue startup.
        self._authenticated_master_key = master_key

        # Reset the form for later application locking.
        self._clear_password_fields()
        self._new_install = False
        self._password_confirm.setVisible(False)
        self._generate_password_button.setVisible(False)
        self._unlock_button.setText(self._unlock_button_text())
        self._status.setText('Unlocked')

    def set_status(self, message: str) -> None:
        """Show a login status message."""
        self._status.setText(message)

    def recover_from_backend_startup_failure(self, message: str) -> None:
        """Show a startup failure and let the user unlock TFC again."""
        self._show_login_failure(message)

    def _show_login_failure(self, message: str) -> None:
        """Show a login failure and restore the password form."""
        self._authenticated_master_key = None
        if self._login_thread is not None:
            # A retry can only start once the previous worker has stopped.
            self._pending_login_failure = message
            return

        self._clear_password_fields()
        self._status.setText(message)
        self._set_login_enabled(True)
        self._password.setFocus()

    def lock(self, master_key: MasterKey) -> None:
        """Prepare the login page to unlock an existing master key."""
        self._authenticated_master_key = None
        self._locked_master_key = master_key

        self._clear_password_fields()
        self._password_confirm.setVisible(False)
        self._generate_password_button.setVisible(False)
        self._unlock_button.setText(self._unlock_button_text())
        self._status.setText('Locked')
        self._set_login_enabled(True)
        QTimer.singleShot(0, self._password.setFocus)

    def _clear_password_fields(self) -> None:
        """Remove entered passwords from both login fields."""
        self._password.clear()
        self._password_confirm.clear()

    def _clear_status(self) -> None:
        """Clear stale login feedback when the user edits the password."""
        if self._login_thread is None:
            self._status.clear()

    def _cleanup_login_worker(self) -> None:
        """Release the stopped worker before allowing a retry or continuing startup."""
        self._delete_login_worker_objects()
        failure = self._pending_login_failure
        self._pending_login_failure = None
        if failure is None:
            self._emit_authenticated_master_key()
        else:
            self._show_login_failure(failure)

    def _delete_login_worker_objects(self) -> None:
        """Release the Qt objects owned by the completed login attempt."""
        if self._login_thread is not None:
            # The finished signal precedes deferred deletion in the worker thread.
            self._login_thread.wait()
            self._login_thread.deleteLater()

        self._login_worker = None
        self._login_thread = None

    def _emit_authenticated_master_key(self) -> None:
        """Emit the authenticated key after the login worker has stopped."""
        if self._authenticated_master_key is None:
            return

        master_key = self._authenticated_master_key

        self._authenticated_master_key = None
        self._locked_master_key        = None

        self.unlocked.emit(master_key)

    def _set_login_enabled(self, enabled: bool) -> None:
        """Enable or disable the master-password form."""
        self._password.setEnabled(enabled)
        self._password_confirm.setEnabled(enabled)
        self._unlock_button.setEnabled(enabled)
        self._generate_password_button.setEnabled(enabled)
