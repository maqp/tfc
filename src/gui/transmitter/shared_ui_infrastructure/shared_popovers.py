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
from functools import partial
from pathlib import Path
from typing import cast, Literal, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtWidgets import QDialog, QFileDialog, QHBoxLayout, QMenu, QPushButton, QVBoxLayout

from src.common.exceptions import SoftError, ValidationError
from src.common.utils.io import ensure_dir
from src.database.db_settings import Settings
from src.gui.common.theme.colors import TEXT_DANGER
from src.gui.common.widgets.anchoring import show_top_left_anchored_popover
from src.gui.common.widgets.dialogs import AboutPopover, show_modeless_dialog
from src.gui.common.widgets.gateway_info import gateway_security_notice
from src.gui.transmitter.common import configure_round_help_button
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE, TRANSMITTER_HELP_GENERAL_PAGE
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from src.gui.transmitter.main_window.on_screen_keyboard import OnScreenKeyboard
from src.gui.transmitter.settings.settings_dialog import SettingsDialog
from src.gui.transmitter.statics import TRANSMITTER_HELP_SHOWN_MARKER

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


def _as_transmitter_window(mixin: 'PopoverMixin') -> 'TransmitterMainWindow':
    """Narrow shared popover behavior to its concrete Transmitter host."""
    return cast('TransmitterMainWindow', mixin)


class PopoverMixin:
    """Manage Transmitter menu, settings, help, and About popovers."""

    def __init__(self) -> None:
        """Initialize references to the shared popovers."""
        super().__init__()
        self._first_launch_help_checked : bool                      = False
        self._settings_dialog           : O[SettingsDialog]         = None
        self._about_popover             : O[AboutPopover]           = None
        self._main_menu                 : O[QMenu]                  = None
        self._help_popover              : O[TransmitterHelpPopover] = None
        self._on_screen_keyboard        : O[OnScreenKeyboard]       = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def position_settings_dialog(self) -> None:
        """Cover the split conversation area and point to the hamburger control."""
        dialog = self._settings_dialog
        if dialog is None:
            return
        window     = _as_transmitter_window(self)
        geometry   = window.conversation_body.geometry().adjusted(0, -dialog.ARROW_HEIGHT, 0, 0)
        button_tip = self._main_menu_button_tip()
        dialog.setGeometry(geometry)
        dialog.set_arrow_tip_x(button_tip.x() - geometry.x())

    def position_about_popover(self) -> None:
        """Keep About anchored to the program logo."""
        popover = self._about_popover
        if popover is None:
            return
        window = _as_transmitter_window(self)
        show_top_left_anchored_popover(window, popover, window.program_logo)

    def position_transmitter_help(self) -> None:
        """Cover the Transmitter page with the shared help overlay."""
        popover = self._help_popover
        if popover is None:
            return
        window = _as_transmitter_window(self)
        popover.setGeometry(0, 0, max(1, window.width()), max(1, window.height()))

    def _position_onion_service_dialog(self) -> None:
        """Bound the Relay replay overlay and point to the hamburger control."""
        window = _as_transmitter_window(self)
        dialog = window.onion_service_restart.dialog
        if dialog is None:
            return
        dialog.adjustSize()
        button_tip = self._main_menu_button_tip()
        x = button_tip.x() - (dialog.width() - dialog.ARROW_MARGIN)
        y = button_tip.y()
        x = max(8, min(x, window.width() - dialog.width() - 8))
        y = max(8, min(y, window.height() - dialog.height() - 8))
        dialog.set_arrow_tip_x(button_tip.x() - x)
        dialog.move(x, y)
        dialog.show()
        dialog.raise_()

    def _main_menu_button_tip(self) -> QPoint:
        """Return the bottom-center hamburger anchor in page coordinates."""
        window = _as_transmitter_window(self)
        button = window.main_menu_button
        return window.mapFromGlobal(button.mapToGlobal(QPoint(button.width() // 2, button.height())))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Opening and Closing Popovers                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def open_about(self) -> None:
        """Create or refresh the About popover with the active gateway notice."""
        window  = _as_transmitter_window(self)
        popover = self._about_popover
        if popover is None:
            backend             = window.backend
            notice              = gateway_security_notice(backend.gateway) if backend is not None else None
            popover             = AboutPopover(window, window.display_settings.accent_color, notice)
            self._about_popover = popover
            popover.finished.connect(self._clear_about_popover)
        else:
            popover.set_accent_color(window.display_settings.accent_color)
        self.position_about_popover()

    def toggle_about(self) -> None:
        """Open About or close its existing surface."""
        if self._about_popover is None:
            self.open_about()
        else:
            self._about_popover.close()

    def _clear_about_popover(self, _result: int) -> None:
        """Release the About surface after it finishes."""
        self._about_popover = None

    def open_main_menu(self) -> None:
        """Open the menu with the owning window's explicit actions."""
        window = _as_transmitter_window(self)
        menu   = HamburgerMenu(window, self.open_settings, self._toggle_onion_service,
                               self.request_new_local_key, window.change_transmitter_master_password,
                               self.open_on_screen_keyboard, self.open_transmitter_help,
                               self.request_classify, self.request_declassify,
                               self.request_passthrough, window.request_wipe)
        if window.traffic_masking_enabled():
            for item in (menu.new_local_key_item, menu.change_master_password_item, menu.classify_item,
                         menu.declassify_item, menu.passthrough_item):
                item.setEnabled(False)
                item.setToolTip('Disabled during Traffic Masking')
        self._main_menu = menu
        window.apply_popup_menu_theme(menu)
        menu.aboutToHide.connect(self._clear_main_menu)
        menu.popup_below_right(window.main_menu_button)

    def request_classify(self) -> None:
        """Authenticate before authorizing one file import from Relay."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if backend.settings.auth_classify:
            window.open_action_authentication(owner            = window,
                                              anchor           = window.main_menu_button,
                                              on_authenticated = self._authorize_classified_file,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              description      = 'Authorize one file import from Relay to Receiver.',
                                              on_rejected      = partial(window.set_status, 'File classification canceled.'))
            return

        self._authorize_classified_file()

    def _authorize_classified_file(self) -> None:
        """Request one file import using a fresh backend authorization token."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        try:
            backend.classify_file()
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            window.set_status(str(error))
            return
        window.set_status('Select the file to classify on Relay Program')

    def request_declassify(self) -> None:
        """Apply the plaintext export password setting before file selection."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.traffic_masking_enabled():
            window.set_status('Declassify is disabled during Traffic Masking.')
            return
        if not backend.settings.auth_declassify:
            self._select_declassified_file()
            return

        window.open_action_authentication(owner            = window,
                                          anchor           = window.main_menu_button,
                                          on_authenticated = self._select_declassified_file,
                                          arrow_edge       = 'top',
                                          arrow_alignment  = 'right',
                                          description      = 'Authenticate to declassify a file to Networked Computer.')

    def _select_declassified_file(self) -> None:
        """Select one file and warn before requesting its plaintext export."""
        window = _as_transmitter_window(self)
        try:
            selected_path, _file_filter = QFileDialog.getOpenFileName(window, 'Select file to declassify')
            if not selected_path:
                return
            path    = Path(selected_path)
            popover = window.open_action_confirmation(
                owner           = window,
                anchor          = window.main_menu_button,
                on_confirmed    = partial(self._export_declassified_file, path),
                title           = 'Declassify',
                description     = ('WARNING! This is an unsafe action! Are you sure you want to export file '
                                   f'{path.name} to Networked Computer? The file will NOT be encrypted and '
                                   'this will violate the endpoint security of the file!'),
                confirm_text    = 'Yes',
                arrow_edge      = 'top',
                arrow_alignment = 'right')
            popover.setStyleSheet(popover.styleSheet() + f'''

                QWidget#actionConfirmationPopover QLabel#mutedLabel {{
                    color: {TEXT_DANGER};
                    font-weight: bold;
                }}
            ''')
            help_button = QPushButton('?')
            configure_round_help_button(help_button, 'declassifyHelpButton', window.display_settings.accent_color)
            help_button.setToolTip('Declassifying files')
            help_button.clicked.connect(partial(self.open_transmitter_help, TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE))

            layout = popover.layout()
            assert isinstance(layout, QVBoxLayout)

            title_item = layout.takeAt(0)
            assert title_item is not None

            title_label = title_item.widget()
            assert title_label is not None

            header = QHBoxLayout()
            header.addWidget(title_label, 1)
            header.addWidget(help_button)
            layout.insertLayout(0, header)
            popover.cancel_button.setFocus()
            window.reposition_action_confirmation_popover()
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            window.set_status(str(error))

    def _export_declassified_file(self, path: Path) -> None:
        """Queue the approved file and report backend failures at the Qt boundary."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        try:
            backend.declassify_file(path)
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            window.set_status(str(error))
            return
        window.set_status('Declassified file queued for export to Networked Computer')

    def request_passthrough(self) -> None:
        """Apply the Passthrough password setting before file selection."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if window.traffic_masking_enabled():
            window.set_status('Passthrough is disabled during Traffic Masking.')
            return

        if backend.settings.auth_passthrough:
            window.open_action_authentication(owner            = window,
                                              anchor           = window.main_menu_button,
                                              on_authenticated = self._select_passthrough_file,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              description      = 'Authenticate to send a file to Destination Computer.')
            return

        self._select_passthrough_file()

    def _select_passthrough_file(self) -> None:
        """Select a file and ask for confirmation before sending it."""
        window = _as_transmitter_window(self)
        try:
            selected_path, _file_filter = QFileDialog.getOpenFileName(window, 'Select file for Passthrough')
            if not selected_path:
                return

            path = Path(selected_path)
            window.open_action_confirmation(owner           = window,
                                            anchor          = window.main_menu_button,
                                            on_confirmed    = partial(self._send_passthrough_file, path),
                                            title           = 'Passthrough',
                                            description     = f'Send a copy of file {path.name} to Destination Computer?',
                                            confirm_text    = 'Yes',
                                            arrow_edge      = 'top',
                                            arrow_alignment = 'right')
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            window.set_status(str(error))

    def _send_passthrough_file(self, path: Path) -> None:
        """Queue the confirmed file and report backend failures at the Qt boundary."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        try:
            backend.passthrough_file(path)
        except (OSError, RuntimeError, SoftError, ValidationError) as error:
            window.set_status(str(error))
            return
        window.set_status('Passthrough file queued for Destination Computer')

    def _clear_main_menu(self) -> None:
        """Release the hidden native menu."""
        self._main_menu = None

    def open_on_screen_keyboard(self) -> None:
        """Show the floating keyboard and print its saved preferences."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        keyboard = self._on_screen_keyboard
        if keyboard is None:
            keyboard = OnScreenKeyboard(window, backend)
            self._on_screen_keyboard = keyboard
        keyboard.show()
        keyboard.raise_()

        preferences = {key.value: backend.settings.get_setting_value(key) for key in Settings.OSK_SETTING_KEYS}
        try:
            print(preferences, flush=True)
        except (OSError, ValueError):
            window.set_status('Could not print on-screen keyboard settings')

    def open_transmitter_help(self, page: str = TRANSMITTER_HELP_GENERAL_PAGE) -> None:
        """Open or navigate the one shared Transmitter help overlay."""
        # Direct QPushButton connections may supply their checked flag as the page argument.
        if not isinstance(page, str):
            # noinspection unreachable-code
            page = TRANSMITTER_HELP_GENERAL_PAGE

        window  = _as_transmitter_window(self)
        popover = self._help_popover

        if popover is None:
            popover = TransmitterHelpPopover(window, window.display_settings.accent_color, initial_page=page)
            self._help_popover = popover
            popover.finished.connect(self._clear_transmitter_help)
        else:
            popover.set_accent_color(window.display_settings.accent_color)
            popover.open_page(page)

        self.position_transmitter_help()
        popover.show()
        popover.raise_()

    def close_transmitter_help_page(self, page: str) -> None:
        """Close shared help only if it still displays the transient page being retired."""
        if self._help_popover is not None and self._help_popover.current_page == page:
            self._help_popover.close()

    def show_help_on_first_launch(self, closed: O[Callable[[], None]] = None) -> bool:
        """Open help once per profile and notify the captured startup continuation."""
        if self._first_launch_help_checked:
            return False
        self._first_launch_help_checked = True
        if TRANSMITTER_HELP_SHOWN_MARKER.is_file():
            return False
        # Mark before opening so a crash cannot repeatedly interrupt initial setup.
        try:
            ensure_dir(str(TRANSMITTER_HELP_SHOWN_MARKER.parent))
            TRANSMITTER_HELP_SHOWN_MARKER.touch(mode=0o600, exist_ok=True)
        except OSError:
            pass
        self.open_transmitter_help()
        if closed is not None:
            def notify_closed(_result: int) -> None:
                """Continue the captured startup session after help closes."""
                assert closed is not None
                closed()
            cast(TransmitterHelpPopover, self._help_popover).finished.connect(notify_closed)
        return True

    def _clear_transmitter_help(self, _result: int) -> None:
        """Release the closed help overlay."""
        self._help_popover = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def open_settings(self) -> None:
        """Open settings for the active backend or toggle its current dialog closed."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            return
        if self._settings_dialog is not None:
            self._settings_dialog.reject()
            return

        window.scheduled_messages.close()
        dialog = SettingsDialog(window, backend, window.display_settings)
        dialog.setWindowFlags(Qt.WindowType.Widget)
        self._settings_dialog = dialog
        dialog.accepted.connect(partial(self._settings_accepted, dialog))
        dialog.finished.connect(partial(self._clear_settings_dialog, dialog))
        self.position_settings_dialog()
        show_modeless_dialog(window, dialog)
        self.position_settings_dialog()

    def _clear_settings_dialog(self,
                               dialog  : SettingsDialog,
                               _result : int = 0,
                               ) -> None:
        """Release only the settings surface that actually finished."""
        if self._settings_dialog is dialog:
            self._settings_dialog = None

    def _settings_accepted(self, dialog: SettingsDialog) -> None:
        """Apply backend-confirmed display settings before rebuilding dependent views."""
        if dialog.result() != QDialog.DialogCode.Accepted:
            return
        window = _as_transmitter_window(self)
        window.apply_display_settings(dialog.display_settings)
        window.apply_message_text_contrast()
        window.render_current_message_view(preserve_scroll=True)
        window.ensure_traffic_masking_lock()
        self._report_settings_applied()
        window.update_conversation_state()

    def _report_settings_applied(self) -> None:
        """Report whether traffic masking is active and already bound to a recipient."""
        window = _as_transmitter_window(self)
        if not window.traffic_masking_enabled():
            window.set_status('Settings updated')
        elif window.traffic_masking_recipient is None:
            window.set_status('Traffic masking enabled; select a contact or group to bind masking.')
        else:
            window.set_status(f'Traffic masking enabled for {window.traffic_masking_target_name()}')

    def open_onion_service(self) -> None:
        """Open Relay replay for the active backend and reposition after layout realization."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        window.onion_service_restart.open(window, backend, window.display_settings.accent_color)
        QTimer.singleShot(0, window, self._position_onion_service_dialog)
        self._position_onion_service_dialog()

    def _toggle_onion_service(self) -> None:
        """Close the current replay dialog or open one for the active backend."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.onion_service_restart.toggle(window, backend, window.display_settings.accent_color) is not None:
            QTimer.singleShot(0, window, self._position_onion_service_dialog)
            self._position_onion_service_dialog()

    def request_new_local_key(self, *, from_composer: bool = False) -> None:
        """Require the active backend's authentication or explicit confirmation policy."""
        window  = _as_transmitter_window(self)
        backend = window.backend

        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if window.traffic_masking_enabled():
            window.set_status('Local key exchange is disabled during Traffic Masking.')
            return

        anchor = window.conversation_title if from_composer else window.main_menu_button
        arrow_alignment: Literal['left', 'right'] = 'left' if from_composer else 'right'

        if backend.settings.auth_new_local_key:
            window.open_action_authentication(owner            = window,
                                              anchor           = anchor,
                                              on_authenticated = window.local_key_setup_requested.emit,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = arrow_alignment,
                                              description      = 'Create and deliver a new local key.',
                                              on_rejected      = self._report_new_local_key_authentication_canceled)
        else:
            window.open_action_confirmation(owner           = window,
                                            anchor          = anchor,
                                            on_confirmed    = window.local_key_setup_requested.emit,
                                            title           = 'New local key',
                                            description     = 'Create and deliver a new local key.',
                                            confirm_text    = 'Continue',
                                            arrow_edge      = 'top',
                                            arrow_alignment = arrow_alignment,
                                            on_rejected     = self._report_new_local_key_canceled)

    def _report_new_local_key_authentication_canceled(self) -> None:
        """Report cancellation of password-protected local-key replacement."""
        _as_transmitter_window(self).set_status('New local key authentication canceled.')

    def _report_new_local_key_canceled(self) -> None:
        """Report cancellation of explicitly confirmed local-key replacement."""
        _as_transmitter_window(self).set_status('New local key canceled.')
