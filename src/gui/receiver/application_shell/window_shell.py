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

import threading

from dataclasses import dataclass
from datetime import datetime
from functools import partial
from typing import Optional as O

from PySide6.QtCore import QObject, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QCloseEvent, QCursor, QDesktopServices, QResizeEvent
from PySide6.QtWidgets import QApplication, QMainWindow, QScrollArea, QStackedWidget, QVBoxLayout, QWidget

from src.backend.receiver.commands.security.exit_wipe import wipe_system
from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.common.exceptions import CriticalError, SerialInterfaceError, SoftError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.packet_tracking import PacketTrackingEvent
from src.common.statics import MonitorQueueSignal, ProgramID
from src.common.utils.security import shred_databases
from src.database.db_masterkey import MasterKey
from src.gui.common.accent_settings import load_cached_accent_color, RECEIVER_GUI_SETTINGS_PATH, save_cached_accent_color
from src.gui.common.data_diode_page import DataDiodePage
from src.gui.common.packet_tracking.page import PacketTrackingPage
from src.gui.common.serial_interface import SerialInterfaceMonitor
from src.gui.common.theme.colors import ACCENT
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.dialogs import close_modeless_dialogs, show_modeless_dialog
from src.gui.common.widgets.gateway_info import gateway_info_lines, gateway_security_notice
from src.gui.common.widgets.icons import application_icon
from src.gui.receiver.application_shell.password_change import ReceiverMasterPasswordChangeFlow, ReceiverPasswordChangeFailure
from src.gui.receiver.application_shell.whois_notification import WhoisNotification, WhoisNotificationController
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay, FileTransferDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.event_models import (
    ReceiverContactStatusEvent,
    ReceiverConversationEvent,
    ReceiverEmptyLogEvent,
    ReceiverHistoryLoadEvent,
    ReceiverMessageSearchEvent,
)
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import WHOIS_NOTIFICATION_TICK_MS
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_dialogs import PSKImportWarningDialog
from src.gui.receiver.local_key_setup.local_key_flow import ReceiverLocalKeySetupFlow
from src.gui.receiver.local_key_setup.local_key_page import LocalKeySetupPage
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow as ReceiverConversationPage
from src.gui.receiver.startup_flow.login_page import LoginPage


@dataclass(frozen=True, slots=True)
class ReceiverRefreshBatch:
    """Typed Receiver events drained during one GUI refresh tick."""
    screen_clear_requested       : bool
    screen_reset_uids            : list[str]
    confirmation_code_clear_uids : list[str]
    conversation_moves           : list[tuple[str, str]]
    accent_colors                : list[str]
    profile_address_scope        : O[str]
    contact_address_scope        : O[str]
    group_id_scope               : O[str]
    system_events                : list[MessageDisplay]
    conversation_events          : list[ReceiverConversationEvent]
    history_load_events          : list[ReceiverHistoryLoadEvent]
    message_search_events        : list[ReceiverMessageSearchEvent]
    empty_log_events             : list[ReceiverEmptyLogEvent]
    password_change_requested    : bool
    file_transfer_updates        : O[list[FileTransferDisplay | PendingFileNotice]]
    file_reception_updates       : list[FileReceptionDisplay]
    passthrough_directories      : list[str]
    packet_tracking_events       : list[PacketTrackingEvent]
    packet_tracking_cleared      : bool
    contact_psk_import_requests  : list[str]
    psk_import_warning_requested : bool
    contact_status_events        : list[ReceiverContactStatusEvent]


class ReceiverStartupSignals(QObject):
    """Deliver Receiver backend creation results to the GUI thread."""
    started = Signal(object)
    failed  = Signal(object)


class ReceiverWindowShell(ReceiverLocalKeySetupFlow,
                          WhoisNotificationController,
                          QMainWindow):
    """Main Receiver GUI window."""

    BACKEND_ACTIVATION_ERRORS = (OSError, RuntimeError, SystemExit, ValueError)

    CONVERSATION_REFRESH_INTERVAL_MS = 250

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, launch_arguments: LaunchArgumentsTCB) -> None:
        """Create the receiver window."""
        super().__init__()
        self._serial_monitor = SerialInterfaceMonitor(self)
        self._local_serial_interfaces = (launch_arguments.local_test_input is not None
                                         or launch_arguments.local_test_output is not None)

        # Retain the authenticated session state owned by this shell.
        self._backend       : O[ReceiverBackend] = None
        self._master_key    : O[MasterKey]       = None
        self._locked_widget : O[QWidget]         = None

        self._startup_signals : O[ReceiverStartupSignals] = None
        self._closing         : bool                      = False
        self._wipe_requested  : bool                      = False

        # Keep one reference to each modeless surface whose lifetime spans callbacks.
        self._whois_notification        : O[WhoisNotification]      = None
        self._psk_import_warning_dialog : O[PSKImportWarningDialog] = None

        self._launch_arguments: LaunchArgumentsTCB = launch_arguments
        self._accent_color: str = ACCENT
        self._password_change_flow: ReceiverMasterPasswordChangeFlow

        # Declare the long-lived page graph created before __init__ returns.
        self._stack                : QStackedWidget
        self._login_page           : LoginPage
        self._local_key_page       : LocalKeySetupPage
        self._conversation_page    : ReceiverConversationPage
        self._packet_tracking_page : PacketTrackingPage
        self._data_diode_page      : DataDiodePage

        self._process_monitor_timer      : QTimer
        self._conversation_refresh_timer : QTimer
        self._whois_poll_timer           : QTimer
        self._packet_warning_blink_timer : QTimer

        # Track warning acknowledgement separately from the packet rows themselves.
        self._packet_warning_active            : bool     = False
        self._packet_warning_blink_on          : bool     = False
        self._acknowledged_packet_warning_keys : set[str] = set()

        self._configure_window()
        self._create_pages(launch_arguments)
        self._connect_page_signals()
        self._create_polling_timers()

    def _configure_window(self) -> None:
        """Configure Receiver window identity and initial geometry."""
        self.setWindowTitle('TFC - Receiver')
        self.setWindowIcon(application_icon())
        self.resize(1120, 720)

    @property
    def backend(self) -> O[ReceiverBackend]:
        """Return the active Receiver backend, if startup has completed."""
        return self._backend

    @property
    def backend_starting(self) -> bool:
        """Return whether asynchronous backend startup is in progress."""
        return self._startup_signals is not None

    @property
    def wipe_requested(self) -> bool:
        """Return whether a local or authenticated remote wipe was requested."""
        return self._wipe_requested

    def _create_pages(self, launch_arguments: LaunchArgumentsTCB) -> None:
        """Create the Receiver page stack and its long-lived pages."""
        # Install one edge-to-edge stack as the window's central surface.
        central = QWidget()
        central_layout = QVBoxLayout(central)
        central_layout.setContentsMargins(0, 0, 0, 0)
        central_layout.setSpacing(0)

        self._stack = QStackedWidget()
        central_layout.addWidget(self._stack, stretch=1)

        if launch_arguments.qubes:
            # Keep wide setup pages reachable while allowing tiled windows.
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setWidget(central)
            self.setCentralWidget(scroll)

            screen    = QApplication.screenAt(QCursor.pos()) or self.screen()
            available = screen.availableGeometry()
            # Reserve the 30px Qubes panel and two stacked 25px title bars.
            height = (screen.geometry().height() - 25 - 25 - 30) // 2
            self.resize(available.width() * 9 // 16 - 2, height - 2)
        else:
            self.setCentralWidget(central)

        # Construct the long-lived pages and password-change workflow.
        self._login_page = LoginPage(launch_arguments)
        self._local_key_page = LocalKeySetupPage()
        self._conversation_page = ReceiverConversationPage()
        self._packet_tracking_page = PacketTrackingPage.for_receiver()
        self._data_diode_page = DataDiodePage(launch_arguments.program_name,
                                             local_testing=bool(launch_arguments.local_test))
        self._password_change_flow = ReceiverMasterPasswordChangeFlow(self)

        # Register every page in the shared transition stack.
        self._stack.addWidget(self._login_page)
        self._stack.addWidget(self._local_key_page)
        self._stack.addWidget(self._conversation_page)
        self._stack.addWidget(self._packet_tracking_page)
        self._stack.addWidget(self._data_diode_page)

    def _connect_page_signals(self) -> None:
        """Connect Receiver page requests to shell-owned transitions."""
        # Route login and local-key completion through shell-owned transitions.
        self._login_page.unlocked.connect(self._login_unlocked)
        self._login_page.about_requested.connect(self._open_about)
        self._initialize_local_key_setup_flow()

        # Route lock, password, and packet-tracking requests through shell-owned transitions.
        self._conversation_page.lock_requested.connect(self._request_lock)
        self._conversation_page.wipe_requested.connect(self._request_wipe)
        self._conversation_page.message_preview_requested.connect(self.show_message_preview)
        self._conversation_page.system_alert_requested.connect(self.show_system_alert)
        self._conversation_page.change_master_password_requested.connect(
            self._change_master_password
        )
        self._conversation_page.change_master_password_canceled.connect(
            self._report_master_password_change_canceled)
        self._conversation_page.connection_view_requested.connect(
            self._show_packet_tracking_page
        )
        self._packet_tracking_page.close_requested.connect(self._close_packet_tracking_page)
        self._packet_tracking_page.configure_diode_requested.connect(self._show_data_diode_page)
        self._data_diode_page.back_requested.connect(self._show_packet_tracking_page)

        # Deliver password-change worker results back through Qt's GUI thread.
        self._password_change_flow.completed.connect(
            self._receiver_master_password_change_completed
        )
        self._password_change_flow.failed.connect(
            self._receiver_master_password_change_failed
        )
        self._password_change_flow.progress.connect(
            self._conversation_page.show_master_password_change_progress
        )

    def _login_unlocked(self, master_key: MasterKey) -> None:
        """Attach authenticated Receiver state and reveal its conversation page."""
        if self._closing or self.backend_starting:
            return

        self._master_key = master_key
        self._load_authenticated_accent()

        # Unlock the page retained by an existing authenticated backend.
        if self._backend is not None and self._locked_widget is not None:
            self._backend.queues.receiver_auto_lock_reset.put(True)

            locked_widget       = self._locked_widget
            self._locked_widget = None
            self._stack.setCurrentWidget(locked_widget)
            self._refresh_conversation_state()
            return

        self._serial_monitor.reset()
        if self._launch_arguments.local_test and not self._local_serial_interfaces:
            self._start_backend_in_background(master_key)
            return

        try:
            backend = ReceiverBackend.create(self._launch_arguments, master_key)
        except BaseException as error:  # GUI startup boundary
            self._backend_start_failed(error)
            return
        self._backend_started(backend)

    def _start_backend_in_background(self, master_key: MasterKey) -> None:
        """Keep Qt responsive while the loopback socket waits for Relay."""
        signals = ReceiverStartupSignals()
        signals.started.connect(self._backend_started)
        signals.failed.connect(self._backend_start_failed)
        self._startup_signals = signals
        self._login_page.set_status('Launching...')

        thread = threading.Thread(target = self._create_backend_in_background,
                                  args   = (master_key, signals),
                                  daemon = True)
        try:
            thread.start()
        except RuntimeError as error:
            self._backend_start_failed(error)

    def _create_backend_in_background(self,
                                      master_key : MasterKey,
                                      signals    : ReceiverStartupSignals,
                                      ) -> None:
        """Create Receiver state and hand it back for activation on the GUI thread."""
        try:
            backend = ReceiverBackend.create(self._launch_arguments, master_key)
        except BaseException as error:  # Report CLI errors across the Qt worker boundary.
            signals.failed.emit(error)
        else:
            signals.started.emit(backend)

    @Slot(object)
    def _backend_started(self, backend: ReceiverBackend) -> None:
        """Start the created workers and expose the authenticated page."""
        self._startup_signals = None
        if self._closing:
            return

        try:
            self._backend = backend
            backend.start_processes()
            self._conversation_page.set_backend(backend)
            self._packet_tracking_page.load_persisted_rows(backend.settings.program_id)
            self._refresh_packet_warning()
        except BaseException as error:  # GUI startup boundary
            self._backend_start_failed(error)
            return

        gateway = backend.gateway
        configured_interfaces = (self._local_serial_interfaces if gateway.settings.local_testing_mode
                                 else bool(gateway.settings.serial_interfaces))
        self._serial_monitor.watch(gateway, configured_interfaces=configured_interfaces)
        self._start_receiver_timers()
        self._stack.setCurrentWidget(self._conversation_page)

    @Slot(object)
    def _backend_start_failed(self, error: BaseException) -> None:
        """Discard incomplete startup state and restore the login form."""
        self._startup_signals = None
        if self._closing:
            return

        if isinstance(error, SystemExit) and isinstance(error.__cause__, CriticalError):
            error = error.__cause__

        if self._backend is not None:
            self._backend.stop_processes()
            self._backend = None

        self._master_key = None
        self._login_page.recover_from_backend_startup_failure(f'Backend startup failed: {error}')
        if isinstance(error, SerialInterfaceError):
            self._serial_monitor.show_error(str(error))

    def _create_polling_timers(self) -> None:
        """Create timers that poll Receiver workers and animate shell state."""
        # Poll worker health separately from authenticated conversation state.
        self._process_monitor_timer = QTimer(self)
        self._process_monitor_timer.setInterval(100)
        self._process_monitor_timer.timeout.connect(self._poll_process_monitor)

        self._conversation_refresh_timer = QTimer(self)
        self._conversation_refresh_timer.setInterval(self.CONVERSATION_REFRESH_INTERVAL_MS)
        self._conversation_refresh_timer.timeout.connect(self._refresh_conversation_state)

        # Keep transient notifications and warning animation independent of worker polling.
        self._whois_poll_timer = QTimer(self)
        self._whois_poll_timer.setInterval(WHOIS_NOTIFICATION_TICK_MS)
        self._whois_poll_timer.timeout.connect(self._poll_whois_events)

        self._packet_warning_blink_timer = QTimer(self)
        self._packet_warning_blink_timer.setInterval(650)
        self._packet_warning_blink_timer.timeout.connect(self._toggle_packet_warning_blink)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_about(self) -> None:
        """Toggle login information below the Receiver logo."""
        notice = gateway_security_notice(self._backend.gateway) if self._backend is not None else None
        self._login_page.toggle_about(self._accent_color, notice)

    def _show_psk_import_warning(self) -> None:
        """Show the PSK import warning dialog."""
        # Reuse one warning so repeated worker events cannot stack dialogs.
        if self._psk_import_warning_dialog is not None:
            self._psk_import_warning_dialog.raise_()
            self._psk_import_warning_dialog.activateWindow()
            return

        dialog = PSKImportWarningDialog(self)
        self._psk_import_warning_dialog = dialog
        dialog.finished.connect(partial(self._clear_psk_import_warning, dialog))
        show_modeless_dialog(self, dialog)

    def _clear_psk_import_warning(self,
                                  dialog  : PSKImportWarningDialog,
                                  _result : int,
                                  ) -> None:
        """Release the PSK import warning dialog reference."""
        if self._psk_import_warning_dialog is dialog:
            self._psk_import_warning_dialog = None

    def _show_packet_tracking_page(self) -> None:
        """Show the Receiver packet tracking page."""
        # Reveal packet history and focus the first resend that blocks progress.
        self._stack.setCurrentWidget(self._packet_tracking_page)
        if self._packet_tracking_page.has_blocking_packets():
            QTimer.singleShot(0, self._packet_tracking_page, self._packet_tracking_page.focus_first_blocking_packet)

        # Follow incoming packets and acknowledge blockers already shown to the user.
        self._packet_tracking_page.activate_auto_scroll()
        self._acknowledge_packet_warning()

    def _close_packet_tracking_page(self) -> None:
        """Return from packet tracking to the Receiver conversation page."""
        self._packet_tracking_page.deactivate_auto_scroll()
        self._stack.setCurrentWidget(self._conversation_page)

    def _show_data_diode_page(self) -> None:
        """Show data diode configuration with current connection details."""
        if self._backend is None:
            return

        self._data_diode_page.set_settings(self._backend.gateway.settings)
        self._data_diode_page.set_connection_details(gateway_info_lines(self._backend.gateway))
        self._packet_tracking_page.deactivate_auto_scroll()
        self._stack.setCurrentWidget(self._data_diode_page)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Receiver Polling Timers                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _stop_receiver_timers(self) -> None:
        """Stop periodic Receiver polling while workers are stopped."""
        self._process_monitor_timer.stop()
        self._conversation_refresh_timer.stop()
        self._whois_poll_timer.stop()

    def stop_runtime_timers(self) -> None:
        """Stop every Receiver timer that may access runtime state."""
        self._stop_receiver_timers()
        self._packet_warning_blink_timer.stop()

    def _start_receiver_timers(self) -> None:
        """Start periodic Receiver polling after workers are running."""
        self._process_monitor_timer.start()
        self._conversation_refresh_timer.start()
        self._whois_poll_timer.start()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _change_master_password(self,
                                current_password : str,
                                new_password     : str,
                                ) -> None:
        """Authenticate and start a Receiver master-password change."""
        if self._backend is None or self._master_key is None:
            return

        try:
            authenticated = self._master_key.authenticate_password(current_password)
        except SoftError as error:
            self._conversation_page.show_master_password_change_error(str(error))
            return

        if not authenticated:
            self._conversation_page.show_master_password_change_error(
                'Error: Invalid current password.'
            )
            return

        if self._password_change_flow.running:
            self._add_receiver_system_message(
                'Master password change is already in progress.'
            )
            return

        # Freeze worker-driven UI updates while the backend rekeys its databases.
        self._stop_receiver_timers()
        self._abort_local_key_setup_page(return_to_conversation=True)
        self._add_receiver_system_message(
            'Changing Receiver master password...'
        )

        self._password_change_flow.start(self._backend,
                                         current_password,
                                         new_password)

    def _receiver_master_password_change_completed(self,
                                                   master_key : MasterKey,
                                                   backend    : ReceiverBackend,
                                                   ) -> None:
        """Restore Receiver UI state after a successful password change."""
        self._password_change_flow.finish()
        if not self._activate_replacement_backend(master_key, backend):
            return

        self._conversation_page.show_master_password_change_success()
        self._add_receiver_system_message('Changed Receiver master password.')

    def _receiver_master_password_change_failed(self,
                                                failure : ReceiverPasswordChangeFailure,
                                                ) -> None:
        """Restore the Receiver backend or return to login after rekey failure."""
        self._password_change_flow.finish()

        # Reattach the backend only when its output worker resumed successfully.
        if (failure.backend is not None
                and self._activate_replacement_backend(failure.master_key,
                                                       failure.backend)):
            self._conversation_page.show_master_password_change_error(failure.message)
            self._add_receiver_system_message(f'Master password change failed: {failure.message}')
            return

        # Fail closed when neither the replacement nor the original backend is usable.
        if self._backend is not None:
            self._backend.stop_processes()
        self._backend    = None
        self._master_key = None
        self._login_page.set_status(
            f'Master password change failed: {failure.message}'
        )
        self._stack.setCurrentWidget(self._login_page)

    def _activate_replacement_backend(self,
                                      master_key : MasterKey,
                                      backend    : ReceiverBackend,
                                      ) -> bool:
        """Start and attach a Receiver backend after startup or password change."""
        try:
            # Make the replacement authoritative before authenticated polling resumes.
            backend.start_processes()
            self._backend    = backend
            self._master_key = master_key
            self._conversation_page.set_backend(backend)
            self._refresh_packet_warning()
            if self._locked_widget is not None:
                self._login_page.lock(master_key)
                self._login_page.setEnabled(True)
            else:
                self._stack.setCurrentWidget(self._conversation_page)
            self._start_receiver_timers()
        except self.BACKEND_ACTIVATION_ERRORS as error:
            # Leave no partially attached backend visible after activation failure.
            backend.stop_processes()
            self._backend    = None
            self._master_key = None
            self._login_page.set_status(f'Backend restart failed: {error}')
            self._stack.setCurrentWidget(self._login_page)
            return False

        return True

    def _report_master_password_change_canceled(self) -> None:
        """Record a user-canceled Receiver password change in the system log."""
        self._add_receiver_system_message('Master password change canceled')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Receiver Event Refresh                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _add_receiver_system_message(self, message: str) -> None:
        """Append a GUI-local Receiver system message."""
        self._conversation_page.add_system_events([
            MessageDisplay(timestamp = datetime.now(),
                           sender    = 'System',
                           content   = message,
                           whisper   = False,
                           system    = True,
                           event     = False)
        ])

    def _poll_process_monitor(self) -> None:
        """Honor authenticated shutdown and detect unexpected Receiver worker exits."""
        if self._backend is None:
            return

        command = self._backend.drain_process_monitor_signal()
        if command in (MonitorQueueSignal.EXIT, MonitorQueueSignal.WIPE):
            if command is MonitorQueueSignal.WIPE:
                self._wipe_requested = True
            self.close()
            return

        try:
            self._backend.check_processes()
        except RuntimeError as error:
            self._receiver_worker_failed(str(error))

    def _request_wipe(self) -> None:
        """Queue a locally confirmed wipe through the Receiver shutdown path."""
        if self._backend is None:
            return
        try:
            wipe_system(self._backend.queues)
        except (OSError, RuntimeError, ValueError) as error:
            self._add_receiver_system_message(f'Wipe failed: {error}')

    def _receiver_worker_failed(self, message: str) -> None:
        """Stop the failed runtime and require a restart without exposing session content."""
        self.stop_runtime_timers()
        self._serial_monitor.stop()
        self._abort_local_key_setup_page()
        self._close_modeless_dialogs()
        if self._whois_notification is not None:
            self._whois_notification.close()
        if self._backend is not None:
            self._backend.stop_processes()

        self._backend       = None
        self._master_key    = None
        self._locked_widget = None

        self._login_page.set_status(f'{message} Restart Receiver Program to continue.')
        self._login_page.setEnabled(False)
        self._stack.setCurrentWidget(self._login_page)

    def _refresh_conversation_state(self) -> None:
        """Refresh Receiver GUI state that may have been changed by worker processes."""
        if self._backend is None:
            return

        self._conversation_page.prune_expired_messages()

        # Honor authenticated lock requests before draining any display event.
        if self._backend.has_lock_screen_request():
            self.lock()
            return

        # Preserve queued private events until this window is authenticated again.
        if self._locked_widget is not None:
            return

        # Apply one coherent worker snapshot in durable-state and UI dependency order.
        refresh_batch = self._drain_receiver_refresh_batch(self._backend)

        self._apply_receiver_display_settings(refresh_batch)
        self._reload_receiver_database_state(self._backend)
        refresh_batch.conversation_events.extend(self._backend.drain_group_notifications())
        valid_uids = {conversation.uid for conversation in self._backend.list_all_conversations()}

        self._apply_receiver_packet_events(refresh_batch)
        self._apply_receiver_conversation_events(refresh_batch, valid_uids)
        self._apply_receiver_navigation(self._backend, refresh_batch)
        # Move authenticated histories before removing deleted identities, and
        # also discard stale history, status, and file events applied this tick.
        self._conversation_page.discard_deleted_conversations(valid_uids)
        self._open_requested_receiver_workflows(refresh_batch)
        for event in self._backend.drain_ratchet_catchup_events():
            self._conversation_page.apply_ratchet_catchup_event(event, self._backend)

        if refresh_batch.screen_clear_requested:
            self._conversation_page.clear_active_conversation_selection()

    @staticmethod
    def _latest(values: list[str]) -> O[str]:
        """Return the latest value drained during one refresh tick."""
        return values[-1] if values else None

    def _drain_receiver_refresh_batch(self, backend: ReceiverBackend) -> ReceiverRefreshBatch:
        """Drain one typed batch of Receiver worker events."""
        # Collapse repeated scope updates to the last value from this refresh tick.
        profile_address_scope = self._latest(backend.drain_profile_address_scopes())
        contact_address_scope = self._latest(backend.drain_contact_address_scopes())
        group_id_scope        = self._latest(backend.drain_group_id_scopes())

        # Drain each remaining queue exactly once into the snapshot applied below.
        return ReceiverRefreshBatch(
            screen_clear_requested       = backend.has_screen_clear_request(),
            screen_reset_uids            = backend.drain_screen_reset_events(),
            confirmation_code_clear_uids = backend.drain_confirmation_code_clears(),
            conversation_moves           = backend.drain_conversation_moves(),
            accent_colors                = backend.drain_accent_colors(),
            profile_address_scope        = profile_address_scope,
            contact_address_scope        = contact_address_scope,
            group_id_scope               = group_id_scope,
            system_events                = backend.drain_system_events(),
            conversation_events          = backend.drain_conversation_events(),
            history_load_events          = backend.drain_message_history_load_events(),
            message_search_events        = backend.drain_message_search_events(),
            empty_log_events             = backend.drain_empty_log_events(),
            password_change_requested    = backend.drain_master_password_change_requests(),
            file_transfer_updates        = backend.drain_file_transfer_updates(),
            file_reception_updates       = backend.drain_file_reception_progress(),
            passthrough_directories      = backend.drain_passthrough_directories(),
            packet_tracking_events       = backend.drain_packet_tracking_events(),
            packet_tracking_cleared      = backend.drain_packet_tracking_history_clear(),
            contact_psk_import_requests  = backend.drain_contact_psk_import_requests(),
            psk_import_warning_requested = bool(backend.drain_psk_import_warnings()),
            contact_status_events        = backend.drain_contact_status_events(),
        )

    def _apply_receiver_display_settings(self,
                                         refresh_batch : ReceiverRefreshBatch,
                                         ) -> None:
        """Apply display preferences delivered by Transmitter."""
        # Apply the latest authenticated appearance update.
        self._apply_accent_colors(refresh_batch.accent_colors)

        # Replace only the scopes explicitly updated during this refresh tick.
        if refresh_batch.profile_address_scope is not None: self._conversation_page.set_profile_address_scope(refresh_batch.profile_address_scope)
        if refresh_batch.contact_address_scope is not None: self._conversation_page.set_contact_address_scope(refresh_batch.contact_address_scope)
        if refresh_batch.group_id_scope        is not None: self._conversation_page.set_group_id_scope(       refresh_batch.group_id_scope)

    @staticmethod
    def _reload_receiver_database_state(backend: ReceiverBackend) -> None:
        """Reload durable Receiver state and apply the latest profile selection."""
        # Reload encrypted collections and discard status updates already reflected in them.
        backend.reload_database_state()
        backend.drain_profile_status_events()

        # Bind the database view to the latest authenticated profile selection.
        selected_profile = backend.drain_latest_profile_selection()
        if selected_profile is not None:
            try:
                backend.select_profile_from_transmitter(selected_profile)
            except KeyError:
                # Deletion can overtake a queued selection; keep the directory's surviving active profile.
                pass

    def _apply_receiver_packet_events(self, refresh_batch: ReceiverRefreshBatch) -> None:
        """Apply packet events, history clears, and resend warning state."""
        # Apply received packet updates and authenticated history resets.
        self._packet_tracking_page.apply_events(
            refresh_batch.packet_tracking_events
        )
        if refresh_batch.packet_tracking_cleared:
            self._packet_tracking_page.clear_history()

        # Refresh the warning after applying events and clearing history.
        self._refresh_packet_warning()

    def _apply_receiver_conversation_events(self,
                                           refresh_batch : ReceiverRefreshBatch,
                                           valid_uids    : set[str],
                                           ) -> None:
        """Apply message, file, contact-status, and local-key events."""
        # Keep queued messages for authenticated moves, but never restore a
        # deleted conversation's plaintext from an older worker event.
        event_uids = set(valid_uids)
        for old_uid, new_uid in reversed(refresh_batch.conversation_moves):
            if new_uid in event_uids:
                event_uids.add(old_uid)
        self._conversation_page.discard_deleted_conversations(event_uids)

        # Render messages and transfers against the freshly reloaded database state.
        self._conversation_page.apply_message_text_contrast()
        self._conversation_page.add_system_events(refresh_batch.system_events)
        self._conversation_page.apply_file_reception_progress(refresh_batch.file_reception_updates)
        self._conversation_page.add_conversation_events(
            [event for event in refresh_batch.conversation_events if event.uid in event_uids]
        )
        self._conversation_page.move_conversation_histories(refresh_batch.conversation_moves)
        self._conversation_page.clear_confirmation_codes(refresh_batch.confirmation_code_clear_uids)
        if refresh_batch.file_transfer_updates is not None:
            self._conversation_page.set_file_transfer_status(refresh_batch.file_transfer_updates)
        self._conversation_page.add_contact_status_events(refresh_batch.contact_status_events)

        # Clear only the ephemeral logs named by authenticated reset events.
        for reset_uid in refresh_batch.screen_reset_uids:
            self._conversation_page.reset_ephemeral_message_log(reset_uid)

        # Resolve the current local-key workflow after conversation state is current.
        if self._local_key_setup_active:
            self._local_key_page.complete_from_transmitter()
        self._open_local_key_setup_if_needed()

    def _apply_receiver_navigation(self,
                                   backend       : ReceiverBackend,
                                   refresh_batch : ReceiverRefreshBatch,
                                   ) -> None:
        """Apply the latest selected window and stored-history results."""
        # Set the cutoff before refreshing selection so an older range is not replayed first.
        self._conversation_page.apply_message_history_load_events(refresh_batch.history_load_events, render_active=False)

        # Prefer the latest authenticated selection; otherwise preserve the active scroll.
        selected_window = backend.drain_latest_window_selection()
        if selected_window is not None:
            self._conversation_page.set_active_window(selected_window)
        else:
            self._conversation_page.refresh_conversations(preserve_scroll=True)

        self._conversation_page.apply_empty_log_events(            refresh_batch.empty_log_events)
        self._conversation_page.apply_message_search_events(       refresh_batch.message_search_events)

    def _open_requested_receiver_workflows(self,
                                           refresh_batch : ReceiverRefreshBatch,
                                           ) -> None:
        """Open user workflows requested by authenticated Receiver events."""
        for directory in dict.fromkeys(refresh_batch.passthrough_directories):
            QDesktopServices.openUrl(QUrl.fromLocalFile(directory))
        if refresh_batch.password_change_requested:
            self._conversation_page.open_change_master_password_popover()
        if refresh_batch.contact_psk_import_requests:
            self._conversation_page.open_contact_psk_import_for_uid(refresh_batch.contact_psk_import_requests[-1])
        if refresh_batch.psk_import_warning_requested:
            self._show_psk_import_warning()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                Authenticated Appearance and Packet Warnings               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _apply_accent_colors(self, accent_colors: list[str]) -> None:
        """Apply the latest accent color update from Transmitter."""
        if not accent_colors:
            return

        self._accent_color = save_cached_accent_color(RECEIVER_GUI_SETTINGS_PATH, accent_colors[-1])
        self._apply_authenticated_accent()

    def _load_authenticated_accent(self) -> None:
        """Load the Receiver-owned accent cache after successful login."""
        self._accent_color = load_cached_accent_color(RECEIVER_GUI_SETTINGS_PATH)
        self._apply_authenticated_accent()

    def _apply_authenticated_accent(self) -> None:
        """Restore the accent belonging to the authenticated session."""
        # Apply one authenticated color state to the shell and its long-lived pages.
        apply_dark_theme(self, self._accent_color)
        self._conversation_page.set_accent_color(self._accent_color)
        self._packet_tracking_page.set_accent_color(self._accent_color)

    def _refresh_packet_warning(self) -> None:
        """Warn about packet errors the user has yet to acknowledge."""
        # Warn once for each current blocker that has not been acknowledged.
        blocking_keys = self._packet_tracking_page.blocking_packet_keys()
        self._acknowledged_packet_warning_keys.intersection_update(blocking_keys)
        self._set_packet_warning_active(bool(blocking_keys - self._acknowledged_packet_warning_keys))

    def _acknowledge_packet_warning(self) -> None:
        """Suppress the current Receiver packet warning until a new blocker appears."""
        self._acknowledged_packet_warning_keys.update(self._packet_tracking_page.blocking_packet_keys())
        self._set_packet_warning_active(False)

    def _set_packet_warning_active(self, active: bool) -> None:
        """Start or stop the Receiver connection-button blocked-packet warning."""
        if self._packet_warning_active == active:
            return

        self._packet_warning_active = active
        if active:
            self._packet_warning_blink_on = True
            self._apply_packet_warning_blink_state()
            self._packet_warning_blink_timer.start()
            return

        self._packet_warning_blink_timer.stop()
        self._packet_warning_blink_on = False
        self._apply_packet_warning_blink_state()

    def _toggle_packet_warning_blink(self) -> None:
        """Alternate the Receiver connection-button caution blink."""
        if not self._packet_warning_active:
            return

        self._packet_warning_blink_on = not self._packet_warning_blink_on
        self._apply_packet_warning_blink_state()

    def _apply_packet_warning_blink_state(self) -> None:
        """Apply the current Receiver packet-warning visual state."""
        self._conversation_page.set_connection_packet_warning(self._packet_warning_active,
                                                              self._packet_warning_blink_on)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Locking and Shutdown                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _request_lock(self) -> None:
        """Lock only this Receiver window."""
        self.lock()

    def lock(self) -> None:
        """Return to the login page until the current master key authenticates."""
        if self._master_key is None or self.backend_starting:
            return

        if self._locked_widget is not None:
            return

        # Remove sensitive overlays before replacing authenticated content with login.
        self._close_modeless_dialogs()
        if self._whois_notification is not None:
            self._whois_notification.close()

        # Retain the active page for unlock while showing only the unauthenticated theme.
        self._locked_widget = self._stack.currentWidget()
        apply_dark_theme(self, ACCENT)
        self._login_page.lock(self._master_key)

        # Wait for the authoritative key before accepting another unlock attempt.
        self._login_page.setEnabled(not self._password_change_flow.running)
        self._stack.setCurrentWidget(self._login_page)

    def _close_modeless_dialogs(self) -> None:
        """Close modeless dialogs that could expose locked content."""
        self._conversation_page.close_session_overlays()
        for owner in (self, self._conversation_page, self._local_key_page):
            close_modeless_dialogs(owner)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop Receiver worker processes when the GUI closes."""
        # Stop GUI callbacks before terminating workflows and Receiver processes.
        self._serial_monitor.stop()
        self.stop_runtime_timers()
        self._abort_local_key_setup_page()
        if self._backend is not None:
            self._backend.stop_processes()
        if self._wipe_requested and self._launch_arguments.local_test:
            try:
                if self._backend is not None and any(p.is_alive() for p in self._backend.process_list):
                    raise RuntimeError('Receiver workers are still running.')
                shred_databases(ProgramID.RX)
            except (OSError, RuntimeError) as error:
                self._add_receiver_system_message(f'Wipe failed: {error}')
                event.ignore()
                return
        self._closing         = True
        self._startup_signals = None
        event.accept()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the active whois overlay anchored while the Receiver window resizes."""
        super().resizeEvent(event)
        self._position_whois_notification()
