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

from queue import Empty
from typing import cast, Optional as O

from PySide6.QtCore import QEvent, QObject, QTimer, Signal
from PySide6.QtGui import QCloseEvent, QCursor, QResizeEvent
from PySide6.QtWidgets import QApplication, QMainWindow, QScrollArea, QStackedWidget, QVBoxLayout, QWidget

from src.common.exceptions import SoftError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import MonitorQueueSignal
from src.database.db_masterkey import MasterKey
from src.gui.common.data_diode_page import DataDiodePage
from src.gui.common.packet_tracking.page import PacketTrackingPage
from src.gui.common.serial_interface import SerialInterfaceMonitor
from src.gui.common.theme.colors import ACCENT
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.dialogs import close_modeless_dialogs
from src.gui.common.widgets.gateway_info import gateway_info_lines, gateway_security_notice
from src.gui.common.widgets.icons import application_icon
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.local_key_setup.local_key_flow import LocalKeySetupReplacement, LocalKeySetupStartup
from src.gui.transmitter.local_key_setup.local_key_page import LocalKeyPage
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.onion_service_setup.relay_setup_startup import RelaySetupPage, RelaySetupStartup
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationMixin
from src.gui.transmitter.startup_flow.backend_startup import BackendStartup, TransmitterStartupSignals
from src.gui.transmitter.startup_flow.first_run_sequence import FirstRunSequence
from src.gui.transmitter.startup_flow.login_page import LoginPage


class TransmitterWindowShell(ActionAuthenticationMixin, QMainWindow):
    """Main Transmitter GUI window."""

    BACKEND_ACTIVATION_ERRORS = (OSError, RuntimeError, ValueError)

    exit_delivery_completed = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Transmitter Pages and Signals                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, launch_arguments: LaunchArgumentsTCB) -> None:
        """Create the Transmitter window."""
        super().__init__()
        self._serial_monitor = SerialInterfaceMonitor(self)
        self._local_serial_interfaces = (   launch_arguments.local_test_input  is not None
                                         or launch_arguments.local_test_output is not None)

        # Retain the authenticated session state owned by this shell.
        self._backend       : O[TransmitterBackend] = None
        self._master_key    : O[MasterKey]          = None
        self._locked_widget : O[QWidget]            = None

        # Track backend creation and shutdown independently of authenticated state.
        self._backend_startup  : BackendStartup               = BackendStartup(launch_arguments)
        self._startup_signals  : O[TransmitterStartupSignals] = None
        self._backend_starting : bool                         = False
        self._closing          : bool                         = False

        # Preserve sender delivery state until the process monitor confirms exit.
        self._exit_in_progress : bool = False
        self._exit_poll_count  : int  = 0
        self._wipe_requested   : bool = False

        # Declare the long-lived page graph populated before __init__ returns.
        self._stack                : QStackedWidget
        self._login_page           : LoginPage
        self._relay_setup_page     : RelaySetupPage
        self._local_key_page       : LocalKeyPage
        self._conversation_page    : TransmitterMainWindow
        self._packet_tracking_page : PacketTrackingPage
        self._data_diode_page      : DataDiodePage

        self._local_key_replacement : LocalKeySetupReplacement
        self._first_run_sequence    : FirstRunSequence

        self._exit_timer: QTimer
        self._process_health_timer: QTimer

        self._configure_window()
        self._create_pages(launch_arguments)
        self._connect_page_signals()
        self._create_polling_timers()
        application = QApplication.instance()
        if application is not None:
            application.installEventFilter(self)

    def _configure_window(self) -> None:
        """Configure Transmitter window identity and initial geometry."""
        self.setWindowTitle('TFC - Transmitter')
        self.setWindowIcon(application_icon())
        self.resize(1120, 720)

    @property
    def backend(self) -> O[TransmitterBackend]:
        """Return the active Transmitter backend, if startup has completed."""
        return self._backend

    @property
    def backend_starting(self) -> bool:
        """Return whether asynchronous backend startup is in progress."""
        return self._backend_starting

    @property
    def wipe_requested(self) -> bool:
        """Return whether the sender confirmed delivery of a wipe command."""
        return self._wipe_requested

    def stop_runtime_timers(self) -> None:
        """Stop every Transmitter timer that may access runtime state."""
        self._process_health_timer.stop()
        self._exit_timer.stop()

    def _create_pages(self, launch_arguments: LaunchArgumentsTCB) -> None:
        """Create the Transmitter page stack and its long-lived workflows."""
        # Install one edge-to-edge stack as the window's central surface.
        central        = QWidget()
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

        # Construct every long-lived page before applying the shared accent.
        self._login_page        = LoginPage(launch_arguments)
        self._relay_setup_page  = RelaySetupPage()
        self._local_key_page    = LocalKeyPage()
        self._conversation_page = TransmitterMainWindow()

        self._packet_tracking_page = PacketTrackingPage.for_transmitter(self._queue_packet_resend,
                                                                        self._request_clear_packet_histories,
                                                                        resend_range_handler=self._queue_packet_range_resend)

        self._data_diode_page = DataDiodePage(launch_arguments.program_name,
                                              local_testing=bool(launch_arguments.local_test))
        self._apply_shell_accent(ACCENT)

        # Register every page in the shared transition stack.
        self._stack.addWidget(self._login_page)
        self._stack.addWidget(self._relay_setup_page)
        self._stack.addWidget(self._local_key_page)
        self._stack.addWidget(self._conversation_page)
        self._stack.addWidget(self._packet_tracking_page)
        self._stack.addWidget(self._data_diode_page)

        # Retain the workflows that coordinate startup and replacement key setup.
        relay_setup     = RelaySetupStartup(self._stack, self._relay_setup_page)
        local_key_setup = LocalKeySetupStartup(self._stack, self._local_key_page)

        self._local_key_replacement = LocalKeySetupReplacement(self._stack, self._local_key_page)
        self._first_run_sequence    = FirstRunSequence(self._stack,
                                                       self._conversation_page,
                                                       relay_setup,
                                                       local_key_setup,
                                                       self._show_conversation_page)

    def _connect_page_signals(self) -> None:
        """Connect Transmitter page requests to shell-owned transitions."""
        # Route authentication and first-run setup through shell-owned transitions.
        self._login_page.unlocked.connect(self._login_unlocked)
        self._login_page.about_requested.connect(self._open_about)
        self._relay_setup_page.completed.connect(self._continue_after_relay_setup)
        self._local_key_page.completed.connect(self._finish_local_key_setup)
        self._local_key_page.cancelled.connect(self._cancel_local_key_setup)

        # Route authenticated window requests without exposing the page stack.
        self._conversation_page.lock_requested.connect(self._request_lock)
        self._conversation_page.local_key_setup_requested.connect(self._start_local_key_replacement)
        self._conversation_page.exit_requested.connect(self._wait_for_exit_delivery)
        self._conversation_page.connection_view_requested.connect(self._show_packet_tracking_page)
        self._conversation_page.accent_color_changed.connect(self._apply_shell_accent)

        # Keep packet-history navigation and destructive actions owned by the shell.
        self._packet_tracking_page.close_requested.connect(self._close_packet_tracking_page)
        self._packet_tracking_page.configure_diode_requested.connect(self._show_data_diode_page)
        self._data_diode_page.back_requested.connect(self._show_packet_tracking_page)
        self._packet_tracking_page.clear_histories_requested.connect(self._clear_packet_histories)

    def _create_polling_timers(self) -> None:
        """Create timers that watch exit delivery and Transmitter workers."""
        self._exit_timer = QTimer(self)
        self._exit_timer.setInterval(100)
        self._exit_timer.timeout.connect(self._poll_exit_delivery)

        self._process_health_timer = QTimer(self)
        self._process_health_timer.setInterval(250)
        self._process_health_timer.timeout.connect(self._poll_process_health)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Backend Startup and First Run                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _login_unlocked(self, master_key: MasterKey) -> None:
        """Store the authenticated master key and continue."""
        self._master_key = master_key
        if self._backend is not None:
            self._backend.note_user_activity()

        if self._backend is not None and self._locked_widget is not None:
            locked_widget       = self._locked_widget
            self._locked_widget = None

            self._apply_shell_accent(self._conversation_page.accent_color)
            if locked_widget is self._conversation_page:
                self._show_conversation_page(refresh_contacts=True)
            else:
                self._stack.setCurrentWidget(locked_widget)
            return

        self._start_backend_after_login(master_key)

    def _start_backend_after_login(self, master_key: MasterKey) -> None:
        """Create the Transmitter backend without blocking the GUI thread."""
        if self._backend is not None or self._backend_starting:
            return

        # Retain Qt signals until the background creation thread reports its result.
        self._backend_starting = True
        self._serial_monitor.reset()
        self._login_page.set_status('Launching...')

        startup_signals       = TransmitterStartupSignals()
        self._startup_signals = startup_signals

        startup_signals.started.connect(self._backend_started)
        startup_signals.failed .connect(self._backend_start_failed)
        startup_signals.serial_failed.connect(self._serial_monitor.show_error)

        self._backend_startup.start(master_key, startup_signals)

    def _backend_started(self, backend: TransmitterBackend) -> None:
        """Attach a created Transmitter backend to the UI and start worker processes."""
        # Discard a late startup result after the user has already closed the window.
        if self._closing:
            backend.stop_processes()
            self._backend_starting = False
            return

        # Start each worker and connect its state to the GUI.
        self._backend = backend
        try:
            backend.start_processes()
            self._conversation_page.set_backend(backend)
            self._packet_tracking_page.load_persisted_rows(backend.settings.program_id)
        except self.BACKEND_ACTIVATION_ERRORS as error:
            # Leave no partially active backend after startup fails.
            backend.stop_processes()
            self._backend          = None
            self._master_key       = None
            self._backend_starting = False
            self._login_page.recover_from_backend_startup_failure(f'Backend startup failed: {error}')
            return

        self._backend_starting = False
        gateway = backend.gateway
        configured_interfaces = (self._local_serial_interfaces if gateway.settings.local_testing_mode
                                 else bool(gateway.settings.serial_interfaces))
        self._serial_monitor.watch(gateway, configured_interfaces=configured_interfaces)
        self._process_health_timer.start()
        self._continue_after_backend_startup()

    def _backend_start_failed(self, message: str) -> None:
        """Recover the login page if Transmitter backend creation fails."""
        self._backend_starting = False
        if self._closing:
            return

        self._backend    = None
        self._master_key = None
        self._login_page.recover_from_backend_startup_failure(f'Backend startup failed: {message}')

    def _continue_after_backend_startup(self) -> None:
        """Continue from login after the Transmitter backend has started."""
        if self._backend is not None:
            self._first_run_sequence.continue_after_backend_startup(self._backend)

    def _continue_after_relay_setup(self) -> None:
        """Move from Relay setup to local key setup or conversations."""
        if self._backend is not None:
            self._first_run_sequence.continue_after_relay_setup(self._backend)

    def _start_local_key_replacement(self) -> None:
        """Switch the whole window to local-key replacement setup."""
        if self._backend is not None:
            self._local_key_replacement.start(self._backend)

    def _finish_local_key_setup(self) -> None:
        """Return to conversations after local-key setup completes."""
        self._show_conversation_page()
        # Refresh the existing selection without sending traffic over a setup-only route.
        self._conversation_page.refresh_contacts(emit_selection=False)

    def _cancel_local_key_setup(self) -> None:
        """Return to conversations after cancelling a replacement local-key setup."""
        self._show_conversation_page(refresh_contacts=True)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Session Locking and Navigation                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_about(self) -> None:
        """Toggle login information below the Transmitter logo."""
        notice = gateway_security_notice(self._backend.gateway) if self._backend is not None else None
        self._login_page.toggle_about(self._conversation_page.display_settings.accent_color, notice)

    def _request_lock(self) -> None:
        """Queue the Receiver lock command and lock this window."""
        if self._backend is not None:
            try:
                self._backend.queue_receiver_lock_screen()
            except (OSError, RuntimeError, ValueError):
                # Protect local plaintext even when the remote lock command cannot be queued.
                pass

        self.lock()

    def lock(self) -> None:
        """Return to the login page until the current master key authenticates."""
        if self._master_key is None or self._locked_widget is not None:
            return

        self._close_modeless_dialogs()
        self.dismiss_action_authentication_for_owner(self)
        self._conversation_page.dismiss_action_authentication_for_owner(self._conversation_page)
        self._conversation_page.scheduled_messages.close()
        self._locked_widget = self._stack.currentWidget()
        self._apply_locked_login_theme()
        self._login_page.lock(self._master_key)
        self._stack.setCurrentWidget(self._login_page)

    def _apply_locked_login_theme(self) -> None:
        """Hide the authenticated session accent on locked login controls."""
        self._apply_shell_accent(ACCENT)

    def _apply_shell_accent(self, accent_color: str) -> None:
        """Apply the active Transmitter accent to shell-owned pages."""
        apply_dark_theme(self, accent_color)
        self._packet_tracking_page.set_accent_color(accent_color)

    def _close_modeless_dialogs(self) -> None:
        """Close modeless dialogs that could expose locked content."""
        for owner in (self, self._conversation_page, self._relay_setup_page, self._local_key_page):
            close_modeless_dialogs(owner)

    def _show_conversation_page(self, *, refresh_contacts: bool = False) -> None:
        """Show conversations and optionally reload contacts from the backend."""
        self._stack.setCurrentWidget(self._conversation_page)
        if refresh_contacts:
            self._conversation_page.refresh_contacts()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Packet History Access                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _show_packet_tracking_page(self) -> None:
        """Show the Transmitter packet tracking page."""
        if self._backend is not None:
            self._packet_tracking_page.set_manual_resends_enabled(not self._backend.settings.traffic_masking)
        self._stack.setCurrentWidget(self._packet_tracking_page)
        self._packet_tracking_page.activate_auto_scroll()

    def _close_packet_tracking_page(self) -> None:
        """Return from packet tracking to the Transmitter conversation page."""
        self.dismiss_action_authentication_for_owner(self)
        self._packet_tracking_page.deactivate_auto_scroll()
        self._show_conversation_page()

    def _queue_packet_resend(self, packet_id: int) -> None:
        """Queue a packet resend from the Transmitter packet page."""
        if self._backend is None:
            return
        if not self._packet_tracking_page.has_live_events():
            self._conversation_page.set_status('Packet tracking is waiting for live packet events.')
            return

        try:
            message = self._backend.resend_packet(packet_id)
        except (OSError, RuntimeError, SoftError, ValueError) as error:
            self._conversation_page.set_status(str(error))
            return

        self._conversation_page.set_status(message)

    def _queue_packet_range_resend(self,
                                   lowest_packet_id  : int,
                                   highest_packet_id : int,
                                   ) -> None:
        """Queue an inclusive Source-to-Relay resend range from the packet page."""
        if self._backend is None:
            return
        if not self._packet_tracking_page.has_live_events():
            self._conversation_page.set_status('Packet tracking is waiting for live packet events.')
            return

        try:
            message = self._backend.resend_packet_range(lowest_packet_id, highest_packet_id)
        except (OSError, RuntimeError, SoftError, ValueError) as error:
            self._conversation_page.set_status(str(error))
            return
        self._conversation_page.set_status(message)

    def _request_clear_packet_histories(self) -> None:
        """Authenticate packet-history deletion or show its normal confirmation."""
        if self._backend is None:
            return

        # for_transmitter always creates the destructive-action toolbar button.
        button = cast(ActionButton, self._packet_tracking_page.clear_histories_button)

        if self._backend.settings.auth_clear_packet_history:
            self.open_action_authentication(
                owner            = self,
                anchor           = button,
                on_authenticated = self._clear_packet_histories,
                arrow_edge       = 'top',
                arrow_alignment  = 'right',
                description      = 'Clear packet history and cached transfers on Receiver, Relay, and Transmitter.',
                blocked_widget   = self._packet_tracking_page,
                on_rejected      = self._report_packet_history_authentication_canceled)
            return

        self._packet_tracking_page.toggle_clear_histories_confirmation()

    def _report_packet_history_authentication_canceled(self) -> None:
        """Report cancellation of packet-history deletion authentication."""
        self._conversation_page.set_status('Clear packet history authentication canceled.')

    def _clear_packet_histories(self) -> None:
        """Clear packet histories locally and queue the remote clear commands."""
        if self._backend is None:
            return

        try:
            self._backend.clear_packet_histories()
        except (OSError, SoftError) as error:
            self._conversation_page.set_status(str(error))
            return

        self._conversation_page.set_status('Clearing Receiver, Relay, and Transmitter packet histories.')

    def _show_data_diode_page(self) -> None:
        """Show data diode configuration with current connection details."""
        if self._backend is None:
            return

        self._data_diode_page.set_settings(self._backend.gateway.settings)
        self._data_diode_page.set_connection_details(gateway_info_lines(self._backend.gateway))
        self._packet_tracking_page.deactivate_auto_scroll()
        self._stack.setCurrentWidget(self._data_diode_page)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Runtime Refresh and Shutdown                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def eventFilter(self,
                    watched : QObject,
                    event   : QEvent,
                    ) -> bool:
        """Record local input across the shell and its settings or modeless dialogs."""
        if (self._backend is not None and self._locked_widget is None
                and event.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress,
                                     QEvent.Type.MouseMove, QEvent.Type.Wheel, QEvent.Type.TouchBegin)):
            self._backend.note_user_activity()
        return super().eventFilter(watched, event)

    def _poll_process_health(self) -> None:
        """Apply worker events and report Transmitter process failures."""
        if self._backend is None:
            self._process_health_timer.stop()
            return

        if self._locked_widget is None and self._backend.auto_lock_due():
            self._request_lock()

        self._refresh_packet_tracking(self._backend)
        self._conversation_page.prune_expired_messages()
        if not self._exit_in_progress and not self._wipe_requested:
            self._conversation_page.scheduled_messages.queue_due_messages()
        self._report_process_failures(self._backend)
        self._apply_traffic_masking_batch_acknowledgements(self._backend)

    def _refresh_packet_tracking(self, backend: TransmitterBackend) -> None:
        """Apply packet-history changes from Transmitter workers."""
        self._packet_tracking_page.set_manual_resends_enabled(not backend.settings.traffic_masking)
        packet_tracking_events = backend.drain_packet_tracking_events()
        if backend.take_packet_tracking_history_cleared():
            self._packet_tracking_page.clear_history()

        self._packet_tracking_page.apply_events(packet_tracking_events)

    def _report_process_failures(self, backend: TransmitterBackend) -> None:
        """Show the latest worker-process failure in the conversation status."""
        messages = backend.drain_process_failures()
        if messages:
            self._conversation_page.set_status(messages[-1])

    def _apply_traffic_masking_batch_acknowledgements(self, backend: TransmitterBackend) -> None:
        """Disable cancellation for traffic-masking batches accepted by workers."""
        batch_ids = backend.drain_traffic_masking_batch_acks()
        if batch_ids:
            self._conversation_page.clear_sent_traffic_masking_cancel_buttons(batch_ids)

    def _wait_for_exit_delivery(self) -> None:
        """Wait for the sender process to confirm exit delivery."""
        self._exit_in_progress = True
        self._exit_poll_count  = 0
        self._exit_timer.start()

    def _poll_exit_delivery(self) -> None:
        """Close the GUI once the sender has forwarded the shutdown signal."""
        if self._backend is None:
            self._complete_exit_delivery()
            return

        # Queue emptiness is expected while the sender is delivering the command.
        try:
            command = self._backend.queues.to_process_monitor.get_nowait()
        except Empty:
            command = None

        if command in (MonitorQueueSignal.EXIT, MonitorQueueSignal.WIPE):
            if command is MonitorQueueSignal.WIPE:
                self._wipe_requested = True
            self._complete_exit_delivery()
            return

        self._exit_poll_count += 1
        if self._exit_poll_count >= 100:
            self._complete_exit_delivery()

    def _complete_exit_delivery(self) -> None:
        """Close Transmitter and notify an embedding host that shutdown may finish."""
        self._exit_timer.stop()
        self._exit_in_progress = False
        self.close()
        self.exit_delivery_completed.emit()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop Transmitter worker processes when the GUI closes."""
        if self._exit_in_progress and self._exit_timer.isActive():
            event.ignore()
            return

        self._closing = True
        self._serial_monitor.stop()
        self.stop_runtime_timers()
        self.dismiss_action_authentication_for_owner(self)
        if self._backend is not None:
            self._backend.stop_processes()
        event.accept()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep shell-owned popovers anchored while the window resizes."""
        super().resizeEvent(event)
        self.reposition_action_authentication_popover()
