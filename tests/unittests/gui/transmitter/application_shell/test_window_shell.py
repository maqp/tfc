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

import os
import unittest

from dataclasses import asdict, replace
from datetime import datetime
from multiprocessing.queues import Queue as ProcessQueue
from queue import Queue
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QRect
from PySide6.QtGui import QGuiApplication, QIcon
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QPushButton

from src.common.exceptions import SerialInterfaceError, SoftError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent
from src.common.statics import MonitorQueueSignal, ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes
from src.database.db_masterkey import MasterKey
from src.gui.common.packet_tracking.page import PacketHistoryDeletePopover
from src.gui.common.serial_interface import SerialInterfaceDialog
from src.gui.common.theme.colors import ACCENT
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.transmitter.application_shell.window_shell import TransmitterWindowShell
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover
from src.gui.transmitter.startup_flow.backend_startup import TransmitterStartupSignals


class TestTransmitterWindowShell(unittest.TestCase):
    """Keep real pages, signals and dialogs while isolating backend, thread and disk operations."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain one application for the complete shell widget graph."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create an unauthenticated window and a typed backend with explicit idle state."""
        self.directory = TemporaryDirectory()
        self.arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX,
                                             BoolLocalTest(False), BoolDataDiodeSockets(False), BoolQubes(False))
        with patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=True):
            self.window = TransmitterWindowShell(self.arguments)
        self.page = self.window._conversation_page
        self.packets = self.window._packet_tracking_page
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(**asdict(GuiDisplaySettings()), program_id=ProgramID.TX,
                                     message_text_contrast=35, auth_clear_packet_history=True)
        self.backend.gateway = Mock()
        self.backend.gateway.settings.local_testing_mode = True
        self.backend.gateway.settings.settings_reset_warning = ''
        self.backend.gateway.settings.serial_error_correction = 5
        self.backend.process_list = []
        self.backend.queues = Mock()
        self.backend.queues.to_process_monitor = cast('ProcessQueue[MonitorQueueSignal]', cast(object, Queue()))
        self.backend.has_local_key = True
        self.backend.is_onion_service_delivered = True
        self.backend.authenticate_master_password.return_value = True
        for name in ('list_profiles', 'list_contacts', 'list_groups', 'drain_packet_tracking_events',
                     'drain_process_failures', 'drain_traffic_masking_batch_acks', 'poll_scheduled_messages'):
            getattr(self.backend, name).return_value = []
        self.backend.auto_lock_due.return_value = False
        self.backend.take_packet_tracking_history_cleared.return_value = False
        self.master_key = Mock(spec=MasterKey)
        self.master_key.authenticate_password.return_value = True
        self.window.show()
        self.app.processEvents()
        boundary = patch('src.gui.common.packet_tracking.page.load_persisted_packet_tracking_rows', return_value=[])
        self.history_loader = boundary.start()
        self.addCleanup(boundary.stop)

    def tearDown(self) -> None:
        """Stop every callback and retire the shell together with its owned modeless surfaces."""
        self.window.stop_runtime_timers()
        self.window._close_modeless_dialogs()
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.directory.cleanup()

    def attach(self) -> None:
        """Publish an authenticated backend into the actual conversation page."""
        self.window._master_key = self.master_key
        self.window._backend = self.backend
        self.page.set_backend(self.backend)
        self.window._show_conversation_page()

    @staticmethod
    def live_packet() -> PacketTrackingEvent:
        """Create a concrete live packet distinct from persisted history."""
        return PacketTrackingEvent(PacketDirection.TX_TO_RELAY, PacketStatus.SENT,
                                   datetime(2026, 1, 2, 12), 42)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_graph_has_one_locked_page_and_two_inactive_owned_timers(self) -> None:
        """Construction cannot start workers or expose an authenticated page."""
        self.assertEqual(self.window.windowTitle(), 'TFC - Transmitter')
        self.assertEqual(self.window._stack.count(), 6)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.backend_starting)
        self.assertFalse(self.window.wipe_requested)
        for timer, interval in ((self.window._exit_timer, 100), (self.window._process_health_timer, 250)):
            self.assertIs(timer.parent(), self.window)
            self.assertEqual(timer.interval(), interval)
            self.assertFalse(timer.isActive())
        with patch('src.gui.transmitter.application_shell.window_shell.application_icon', return_value=QIcon()):
            self.window._configure_window()
        self.window._process_health_timer.start()
        self.window._poll_process_health()
        self.assertFalse(self.window._process_health_timer.isActive())

        screen = Mock()
        screen.availableGeometry.return_value = QRect(1920, 0, 1920, 1040)
        screen.geometry.return_value = QRect(1920, 0, 1920, 1080)
        arguments = replace(self.arguments, qubes=BoolQubes(True))
        with (patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=True),
              patch.object(QGuiApplication, 'screenAt', return_value=screen)):
            window = TransmitterWindowShell(arguments)
        try:
            window.show()
            self.app.processEvents()
            self.assertEqual(window.size().toTuple(), (1078, 498))
            window.resize(800, 450)
            self.app.processEvents()
            self.assertEqual(window.size().toTuple(), (800, 450))
        finally:
            window.close()
            window.deleteLater()

    def test_missing_application_lookup_preserves_the_initial_locked_state(self) -> None:
        """Keep startup safe when the application lookup cannot install an input filter."""
        with (patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=True),
              patch.object(QApplication, QCoreApplication.instance.__name__, return_value=None)):
            window = TransmitterWindowShell(self.arguments)
        try:
            self.assertIsNone(window.backend)
            self.assertIs(window._stack.currentWidget(), window._login_page)
            self.assertFalse(window._process_health_timer.isActive())
        finally:
            window.close()
            window.deleteLater()

    def test_accent_signals_update_shell_and_packet_pages_and_about_is_owned(self) -> None:
        """Shell-owned surfaces follow the active session accent without replacing the page graph."""
        self.page.accent_color_changed.emit('#112233')
        self.assertIn('#112233', self.window.styleSheet())
        self.assertEqual(self.packets._tables[0]._model._accent_color, '#112233')
        self.window._login_page.about_requested.emit()
        self.assertTrue(any(dialog.isVisible() for dialog in self.window.findChildren(AboutPopover)))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_packet_navigation_details_and_resize_return_to_packet_page(self) -> None:
        """Keep connection details on the diode page and return to packet tracking."""
        self.window._show_data_diode_page()
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.attach()
        self.page.connection_view_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), self.packets)
        self.backend.gateway.settings.local_test_output = None
        self.backend.gateway.settings.local_test_input = None
        self.backend.gateway.settings.local_test_interfaces = []
        self.backend.gateway.settings.serial_interfaces = []
        self.backend.gateway.settings.serial_baudrate = 19200
        self.packets.configure_diode_requested.emit()
        diode = self.window._data_diode_page
        self.assertIs(self.window._stack.currentWidget(), diode)
        self.window.resize(1300, 800)
        self.app.processEvents()
        self.assertTrue(diode.isVisible())
        self.assertGreater(diode._details_form.rowCount(), 0)
        diode.back_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), self.packets)
        self.packets.close_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), self.page)

    def test_lock_hides_plaintext_and_restores_conversation_or_packet_page_after_authentication(self) -> None:
        """Repeated lock requests preserve the original page and remove owned modeless content."""
        self.window.lock()
        self.assertIsNone(self.window._locked_widget)
        self.attach()
        for page in (self.page, self.packets, self.window._data_diode_page):
            with self.subTest(page=type(page).__name__):
                self.window._stack.setCurrentWidget(page)
                self.page.lock_requested.emit()
                self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
                self.assertIs(self.window._locked_widget, page)
                self.assertFalse(self.window._data_diode_page.isVisible())
                self.assertIn(ACCENT, self.window.styleSheet())
                self.window.lock()
                self.window._login_page.unlocked.emit(self.master_key)
                self.assertIs(self.window._stack.currentWidget(), page)
                self.assertIsNone(self.window._locked_widget)
        self.assertEqual(self.backend.queue_receiver_lock_screen.call_count, 3)

    def test_remote_lock_failure_still_hides_local_plaintext(self) -> None:
        """Transport failure cannot leave the authenticated conversation visible."""
        self.attach()
        self.backend.queue_receiver_lock_screen.side_effect = OSError('offline')
        self.page.lock_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertEqual(self.window._login_page._status.text(), 'Locked')

    def test_lock_request_before_backend_attachment_keeps_login_visible(self) -> None:
        """An early lock request has no remote owner and cannot expose the conversation page."""
        self.window._request_lock()
        self.assertIsNone(self.window.backend)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.backend.queue_receiver_lock_screen.assert_not_called()

    def test_local_key_completion_and_cancellation_refresh_the_actual_conversation(self) -> None:
        """Check that both completion routes restore saved contacts and refresh the authenticated display state."""
        self.attach()
        self.window._stack.setCurrentWidget(self.window._local_key_page)
        self.window._local_key_page.completed.emit()
        self.assertIs(self.window._stack.currentWidget(), self.page)
        self.window._stack.setCurrentWidget(self.window._local_key_page)
        self.window._local_key_page.cancelled.emit()
        self.assertIs(self.window._stack.currentWidget(), self.page)
        self.assertGreaterEqual(self.backend.list_contacts.call_count, 3)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_login_starts_one_async_backend_and_routes_the_successful_result(self) -> None:
        """Repeated unlock signals cannot launch duplicate workers while startup is pending or active."""
        with patch.object(self.window._backend_startup, 'start') as start:
            self.window._login_page.unlocked.emit(self.master_key)
            signals = cast(TransmitterStartupSignals, self.window._startup_signals)
            self.assertTrue(self.window.backend_starting)
            self.assertEqual(self.window._login_page._status.text(), 'Launching...')
            self.window._login_page.unlocked.emit(self.master_key)
            start.assert_called_once_with(self.master_key, signals)
            signals.started.emit(self.backend)
            self.assertIs(self.window.backend, self.backend)
            self.assertFalse(self.window.backend_starting)
            self.assertIs(self.window._stack.currentWidget(), self.page)
            self.assertTrue(self.window._process_health_timer.isActive())
            self.window._start_backend_after_login(self.master_key)
            self.assertEqual(start.call_count, 1)
        self.backend.start_processes.assert_called_once_with()
        self.history_loader.assert_called_once_with(ProgramID.TX, PacketDirection.TX_TO_RELAY, buffer_key=None)
        self.window.stop_runtime_timers()

    def test_creation_and_activation_failures_restore_login_without_retaining_a_partial_backend(self) -> None:
        """Every supported activation failure stops workers and removes the failed session key."""
        self.window._backend_start_failed('creation failed')
        self.assertIn('creation failed', self.window._login_page._status.text())
        for error in (OSError('transport'), RuntimeError('worker'), ValueError('invalid settings')):
            with self.subTest(error=type(error).__name__):
                self.window._master_key = self.master_key
                self.backend.start_processes.side_effect = error
                self.window._backend_started(self.backend)
                self.assertIsNone(self.window.backend)
                self.assertIsNone(self.window._master_key)
                self.assertFalse(self.window.backend_starting)
                self.assertIn(str(error), self.window._login_page._status.text())
        self.assertEqual(self.backend.stop_processes.call_count, 3)

    def test_close_during_startup_discards_late_success_and_late_failure(self) -> None:
        """Results arriving after close may clean up workers but cannot reopen pages or alter login feedback."""
        with patch.object(self.window._backend_startup, 'start'):
            self.window._login_page.unlocked.emit(self.master_key)
        signals = cast(TransmitterStartupSignals, self.window._startup_signals)
        self.window.close()
        status = self.window._login_page._status.text()
        signals.started.emit(self.backend)
        signals.failed.emit('late failure')
        self.backend.stop_processes.assert_called_once_with()
        self.assertFalse(self.window.backend_starting)
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.isVisible())
        self.assertEqual(self.window._login_page._status.text(), status)
        signals.serial_failed.emit(SerialInterfaceError.DISCONNECTED)
        self.assertIsNone(self.window._serial_monitor._dialog)

    def test_serial_startup_failure_opens_shared_popup_and_retains_recoverable_login(self) -> None:
        with patch.object(self.window._backend_startup, 'start'):
            self.window._login_page.unlocked.emit(self.master_key)
        signals = self.window._startup_signals
        assert signals is not None
        signals.failed.emit(f'SerialInterfaceError: {SerialInterfaceError.OPEN_FAILED}')
        signals.serial_failed.emit(SerialInterfaceError.OPEN_FAILED)
        dialog = self.window._serial_monitor._dialog
        self.assertIsInstance(dialog, SerialInterfaceDialog)
        self.assertEqual(dialog.message.text(), SerialInterfaceError.OPEN_FAILED)
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.backend_starting)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)

    def test_first_run_and_replacement_requests_forward_only_the_active_backend(self) -> None:
        """Setup routing is inert before authentication and binds each controller to the published backend."""
        self.window._continue_after_backend_startup()
        self.window._relay_setup_page.completed.emit()
        self.page.local_key_setup_requested.emit()
        self.attach()
        with patch.object(self.window._first_run_sequence, 'continue_after_backend_startup') as startup, \
                patch.object(self.window._first_run_sequence, 'continue_after_relay_setup') as relay, \
                patch.object(self.window._local_key_replacement, 'start') as replacement:
            self.window._continue_after_backend_startup()
            self.window._relay_setup_page.completed.emit()
            self.page.local_key_setup_requested.emit()
        startup.assert_called_once_with(self.backend)
        relay.assert_called_once_with(self.backend)
        replacement.assert_called_once_with(self.backend)

    def test_resend_requires_live_events_and_routes_exact_packet_identity_and_status(self) -> None:
        """Persisted history cannot enable resends; live events permit only the requested packet identity."""
        self.window._queue_packet_resend(42)
        self.attach()
        self.window._queue_packet_resend(42)
        self.backend.resend_packet.assert_not_called()
        self.assertIn('waiting for live', self.page._status.text())
        self.packets.apply_events([self.live_packet()])
        self.backend.resend_packet.return_value = 'Resent 42'
        self.window._queue_packet_resend(42)
        self.backend.resend_packet.assert_called_once_with(42)
        self.assertEqual(self.page._status.text(), 'Resent 42')
        self.backend.resend_packet.side_effect = OSError('resend unavailable')
        self.window._queue_packet_resend(43)
        self.assertEqual(self.page._status.text(), 'resend unavailable')

    def test_range_resend_requires_backend_and_live_events_before_forwarding_exact_bounds(self) -> None:
        """Keep range resends idle until live tracking is available and report backend results."""
        self.window._queue_packet_range_resend(42, 47)
        self.backend.resend_packet_range.assert_not_called()
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)

        self.attach()
        self.window._queue_packet_range_resend(42, 47)
        self.backend.resend_packet_range.assert_not_called()
        self.assertEqual(self.page._status.text(), 'Packet tracking is waiting for live packet events.')

        self.packets.apply_events([self.live_packet()])
        self.backend.resend_packet_range.return_value = 'Resent packets 42–47'
        self.window._queue_packet_range_resend(42, 47)
        self.backend.resend_packet_range.assert_called_once_with(42, 47)
        self.assertEqual(self.page._status.text(), 'Resent packets 42–47')

    def test_range_resend_failures_report_status_without_escaping_the_gui_callback(self) -> None:
        """Display supported backend failures while retaining the authenticated conversation."""
        self.attach()
        self.packets.apply_events([self.live_packet()])
        errors = (OSError('offline'), RuntimeError('worker stopped'),
                  SoftError('packet unavailable', output=False), ValueError('invalid range'))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.backend.resend_packet_range.reset_mock()
                self.backend.resend_packet_range.side_effect = error
                self.window._queue_packet_range_resend(42, 47)
                self.backend.resend_packet_range.assert_called_once_with(42, 47)
                self.assertEqual(self.page._status.text(), str(error))
                self.assertIs(self.window._stack.currentWidget(), self.page)

    def test_packet_tracking_without_backend_opens_without_reading_resend_settings(self) -> None:
        """Allow the packet page to open before a backend is attached."""
        self.assertIsNone(self.window.backend)
        with patch.object(type(self.packets), 'set_manual_resends_enabled') as set_resends:
            self.window._show_packet_tracking_page()
        set_resends.assert_not_called()
        self.assertIs(self.window._stack.currentWidget(), self.packets)
        for table in self.packets._tables:
            self.assertTrue(table._auto_scroll_enabled)
        self.window._close_packet_tracking_page()
        self.assertIs(self.window._stack.currentWidget(), self.page)
        for table in self.packets._tables:
            self.assertFalse(table._auto_scroll_enabled)

    def test_history_clear_requires_successful_authentication_and_reenables_page_on_cancel(self) -> None:
        """Wrong passwords and cancellation never delete history; successful authentication clears once."""
        self.window._request_clear_packet_histories()
        self.window._clear_packet_histories()
        self.attach()
        self.window._show_packet_tracking_page()
        button = cast(ActionButton, self.packets.clear_histories_button)
        button.click()
        popover = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
        self.assertIsInstance(popover, ActionAuthenticationPopover)
        self.assertEqual((popover.ARROW_EDGE, popover.arrow_alignment), ('top', 'right'))
        self.assertFalse(self.packets.isEnabled())
        self.assertIsNone(self.packets._clear_histories_popover.popover)
        self.backend.authenticate_master_password.return_value = False
        popover.authenticate_button.click()
        self.backend.clear_packet_histories.assert_not_called()
        popover.reject()
        self.assertTrue(self.packets.isEnabled())
        self.assertEqual(self.page._status.text(), 'Clear packet history authentication canceled.')
        button.click()
        self.backend.authenticate_master_password.return_value = True
        cast(ActionAuthenticationPopover, self.window._action_authentication_popover).authenticate_button.click()
        self.backend.clear_packet_histories.assert_called_once_with()
        self.assertTrue(self.packets.isEnabled())
        self.assertIn('Receiver, Relay, and Transmitter', self.page._status.text())

    def test_history_clear_without_password_retains_explicit_delete_confirmation(self) -> None:
        """Disabling password authentication never turns the initial toolbar click into deletion."""
        self.attach()
        self.backend.settings.auth_clear_packet_history = False
        self.window._show_packet_tracking_page()
        cast(ActionButton, self.packets.clear_histories_button).click()
        popover = self.packets._clear_histories_popover.popover
        self.assertIsInstance(popover, PacketHistoryDeletePopover)
        self.backend.clear_packet_histories.assert_not_called()
        delete = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Delete')
        delete.click()
        self.backend.clear_packet_histories.assert_called_once_with()
        self.backend.clear_packet_histories.side_effect = OSError('clear unavailable')
        self.window._clear_packet_histories()
        self.assertEqual(self.page._status.text(), 'clear unavailable')

    def test_lock_and_packet_navigation_retire_the_shell_owned_authentication_prompt(self) -> None:
        """A pending deletion prompt cannot survive locking or navigation and act on hidden session content."""
        self.attach()
        for lock in (False, True):
            with self.subTest(lock=lock):
                self.window._show_packet_tracking_page()
                cast(ActionButton, self.packets.clear_histories_button).click()
                popover = cast(ActionAuthenticationPopover, self.window._action_authentication_popover)
                self.assertTrue(popover.isVisible())
                if lock:
                    self.window.lock()
                    self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
                else:
                    self.packets.close_requested.emit()
                    self.assertIs(self.window._stack.currentWidget(), self.page)
                self.assertIsNone(self.window._action_authentication_popover)
                self.assertFalse(popover.isVisible())
                self.assertTrue(self.packets.isEnabled())
                self.backend.clear_packet_histories.assert_not_called()

    def test_local_input_restarts_the_timer_only_for_an_unlocked_backend(self) -> None:
        """Record keyboard and pointer activity while ignoring display events and locked input."""
        input_types = (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress, QEvent.Type.MouseMove,
                       QEvent.Type.Wheel, QEvent.Type.TouchBegin)
        for event_type in input_types:
            self.window.eventFilter(self.page, QEvent(event_type))
        self.backend.note_user_activity.assert_not_called()

        self.attach()
        self.backend.note_user_activity.reset_mock()
        for event_type in input_types:
            with self.subTest(event_type=event_type):
                self.window.eventFilter(self.page, QEvent(event_type))
        self.assertEqual(self.backend.note_user_activity.call_count, len(input_types))
        self.window.eventFilter(self.page, QEvent(QEvent.Type.UpdateRequest))
        self.assertEqual(self.backend.note_user_activity.call_count, len(input_types))

        self.window.lock()
        self.backend.note_user_activity.reset_mock()
        for event_type in input_types:
            self.window.eventFilter(self.page, QEvent(event_type))
        self.backend.note_user_activity.assert_not_called()

    def test_expired_auto_lock_queues_remote_lock_once_and_requires_password_again(self) -> None:
        """Lock both endpoints through the normal request path and restart only on unlock."""
        self.attach()
        self.backend.auto_lock_due.return_value = True
        self.backend.note_user_activity.reset_mock()
        self.window._poll_process_health()
        self.backend.queue_receiver_lock_screen.assert_called_once_with()
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertEqual(self.window._login_page._status.text(), 'Locked')
        self.window._poll_process_health()
        self.backend.queue_receiver_lock_screen.assert_called_once_with()
        self.backend.auto_lock_due.assert_called_once_with()
        self.backend.note_user_activity.assert_not_called()

        self.window._login_unlocked(self.master_key)
        self.backend.note_user_activity.assert_called_once_with()
        self.assertIs(self.window._stack.currentWidget(), self.page)

    def test_health_poll_applies_packet_events_latest_failure_and_batch_acknowledgements(self) -> None:
        """Worker snapshots affect the correct packet history and latest status without fabricating events."""
        self.attach()
        self.backend.drain_packet_tracking_events.return_value = [self.live_packet()]
        self.backend.take_packet_tracking_history_cleared.return_value = True
        self.backend.drain_process_failures.return_value = ['earlier', 'latest']
        self.backend.drain_traffic_masking_batch_acks.return_value = ['batch-7', 'batch-9']
        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.EphemeralMsgLogMixin.clear_sent_traffic_masking_cancel_buttons') as acknowledge:
            self.window._poll_process_health()
        self.assertTrue(self.packets.has_live_events())
        self.assertEqual(self.page._status.text(), 'latest')
        acknowledge.assert_called_once_with(['batch-7', 'batch-9'])
        self.backend.drain_process_failures.return_value = []
        self.backend.drain_traffic_masking_batch_acks.return_value = []
        self.backend.take_packet_tracking_history_cleared.return_value = False
        self.window._poll_process_health()
        self.assertEqual(self.page._status.text(), 'latest')
        self.assertTrue(self.packets.has_live_events())

    def test_exit_delivery_defers_close_until_acknowledgement_then_notifies_embedding_host(self) -> None:
        """A WIPE acknowledgement records the request before the embedding host is notified."""
        self.attach()
        completed = QSignalSpy(self.window.exit_delivery_completed)
        self.window._poll_process_health()
        self.backend.poll_scheduled_messages.assert_called_once_with()
        self.backend.poll_scheduled_messages.reset_mock()

        self.page.exit_requested.emit()
        self.assertFalse(self.window.close())
        self.assertTrue(self.window.isVisible())
        self.window._poll_process_health()
        self.backend.poll_scheduled_messages.assert_not_called()
        self.window._poll_exit_delivery()
        self.assertEqual(self.window._exit_poll_count, 1)
        self.assertEqual(completed.count(), 0)
        self.backend.queues.to_process_monitor.put(MonitorQueueSignal.WIPE)
        self.window._poll_exit_delivery()
        self.assertTrue(self.window.wipe_requested)
        self.assertEqual(completed.count(), 1)
        self.assertFalse(self.window.isVisible())
        self.assertFalse(self.window._exit_timer.isActive())
        self.assertFalse(self.window._exit_in_progress)
        self.backend.stop_processes.assert_called_once_with()
        self.window._poll_process_health()
        self.backend.poll_scheduled_messages.assert_not_called()

    def test_normal_exit_acknowledgement_never_requests_a_wipe(self) -> None:
        """An EXIT acknowledgement closes once and cannot become destructive Receiver cleanup."""
        self.attach()
        completed = QSignalSpy(self.window.exit_delivery_completed)
        self.page.exit_requested.emit()
        self.backend.queues.to_process_monitor.put(MonitorQueueSignal.EXIT)
        self.window._poll_exit_delivery()
        self.assertFalse(self.window.wipe_requested)
        self.assertFalse(self.window.isVisible())
        self.assertEqual(completed.count(), 1)
        self.backend.stop_processes.assert_called_once_with()

    def test_exit_delivery_timeout_and_missing_backend_both_retire_the_owned_timer(self) -> None:
        """Absent acknowledgements cannot keep the shell open indefinitely or leave exit callbacks active."""
        self.attach()
        self.page.exit_requested.emit()
        for _ in range(100):
            self.window._poll_exit_delivery()
        self.assertFalse(self.window.isVisible())
        self.assertFalse(self.window._exit_timer.isActive())
        self.assertFalse(self.window.wipe_requested)
        self.window._backend = None
        self.window._poll_exit_delivery()
        self.window._exit_timer.start()
        self.window.stop_runtime_timers()
        self.assertFalse(self.window._exit_timer.isActive())
