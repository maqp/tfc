"""Test Receiver shell authentication, event ordering, workflow routing and shutdown.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import tempfile
import threading
import unittest

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch, PropertyMock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QEventLoop, QRect, QTimer
from PySide6.QtTest import QSignalSpy
from PySide6.QtGui import QCloseEvent, QGuiApplication, QIcon
from PySide6.QtWidgets import QApplication, QLabel

from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupRequest
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, SerialInterfaceError, SoftError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent
from src.common.statics import MonitorQueueSignal, ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes
from src.database.db_masterkey import MasterKey
from src.gui.common.accent_settings import load_cached_accent_color, save_cached_accent_color
from src.gui.common.theme.colors import ACCENT
from src.gui.common.widgets.dialogs import AboutPopover, ChangeMasterPasswordPopover
from src.gui.common.widgets.gateway_info import InfoLine
from src.gui.receiver.application_shell.password_change import ReceiverPasswordChangeFailure
from src.gui.receiver.application_shell.whois_notification import WhoisNotification
from src.gui.receiver.application_shell.window_shell import ReceiverWindowShell
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, FileReceptionDisplay, FileTransferDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.event_models import (
    ReceiverContactStatusEvent,
    ReceiverConversationEvent,
    ReceiverEmptyLogEvent,
    ReceiverHistoryLoadEvent,
)
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.main_window.conversation_pane.ratchet_catchup_popover import RatchetCatchupPopover
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_dialogs import PSKImportWarningDialog
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverWindowShell(unittest.TestCase):
    """Use real pages and Qt signals, with backend/process/disk boundaries isolated."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive for owned pages and modeless surfaces."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Construct an unauthenticated shell without touching the user's databases or cache."""
        self.directory = tempfile.TemporaryDirectory()
        self.cache = Path(self.directory.name) / 'receiver.json'
        self.cache_patch = patch('src.gui.receiver.application_shell.window_shell.RECEIVER_GUI_SETTINGS_PATH', self.cache)
        self.cache_patch.start()
        self.addCleanup(self.cache_patch.stop)
        self.arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX,
                                             BoolLocalTest(False), BoolDataDiodeSockets(False), BoolQubes(False))
        with patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=True):
            self.window = ReceiverWindowShell(self.arguments)
        self.window.show()
        self.app.processEvents()
        self.page = self.window._conversation_page
        self.backend = self.make_backend()
        self.master_key = Mock(spec=MasterKey)
        self.master_key.authenticate_password.return_value = True
        self.alice = str(WindowUID.for_contact(create_contact()))
        self.bob = str(WindowUID.for_contact(create_contact('Bob')))
        self.rows = [ConversationDisplay(self.alice, 'Alice', 'contact', '', True),
                     ConversationDisplay(self.bob, 'Bob', 'contact', '', True)]
        self.backend.list_conversations.return_value = self.rows
        self.timestamp = datetime(2026, 1, 2, 12)

    def tearDown(self) -> None:
        """Stop callbacks before disposing of the shell and every owned page."""
        self.window.stop_runtime_timers()
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.directory.cleanup()

    @staticmethod
    def make_backend() -> Mock:
        """Prepare an idle typed backend boundary with explicit empty queues and catalog data."""
        backend = Mock(spec=ReceiverBackend)
        backend.settings = Mock(message_text_contrast=35, program_id=ProgramID.RX,
                                require_resends=True, new_message_notify_duration=1.0)
        backend.gateway.settings.settings_reset_warning = ''
        backend.list_profiles.return_value = []
        backend.list_conversations.return_value = []
        backend.list_all_conversations.side_effect = lambda: backend.list_conversations()
        backend.conversation_profile_ids.return_value = {}
        backend.conversation_by_uid.return_value = None
        backend.drain_conversation_moves.return_value = []
        backend.load_message_history.return_value = []
        for name in ('screen_reset_events', 'confirmation_code_clears', 'accent_colors', 'profile_address_scopes',
                     'contact_address_scopes', 'group_id_scopes', 'system_events', 'conversation_events', 'message_history_load_events',
                     'message_search_events', 'empty_log_events', 'file_reception_progress', 'packet_tracking_events', 'passthrough_directories',
                     'contact_psk_import_requests', 'psk_import_warnings', 'contact_status_events', 'ratchet_catchup_events',
                     'profile_status_events', 'whois_group_member_events', 'whois_group_id_events', 'group_notifications'):
            getattr(backend, 'drain_' + name).return_value = []
        for name in ('process_monitor_signal', 'file_transfer_updates', 'latest_profile_selection', 'latest_window_selection'):
            getattr(backend, 'drain_' + name).return_value = None
        for name in ('has_lock_screen_request', 'has_screen_clear_request', 'cache_pending_local_key_datagrams',
                     'has_local_key_setup_completion', 'drain_master_password_change_requests', 'drain_packet_tracking_history_clear'):
            getattr(backend, name).return_value = False
        return backend

    def attach_backend(self) -> None:
        """Attach a real conversation page while leaving periodic polling stopped."""
        self.window._backend = self.backend
        self.window._master_key = self.master_key
        self.page.set_backend(self.backend)
        self.window._stack.setCurrentWidget(self.page)

    def packet(self, packet_id: int, status=PacketStatus.CORRUPT) -> PacketTrackingEvent:
        """Create a live Receiver blocker independent of another packet's identity."""
        return PacketTrackingEvent(PacketDirection.RECEIVER_FROM_RELAY, status, self.timestamp, packet_id)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_page_graph_is_locked_and_timers_cannot_start_backend_work(self) -> None:
        """Constructed pages share one shell; no authenticated backend or worker exists yet."""
        self.assertEqual(self.window.windowTitle(), 'TFC - Receiver')
        self.assertEqual(self.window._stack.count(), 5)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertIsNone(self.window.backend)
        self.assertFalse(self.window.backend_starting)
        self.assertFalse(self.window.wipe_requested)
        self.assertIsNone(self.window._master_key)
        self.assertFalse(self.window._local_key_setup_active)
        for timer, interval in ((self.window._process_monitor_timer, 100), (self.window._conversation_refresh_timer, 250),
                                (self.window._whois_poll_timer, 100), (self.window._packet_warning_blink_timer, 650)):
            with self.subTest(interval=interval):
                self.assertIs(timer.parent(), self.window)
                self.assertEqual(timer.interval(), interval)
                self.assertFalse(timer.isActive())
        self.window._poll_process_monitor()
        self.window._refresh_conversation_state()
        self.window._refresh_packet_warning()
        with patch('src.gui.receiver.application_shell.window_shell.application_icon', return_value=QIcon()):
            self.window._configure_window()

        screen = Mock()
        screen.availableGeometry.return_value = QRect(1920, 0, 1920, 1040)
        screen.geometry.return_value = QRect(1920, 0, 1920, 1080)
        arguments = replace(self.arguments, qubes=BoolQubes(True))
        with (patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=True),
              patch.object(QGuiApplication, 'screenAt', return_value=screen)):
            window = ReceiverWindowShell(arguments)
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

    def test_authenticated_accent_cache_updates_only_latest_value_and_reaches_both_pages(self) -> None:
        """Cache only the latest authenticated color and send it to both pages."""
        self.window._apply_accent_colors([])
        self.assertFalse(self.cache.exists())
        self.window._apply_accent_colors(['#112233', '#AABBCC'])
        self.assertEqual(load_cached_accent_color(self.cache), '#aabbcc')
        self.assertEqual(self.window._accent_color, '#aabbcc')
        self.assertEqual(self.page._accent_color, '#aabbcc')
        self.assertEqual(self.window._packet_tracking_page._tables[0]._model._accent_color, '#aabbcc')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_about_and_psk_warning_signals_open_owned_surfaces_without_duplicates(self) -> None:
        """Repeated worker warnings reuse one dialog and stale completion cannot clear a replacement."""
        self.window._login_page.about_requested.emit()
        self.assertTrue(any(dialog.isVisible() for dialog in self.window.findChildren(AboutPopover)))
        self.window._show_psk_import_warning()
        first = self.window._psk_import_warning_dialog
        self.assertIsInstance(first, PSKImportWarningDialog)
        self.window._show_psk_import_warning()
        self.assertIs(self.window._psk_import_warning_dialog, first)
        self.window._clear_psk_import_warning(first, 0)
        self.window._show_psk_import_warning()
        second = self.window._psk_import_warning_dialog
        self.assertIsInstance(second, PSKImportWarningDialog)
        first.close()
        self.assertIs(self.window._psk_import_warning_dialog, second)
        second.close()
        self.assertIsNone(self.window._psk_import_warning_dialog)

    def test_packet_page_signals_select_exact_page_focus_blocker_and_return_to_conversations(self) -> None:
        """Page transitions acknowledge only the blockers already displayed to the user."""
        self.attach_backend()
        packets = self.window._packet_tracking_page
        self.page.connection_view_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), packets)
        packets.close_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), self.page)
        packets.apply_events([self.packet(41)])
        self.window._refresh_packet_warning()
        self.assertTrue(self.window._packet_warning_active)
        self.page.connection_view_requested.emit()
        self.app.processEvents()
        self.assertEqual(packets.blocking_packet_keys(), {'packet:41'})
        self.assertEqual(self.window._acknowledged_packet_warning_keys, {'packet:41'})
        self.assertFalse(self.window._packet_warning_active)
        self.assertEqual(packets._tables[0].currentIndex().row(), 0)
        packets.close_requested.emit()
        self.assertIs(self.window._stack.currentWidget(), self.page)

    def test_packet_details_refresh_on_diode_page_and_close_returns_to_packets(self) -> None:
        """Display current backend connection details on the owned configuration page."""
        self.window._show_data_diode_page()
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.attach_backend()
        self.window._show_packet_tracking_page()
        packets = self.window._packet_tracking_page
        with patch('src.gui.receiver.application_shell.window_shell.gateway_info_lines',
                   return_value=[InfoLine('Connection', 'Local testing socket')]) as info:
            self.backend.gateway.settings.local_test_output = None
            self.backend.gateway.settings.local_test_input = None
            self.backend.gateway.settings.local_test_interfaces = []
            self.backend.gateway.settings.serial_interfaces = []
            self.backend.gateway.settings.serial_baudrate = 19200
            self.backend.gateway.settings.serial_error_correction = 5
            packets.configure_diode_requested.emit()
            diode = self.window._data_diode_page
            self.assertIs(self.window._stack.currentWidget(), diode)
            info.assert_called_once_with(self.backend.gateway)
            self.assertEqual(diode._details_form.rowCount(), 1)
            self.assertIn('Local testing socket', [label.text() for label in diode.findChildren(QLabel)])
            self.window.resize(1200, 800)
            self.app.processEvents()
            self.assertTrue(diode.isVisible())
            diode.back_requested.emit()
            self.assertIs(self.window._stack.currentWidget(), packets)
            packets.configure_diode_requested.emit()
            self.assertEqual(diode._details_form.rowCount(), 1)
            diode.back_requested.emit()
            packets.close_requested.emit()
            self.assertIs(self.window._stack.currentWidget(), self.page)
            self.assertFalse(diode.isVisible())

    def test_packet_warning_acknowledgement_expires_with_blocker_and_new_packets_warn_again(self) -> None:
        """Acknowledging Alice's packet cannot suppress a different or subsequently reappearing blocker."""
        self.attach_backend()
        packets = self.window._packet_tracking_page
        self.window._toggle_packet_warning_blink()
        packets.apply_events([self.packet(41)])
        self.window._refresh_packet_warning()
        self.assertTrue(self.window._packet_warning_blink_timer.isActive())
        self.assertTrue(self.window._packet_warning_blink_on)
        self.window._packet_warning_blink_timer.timeout.emit()
        self.assertFalse(self.window._packet_warning_blink_on)
        self.window._set_packet_warning_active(True)
        self.window._acknowledge_packet_warning()
        self.assertFalse(self.window._packet_warning_blink_timer.isActive())
        self.window._refresh_packet_warning()
        self.assertFalse(self.window._packet_warning_active)
        packets.apply_events([self.packet(42)])
        self.window._refresh_packet_warning()
        self.assertTrue(self.window._packet_warning_active)
        self.backend.settings.require_resends = False
        self.window._refresh_packet_warning()
        self.assertTrue(self.window._packet_warning_active)
        packets.apply_events([self.packet(41, PacketStatus.RECEIVED), self.packet(42, PacketStatus.RECEIVED)])
        self.window._refresh_packet_warning()
        self.assertFalse(self.window._packet_warning_active)
        self.assertEqual(self.window._acknowledged_packet_warning_keys, set())
        self.backend.settings.require_resends = True
        packets.apply_events([self.packet(41)])
        self.window._refresh_packet_warning()
        self.assertTrue(self.window._packet_warning_active)
        self.window.stop_runtime_timers()
        self.assertFalse(self.window._packet_warning_blink_timer.isActive())

    def test_lock_hides_authenticated_pages_and_surfaces_and_preserves_page_for_unlock(self) -> None:
        """Lock cannot expose dialogs or notifications and repeated requests cannot replace the retained page."""
        self.window.lock()
        self.assertIsNone(self.window._locked_widget)
        self.attach_backend()
        self.window._show_packet_tracking_page()
        self.window._show_psk_import_warning()
        self.page.open_change_master_password_popover()
        notification = WhoisNotification('Alice private lookup', self.window)
        self.window._whois_notification = notification
        notification.show()
        self.page.lock_requested.emit()
        self.assertIs(self.window._locked_widget, self.window._packet_tracking_page)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertEqual(self.window._login_page._status.text(), 'Locked')
        self.assertIn(ACCENT, self.window.styleSheet())
        self.assertFalse(notification.isVisible())
        self.assertIsNone(self.window._psk_import_warning_dialog)
        self.assertIsNone(self.page._change_master_password_popover)
        self.window.lock()
        self.assertIs(self.window._locked_widget, self.window._packet_tracking_page)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_login_signal_starts_exact_backend_before_exposing_content_and_timers(self) -> None:
        """The authenticated key/launch profile reach creation once and cached theme precedes page exposure."""
        save_cached_accent_color(self.cache, '#112233')
        order = []
        self.backend.start_processes.side_effect = lambda: order.append('workers')
        self.window._stack.currentChanged.connect(lambda _index: order.append(self.page._accent_color))
        with (patch('src.gui.receiver.application_shell.window_shell.ReceiverBackend.create', return_value=self.backend) as create,
              patch.object(self.window._packet_tracking_page, 'load_persisted_rows') as load):
            self.window._login_page.unlocked.emit(self.master_key)
        create.assert_called_once_with(self.arguments, self.master_key)
        load.assert_called_once_with(ProgramID.RX)
        self.assertEqual(order, ['workers', '#112233'])
        self.assertIs(self.window.backend, self.backend)
        self.assertIs(self.window._master_key, self.master_key)
        self.assertIs(self.window._stack.currentWidget(), self.page)
        for timer in (self.window._process_monitor_timer, self.window._conversation_refresh_timer, self.window._whois_poll_timer):
            self.assertTrue(timer.isActive())
        self.window.stop_runtime_timers()
        self.backend.reset_mock()
        self.window._process_monitor_timer.timeout.emit()
        self.backend.drain_process_monitor_signal.assert_called_once_with()
        self.window._conversation_refresh_timer.timeout.emit()
        self.backend.reload_database_state.assert_called_once_with()
        self.window._whois_poll_timer.timeout.emit()
        self.backend.drain_whois_group_member_events.assert_called_once_with()

    def test_startup_failures_leave_login_recoverable_and_stop_partially_created_workers(self) -> None:
        """Both backend creation and process-start failures discard authenticated shell state."""
        for failure_at in ('create', 'start'):
            with self.subTest(failure_at=failure_at):
                self.backend.start_processes.side_effect = OSError('worker unavailable') if failure_at == 'start' else None
                with patch('src.gui.receiver.application_shell.window_shell.ReceiverBackend.create',
                           side_effect=OSError('database unavailable') if failure_at == 'create' else None,
                           return_value=self.backend):
                    self.window._login_unlocked(self.master_key)
                self.assertIsNone(self.window.backend)
                self.assertIsNone(self.window._master_key)
                self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
                self.assertIn('Backend startup failed:', self.window._login_page._status.text())
                self.assertFalse(self.window._process_monitor_timer.isActive())
        self.backend.stop_processes.assert_called_once_with()

    def test_local_receiver_can_close_while_backend_creation_waits_for_relay(self) -> None:
        """Closing the login page while Relay is unavailable leaves no Receiver processes to start."""
        self.window._launch_arguments = replace(self.arguments, local_test=BoolLocalTest(True))
        creating = threading.Event()
        release  = threading.Event()
        self.addCleanup(release.set)

        def wait_for_relay(*_args: object) -> Mock:
            """Hold the backend result until the user has closed Receiver."""
            creating.set()
            if not release.wait(5):
                raise TimeoutError('The GUI did not return from backend startup.')
            return self.backend

        with patch.object(ReceiverBackend, 'create', side_effect=wait_for_relay) as create:
            self.window._login_page.unlocked.emit(self.master_key)
            self.assertTrue(creating.wait(5))
            self.assertTrue(self.window.backend_starting)
            self.assertIsNone(self.window.backend)
            self.window._login_page.unlocked.emit(self.master_key)
            self.window.lock()
            self.assertIs(self.window._stack.currentWidget(), self.window._login_page)

            signals = self.window._startup_signals
            assert signals is not None
            started = QSignalSpy(signals.started)
            loop    = QEventLoop()
            signals.started.connect(loop.quit)
            self.assertTrue(self.window.close())
            self.assertFalse(self.window.backend_starting)
            release.set()
            QTimer.singleShot(5000, loop, loop.quit)
            loop.exec()

        self.assertEqual(started.count(), 1)
        self.assertFalse(self.window.backend_starting)
        self.assertIsNone(self.window.backend)
        create.assert_called_once_with(self.window._launch_arguments, self.master_key)
        self.backend.start_processes.assert_not_called()

    def test_local_receiver_reports_background_startup_failure_on_the_login_page(self) -> None:
        """A failed loopback startup clears Receiver's authenticated state and allows a retry."""
        self.window._launch_arguments = replace(self.arguments, local_test=BoolLocalTest(True))
        release = threading.Event()
        self.addCleanup(release.set)

        def fail_after_release(*_args: object) -> None:
            """Release the startup error after the test connects its Qt callback."""
            if not release.wait(5):
                raise TimeoutError('The test did not release backend startup.')
            raise OSError('loopback socket unavailable')

        with patch.object(ReceiverBackend, 'create', side_effect=fail_after_release):
            self.window._login_page.unlocked.emit(self.master_key)
            signals = self.window._startup_signals
            assert signals is not None
            loop = QEventLoop()
            signals.failed.connect(loop.quit)
            release.set()
            QTimer.singleShot(5000, loop, loop.quit)
            loop.exec()

        self.assertFalse(self.window.backend_starting)
        self.assertIsNone(self.window._master_key)
        self.assertIsNone(self.window.backend)
        self.assertTrue(self.window._login_page._unlock_button.isEnabled())
        self.assertEqual(self.window._login_page._status.text(),
                         'Backend startup failed: loopback socket unavailable')

    def test_local_receiver_recovers_when_its_startup_thread_cannot_start(self) -> None:
        """Restore the login form when there is no thread to report the startup result."""
        self.window._launch_arguments = replace(self.arguments, local_test=BoolLocalTest(True))
        with patch.object(threading.Thread, 'start', side_effect=RuntimeError('could not start thread')):
            self.window._login_page.unlocked.emit(self.master_key)

        self.assertFalse(self.window.backend_starting)
        self.assertIsNone(self.window._master_key)
        self.assertTrue(self.window._login_page._unlock_button.isEnabled())
        self.assertIn('could not start thread', self.window._login_page._status.text())

    def test_receiver_ignores_a_startup_error_delivered_after_close(self) -> None:
        """Leave the closed login page alone when a delayed startup failure arrives."""
        self.assertTrue(self.window.close())
        self.window._backend_start_failed(OSError('late startup error'))
        self.assertEqual(self.window._login_page._status.text(), '')

    def test_critical_startup_failure_displays_serial_error_reason(self) -> None:
        """Retain fatal backend diagnostics when launching without a terminal."""
        def fail_create(*_args):
            """Raise a fatal startup error without creating a backend."""
            raise CriticalError('No serial interface was found.')

        with (patch('src.gui.receiver.application_shell.window_shell.ReceiverBackend.create', side_effect=fail_create),
              patch('builtins.print')):
            self.window._login_unlocked(self.master_key)

        self.assertIsNone(self.window.backend)
        self.assertIsNone(self.window._master_key)
        self.assertEqual(self.window._login_page._status.text(),
                         'Backend startup failed: No serial interface was found.')

    def test_serial_startup_error_opens_shared_popup_and_allows_retry(self) -> None:
        def fail_create(*_args):
            """Raise the serial failure that should appear in the shared popup."""
            raise SerialInterfaceError(SerialInterfaceError.OPEN_FAILED)

        with (patch('src.gui.receiver.application_shell.window_shell.ReceiverBackend.create', side_effect=fail_create),
              patch('builtins.print')):
            self.window._login_unlocked(self.master_key)
        self.assertIsNone(self.window.backend)
        self.assertIsNone(self.window._master_key)
        dialog = self.window._serial_monitor._dialog
        assert dialog is not None
        self.assertEqual(dialog.message.text(), SerialInterfaceError.OPEN_FAILED)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)

    def test_unlock_restores_cached_theme_before_previous_page_and_refreshes_without_new_backend(self) -> None:
        """Unlocking packet history keeps the authenticated backend rather than creating a second session."""
        self.attach_backend()
        self.window._show_packet_tracking_page()
        self.window.lock()
        save_cached_accent_color(self.cache, '#aabbcc')
        order = []
        self.window._stack.currentChanged.connect(lambda _index: order.append(self.page._accent_color))
        with (patch('src.gui.receiver.application_shell.window_shell.ReceiverBackend.create') as create,
              patch.object(self.window, '_refresh_conversation_state', wraps=self.window._refresh_conversation_state) as refresh):
            self.window._login_page.unlocked.emit(self.master_key)
        self.assertEqual(order, ['#aabbcc'])
        self.assertIs(self.window._stack.currentWidget(), self.window._packet_tracking_page)
        self.assertIsNone(self.window._locked_widget)
        create.assert_not_called()
        refresh.assert_called_once_with()

    def test_password_request_requires_session_and_valid_current_password_before_any_worker_change(self) -> None:
        """Rejected authentication cannot start rekeying or stop the active session's timers."""
        with patch.object(self.window._password_change_flow, 'start') as start:
            self.window._change_master_password('old', 'new')
            self.window._backend = self.backend
            self.window._change_master_password('old', 'new')
            self.attach_backend()
            self.page.open_change_master_password_popover()
            popover = self.page._change_master_password_popover
            self.assertIsInstance(popover, ChangeMasterPasswordPopover)
            self.master_key.authenticate_password.return_value = False
            self.page.change_master_password_requested.emit('wrong', 'new')
            self.master_key.authenticate_password.assert_called_once_with('wrong')
            self.assertIn('Invalid current password', popover._status.text())

            self.master_key.authenticate_password.side_effect = SoftError('Not enough available RAM to derive the master key.')
            self.page.change_master_password_requested.emit('current', 'new')
            self.assertIn('Not enough available RAM', popover._status.text())

            start.assert_not_called()
            self.backend.stop_processes.assert_not_called()

    def test_password_change_starts_once_stops_polling_and_routes_progress_and_cancel(self) -> None:
        """Signals retain their exact passwords and repeated submissions cannot launch a second worker."""
        self.attach_backend()
        self.window._start_receiver_timers()
        self.page.open_change_master_password_popover()
        popover = self.page._change_master_password_popover
        self.assertIsInstance(popover, ChangeMasterPasswordPopover)
        with patch.object(self.window._password_change_flow, 'start') as start:
            self.page.change_master_password_requested.emit('current', 'replacement')
            start.assert_called_once_with(self.backend, 'current', 'replacement')
        self.assertFalse(self.window._conversation_refresh_timer.isActive())
        self.assertIn('Changing Receiver master password', '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))
        self.window._password_change_flow.progress.emit('Rekeying Alice database')
        self.assertIn('Rekeying Alice database', popover._status.text())
        with patch.object(type(self.window._password_change_flow), 'running', new_callable=PropertyMock, return_value=True):
            with patch.object(self.window._password_change_flow, 'start') as start:
                self.page.change_master_password_requested.emit('current', 'other')
                start.assert_not_called()
        self.assertIn('already in progress', '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))
        self.page.change_master_password_canceled.emit()
        self.assertIn('Master password change canceled', '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))

    def test_password_completion_activates_exact_replacement_and_reports_success(self) -> None:
        """Worker completion changes both backend and key before polling resumes."""
        self.attach_backend()
        replacement = self.make_backend()
        replacement_key = Mock(spec=MasterKey)
        self.window._password_change_flow.completed.emit(replacement_key, replacement)
        replacement.start_processes.assert_called_once_with()
        self.assertIs(self.window.backend, replacement)
        self.assertIs(self.window._master_key, replacement_key)
        self.assertIs(self.page._backend, replacement)
        self.assertTrue(self.window._process_monitor_timer.isActive())
        self.assertIn('Changed Receiver master password.', '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))

    def test_failed_replacement_activation_stops_backend_and_keeps_authenticated_content_hidden(self) -> None:
        """A failed worker restart must not publish a success message or retain an active key."""
        self.attach_backend()
        self.backend.start_processes.side_effect = RuntimeError('restart unavailable')
        self.window._password_change_flow.completed.emit(self.master_key, self.backend)
        self.backend.stop_processes.assert_called_once_with()
        self.assertIsNone(self.window.backend)
        self.assertIsNone(self.window._master_key)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertIn('Backend restart failed: restart unavailable', self.window._login_page._status.text())
        self.assertNotIn('Changed Receiver master password.', '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))

    def test_password_completion_while_locked_requires_replacement_key_before_unlock(self) -> None:
        """Keep the retained page hidden and bind subsequent authentication to the new key."""
        self.attach_backend()
        self.window._show_packet_tracking_page()
        with patch.object(type(self.window._password_change_flow), 'running', new_callable=PropertyMock, return_value=True):
            self.window.lock()
        self.assertFalse(self.window._login_page.isEnabled())

        replacement     = self.make_backend()
        replacement_key = Mock(spec=MasterKey)
        self.window._password_change_flow.completed.emit(replacement_key, replacement)

        replacement.start_processes.assert_called_once_with()
        self.assertIs(self.window.backend, replacement)
        self.assertIs(self.window._master_key, replacement_key)
        self.assertIs(self.page._backend, replacement)
        self.assertIs(self.window._login_page._locked_master_key, replacement_key)
        self.assertTrue(self.window._login_page.isEnabled())
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertIs(self.window._locked_widget, self.window._packet_tracking_page)
        self.assertTrue(self.window._process_monitor_timer.isActive())

        self.window._login_page.unlocked.emit(replacement_key)
        self.assertIs(self.window._stack.currentWidget(), self.window._packet_tracking_page)
        self.assertIsNone(self.window._locked_widget)
        replacement.start_processes.assert_called_once_with()

    def test_password_failure_recovery_resumes_usable_backend_or_fails_closed(self) -> None:
        """Recovered backend/key pairs remain associated; unrecoverable failures expose only login."""
        self.attach_backend()
        self.page.open_change_master_password_popover()
        popover = self.page._change_master_password_popover
        self.assertIsInstance(popover, ChangeMasterPasswordPopover)
        recovered = self.make_backend()
        key = Mock(spec=MasterKey)
        self.window._password_change_flow.failed.emit(ReceiverPasswordChangeFailure('disk full', key, recovered))
        self.assertIs(self.window.backend, recovered)
        self.assertIs(self.window._master_key, key)
        self.assertIn('disk full', popover._status.text())
        self.assertIn('Master password change failed: disk full', '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))
        self.window._password_change_flow.failed.emit(ReceiverPasswordChangeFailure('output unavailable', key, None))
        recovered.stop_processes.assert_called_once_with()
        self.assertIsNone(self.window.backend)
        self.assertIsNone(self.window._master_key)
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.assertIn('output unavailable', self.window._login_page._status.text())
        recovered.start_processes.side_effect = OSError('restart failed')
        self.window._password_change_flow.failed.emit(ReceiverPasswordChangeFailure('rekey failed', key, recovered))
        self.assertIsNone(self.window.backend)
        self.assertIn('rekey failed', self.window._login_page._status.text())

    def test_refresh_lock_request_and_locked_state_do_not_drain_private_display_events(self) -> None:
        """Private messages remain queued while unauthenticated, including the tick receiving a lock command."""
        self.attach_backend()
        self.backend.has_lock_screen_request.return_value = True
        self.window._refresh_conversation_state()
        self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
        self.backend.drain_conversation_events.assert_not_called()
        self.backend.has_lock_screen_request.return_value = False
        self.window._refresh_conversation_state()
        self.backend.drain_conversation_events.assert_not_called()
        self.backend.reload_database_state.assert_not_called()
        self.backend.drain_passthrough_directories.assert_not_called()

    def test_ratchet_prompt_waits_for_unlock_and_is_dismissed_on_lock(self) -> None:
        """Keep the contact-specific prompt inside the authenticated conversation page."""
        self.attach_backend()
        self.window.lock()
        request = RatchetCatchupRequest(b'request', bytes.fromhex(self.alice), 'Alice', 50_000, 1, False)
        self.backend.drain_ratchet_catchup_events.return_value = [request]

        self.window._refresh_conversation_state()
        self.backend.drain_ratchet_catchup_events.assert_not_called()

        self.window._login_unlocked(self.master_key)
        popover = self.page.findChild(RatchetCatchupPopover)
        assert popover is not None
        self.assertTrue(popover.isVisible())
        self.backend.drain_ratchet_catchup_events.assert_called_once_with()

        self.window.lock()
        self.assertFalse(popover.isVisible())
        self.backend.reply_to_ratchet_catchup.assert_called_once_with(request.request_id, False)

    def test_refresh_applies_reloaded_identity_before_latest_selection_history_and_workflows(self) -> None:
        """Bob's selected transcript/history cannot be displayed under Alice during one coherent refresh."""
        self.attach_backend()
        self.page.set_active_window(bytes.fromhex(self.alice))
        message = MessageDisplay(self.timestamp, 'Bob', 'Bob only live message', False, False, False)
        self.backend.drain_conversation_events.return_value = [ReceiverConversationEvent(self.bob, message)]
        self.backend.drain_system_events.return_value = [replace(message, sender='System', content='authenticated notice', system=True)]
        self.backend.drain_latest_window_selection.return_value = bytes.fromhex(self.bob)
        self.backend.drain_message_history_load_events.return_value = [ReceiverHistoryLoadEvent(self.bob, 13)]
        self.backend.load_message_history.return_value = [replace(message, content='Bob stored history')]
        profile = nick_to_profile_pub_key('Work')
        self.backend.drain_latest_profile_selection.return_value = profile
        self.backend.drain_profile_address_scopes.return_value = ['nowhere', 'profile_list']
        self.backend.drain_contact_address_scopes.return_value = ['nowhere', 'conversation_window']
        self.backend.drain_group_id_scopes.return_value = ['contact_list']
        self.backend.drain_master_password_change_requests.return_value = True
        self.backend.drain_contact_psk_import_requests.return_value = [self.alice, self.bob]
        self.backend.drain_psk_import_warnings.return_value = [True]
        self.backend.drain_contact_status_events.return_value = [ReceiverContactStatusEvent(self.timestamp, self.bob, True)]
        self.backend.drain_file_transfer_updates.return_value = [FileTransferDisplay('bob.txt', '2 KB', 'Bob', '50%', .5, self.bob)]
        self.backend.drain_file_reception_progress.return_value = [FileReceptionDisplay('bob-transfer', self.bob, 'Bob', 'bob.txt', '2 KB', .5, 1, 2)]
        order = []
        self.backend.reload_database_state.side_effect = lambda: order.append('reload')
        self.backend.select_profile_from_transmitter.side_effect = lambda _profile: order.append('profile')
        # PyCharm's patch inspection misses this method inherited from the PSK flow.
        # noinspection PyUnresolvedReferences
        with patch.object(self.page, 'open_contact_psk_import_for_uid') as psk:
            self.window._refresh_conversation_state()
        psk.assert_called_once_with(self.bob)
        self.assertEqual(order, ['reload', 'profile'])
        self.backend.select_profile_from_transmitter.assert_called_once_with(profile)
        self.backend.load_message_history.assert_called_once_with(self.bob, 13, since=None)
        self.assertEqual(self.page._conversation_state.active_uid, self.bob)
        self.assertEqual(self.page._conversation_title.text(), 'Bob')
        self.assertIn('Bob only live message', self.page._messages.toPlainText())
        self.assertIn('Bob stored history', self.page._messages.toPlainText())
        self.assertNotIn('Alice', self.page._messages.toPlainText())
        self.assertEqual(self.page._conversation_state.history_load_count_by_uid, {self.bob: 13})
        self.assertIsNotNone(self.page._change_master_password_popover)
        self.assertIsNotNone(self.window._psk_import_warning_dialog)
        self.assertEqual(self.page._show_truncated_contact_address_in.value, 'conversation_window')
        self.assertEqual(self.page._show_group_id_in.value, 'contact_list')
        for name in ('drain_conversation_events', 'drain_latest_window_selection', 'drain_profile_status_events',
                     'drain_latest_profile_selection', 'drain_message_history_load_events'):
            getattr(self.backend, name).assert_called_once_with()

    def test_refresh_opens_passthrough_directory_once_per_tick(self) -> None:
        """Open the saved files' directory once even when multiple files arrive together."""
        self.attach_backend()
        directory = '/home/receiver/tfc/from_source_computer'
        self.backend.drain_passthrough_directories.return_value = [directory, directory]
        with patch('src.gui.receiver.application_shell.window_shell.QDesktopServices.openUrl') as open_directory:
            self.window._refresh_conversation_state()

        open_directory.assert_called_once()
        self.assertEqual(open_directory.call_args.args[0].toLocalFile(), directory)

    def test_refresh_continues_when_profile_deletion_overtakes_queued_selection(self) -> None:
        """Keep the surviving conversation visible after a stale profile selection fails."""
        self.attach_backend()
        self.page.set_active_window(bytes.fromhex(self.alice))

        deleted_profile = nick_to_profile_pub_key('Deleted')
        self.backend.drain_latest_profile_selection.return_value = deleted_profile
        self.backend.select_profile_from_transmitter.side_effect = KeyError(deleted_profile)

        message = MessageDisplay(self.timestamp, 'Alice', 'Surviving profile message', False, False, False)
        self.backend.drain_conversation_events.return_value = [ReceiverConversationEvent(self.alice, message)]

        self.window._refresh_conversation_state()

        self.backend.reload_database_state.assert_called_once_with()
        self.backend.drain_profile_status_events.assert_called_once_with()
        self.backend.select_profile_from_transmitter.assert_called_once_with(deleted_profile)
        self.assertIs(self.window.backend, self.backend)
        self.assertIs(self.window._stack.currentWidget(), self.page)
        self.assertEqual(self.page._conversation_state.active_uid, self.alice)
        self.assertEqual(self.page._conversation_title.text(), 'Alice')
        self.assertIn('Surviving profile message', self.page._messages.toPlainText())

    def test_background_reset_empty_logs_packet_clear_and_screen_clear_have_explicit_destinations(self) -> None:
        """Resetting Bob's session must preserve Alice selection until an explicit screen-clear command."""
        self.attach_backend()
        self.page.set_active_window(bytes.fromhex(self.alice))
        self.page._conversation_state.live_messages_by_uid[self.bob] = [MessageDisplay(self.timestamp, 'Bob', 'Bob old', False, False, False)]
        self.backend.drain_screen_reset_events.return_value = [self.bob]
        self.backend.drain_empty_log_events.return_value = [ReceiverEmptyLogEvent(self.bob, True), ReceiverEmptyLogEvent(self.alice, False)]
        self.backend.drain_packet_tracking_history_clear.return_value = True
        self.window._packet_tracking_page.apply_events([self.packet(41)])
        self.window._refresh_conversation_state()
        self.assertEqual(self.page._conversation_state.active_uid, self.alice)
        self.assertNotIn(self.bob, self.page._conversation_state.live_messages_by_uid)
        self.assertIsNotNone(self.page._message_history_notice_popover)
        self.assertEqual(self.window._packet_tracking_page.blocking_packet_keys(), set())
        self.backend.has_screen_clear_request.return_value = True
        self.window._refresh_conversation_state()
        self.assertIsNone(self.page._conversation_state.active_uid)
        self.assertEqual(self.page._messages.toPlainText(), 'No conversation selected.')

    def test_local_key_completion_is_processed_only_for_active_workflow(self) -> None:
        """Background completion cannot finish another page; an active setup completes before navigation."""
        self.attach_backend()
        batch = self.window._drain_receiver_refresh_batch(self.backend)
        self.backend.has_local_key_setup_completion.return_value = True
        with patch.object(self.window._local_key_page, 'complete_from_transmitter') as complete:
            self.window._apply_receiver_conversation_events(batch, {self.alice, self.bob})
            complete.assert_not_called()
            self.window._local_key_setup_active = True
            self.window._apply_receiver_conversation_events(batch, {self.alice, self.bob})
            complete.assert_called_once_with()
        self.window._local_key_setup_active = False
        self.window._apply_receiver_navigation(self.backend, batch)

    def test_conversation_moves_retain_queued_messages_only_for_surviving_destinations(self) -> None:
        """Follow chained identity moves while rejecting events for deleted destinations."""
        self.attach_backend()
        self.backend.drain_conversation_moves.return_value = [(self.alice, 'intermediate'),
                                                             ('intermediate', self.bob),
                                                             ('deleted-source', 'deleted-destination')]
        message = MessageDisplay(self.timestamp, 'Alice', 'Queued before move', False, False, False)
        self.backend.drain_conversation_events.return_value = [ReceiverConversationEvent(self.alice, message),
                                                              ReceiverConversationEvent('deleted-source', message)]
        batch = self.window._drain_receiver_refresh_batch(self.backend)
        self.window._apply_receiver_conversation_events(batch, {self.bob})

        messages = self.page._conversation_state.live_messages_by_uid
        self.assertEqual(messages[self.bob], [message])
        self.assertNotIn(self.alice, messages)
        self.assertNotIn('intermediate', messages)
        self.assertNotIn('deleted-source', messages)
        self.assertNotIn('deleted-destination', messages)

    def test_monitor_exit_and_wipe_stop_timers_and_exact_backend_before_closing(self) -> None:
        """Only terminal monitor commands close the GUI, and worker shutdown runs once per close."""
        self.attach_backend()
        # PyCharm's patch inspection misses QWidget.close on the shell's Qt base.
        # noinspection PyUnresolvedReferences
        with patch.object(self.window, 'close', wraps=self.window.close) as close:
            self.window._poll_process_monitor()
            close.assert_not_called()
            self.window._start_receiver_timers()
            self.backend.drain_process_monitor_signal.return_value = MonitorQueueSignal.EXIT
            self.window._poll_process_monitor()
            close.assert_called_once_with()
            self.assertFalse(self.window.wipe_requested)
            self.backend.stop_processes.assert_called_once_with()
            self.assertFalse(self.window._process_monitor_timer.isActive())
            self.window.show()
            self.backend.drain_process_monitor_signal.return_value = MonitorQueueSignal.WIPE
            self.window._poll_process_monitor()
            self.assertTrue(self.window.wipe_requested)
            self.assertEqual(close.call_count, 2)
            self.assertEqual(self.backend.stop_processes.call_count, 2)

    def test_wipe_request_requires_backend_and_reports_queue_failures(self) -> None:
        """Queue confirmed wipes once and report failures without closing the session."""
        with patch('src.gui.receiver.application_shell.window_shell.wipe_system') as wipe:
            self.page.wipe_requested.emit()
            wipe.assert_not_called()
            self.attach_backend()
            self.backend.queues = Mock()
            self.page.wipe_requested.emit()
            wipe.assert_called_once_with(self.backend.queues)
            self.assertFalse(self.window.wipe_requested)

            for error in (OSError('queue unavailable'), RuntimeError('monitor stopped'), ValueError('invalid queue')):
                with self.subTest(error=error):
                    wipe.reset_mock()
                    wipe.side_effect = error
                    self.page.wipe_requested.emit()
                    wipe.assert_called_once_with(self.backend.queues)
                    self.assertIn(f'Wipe failed: {error}',
                                  '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))
                    self.assertIs(self.window._stack.currentWidget(), self.page)
                    self.assertFalse(self.window.wipe_requested)

    def test_local_wipe_shreds_receiver_databases_only_after_workers_stop(self) -> None:
        """Accept local wipe shutdown with stopped workers or an already detached backend."""
        arguments = replace(self.arguments, local_test=BoolLocalTest(True))
        with patch.object(self.window, '_launch_arguments', arguments), \
                patch.object(self.window, '_wipe_requested', True), \
                patch('src.gui.receiver.application_shell.window_shell.shred_databases') as shred:
            for backend in (self.backend, None):
                with self.subTest(backend=backend):
                    shred.reset_mock()
                    self.window._backend = backend
                    self.backend.process_list = [Mock(is_alive=Mock(return_value=False))]
                    order = Mock()
                    order.attach_mock(self.backend.stop_processes, 'stop')
                    order.attach_mock(shred, 'shred')
                    order.reset_mock()
                    event = QCloseEvent()
                    self.window.closeEvent(event)
                    self.assertTrue(event.isAccepted())
                    shred.assert_called_once_with(ProgramID.RX)
                    self.assertEqual([call[0] for call in order.mock_calls],
                                     ['stop', 'shred'] if backend is not None else ['shred'])

    def test_local_wipe_refuses_close_when_workers_survive_or_shredding_fails(self) -> None:
        """Keep the window open and explain incomplete wipes without hiding failures."""
        self.attach_backend()
        arguments = replace(self.arguments, local_test=BoolLocalTest(True))
        with patch.object(self.window, '_launch_arguments', arguments), \
                patch.object(self.window, '_wipe_requested', True), \
                patch('src.gui.receiver.application_shell.window_shell.shred_databases') as shred:
            for alive, error in ((True, None), (False, OSError('disk unavailable')),
                                 (False, RuntimeError('shred failed'))):
                with self.subTest(alive=alive, error=error):
                    shred.reset_mock()
                    shred.side_effect = error
                    self.backend.process_list = [Mock(is_alive=Mock(return_value=alive))]
                    event = QCloseEvent()
                    self.window.closeEvent(event)
                    self.assertFalse(event.isAccepted())
                    if alive:
                        shred.assert_not_called()
                    else:
                        shred.assert_called_once_with(ProgramID.RX)
                    message = 'Receiver workers are still running.' if alive else str(error)
                    self.assertIn(f'Wipe failed: {message}',
                                  '\n'.join(message.content for message in self.page._conversation_state.system_log_messages))

    def test_worker_failure_closes_private_surfaces_and_disables_login_until_restart(self) -> None:
        """Discard the failed session and its retained page without requesting a database wipe."""
        for locked in (False, True):
            with self.subTest(locked=locked):
                self.attach_backend()
                self.backend.reset_mock()
                self.window._login_page.setEnabled(True)
                self.window._start_receiver_timers()
                self.window._serial_monitor._timer.start()
                self.window._packet_warning_blink_timer.start()
                self.window._show_packet_tracking_page()
                self.window._show_psk_import_warning()
                self.page.open_change_master_password_popover()
                self.page.message_preview_requested.emit('Alice\nPrivate preview')
                notification = self.window._whois_notification
                assert notification is not None
                self.assertTrue(notification.isVisible())
                if locked:
                    self.window.lock()

                self.backend.check_processes.side_effect = RuntimeError('Receiver output worker stopped.')
                self.window._poll_process_monitor()

                self.backend.check_processes.assert_called_once_with()
                self.backend.stop_processes.assert_called_once_with()
                self.assertTrue(self.window._serial_monitor._stopped)
                self.assertFalse(self.window._serial_monitor._timer.isActive())
                self.assertIsNone(self.window.backend)
                self.assertIsNone(self.window._master_key)
                self.assertIsNone(self.window._locked_widget)
                self.assertIsNone(self.window._whois_notification)
                self.assertFalse(notification.isVisible())
                self.assertIsNone(self.window._psk_import_warning_dialog)
                self.assertIsNone(self.page._change_master_password_popover)
                self.assertIs(self.window._stack.currentWidget(), self.window._login_page)
                self.assertFalse(self.window._login_page.isEnabled())
                self.assertEqual(self.window._login_page._status.text(),
                                 'Receiver output worker stopped. Restart Receiver Program to continue.')
                self.assertFalse(self.window.wipe_requested)
                for timer in (self.window._process_monitor_timer, self.window._conversation_refresh_timer,
                              self.window._whois_poll_timer, self.window._packet_warning_blink_timer):
                    self.assertFalse(timer.isActive())

                self.window._receiver_worker_failed('Receiver output worker stopped.')
                self.backend.stop_processes.assert_called_once_with()
