"""Test shared serial failure presentation and transport-event monitoring.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from queue import Queue
from types import SimpleNamespace
from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.common.exceptions import SerialInterfaceError
from src.common.gateway.gateway import Gateway
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.gui.common.serial_interface import SerialInterfaceDialog, SerialInterfaceMonitor, SerialInterfaceNotification
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.buttons import ActionButton


class TestSerialInterfaceMonitor(unittest.TestCase):
    """Verify serial popups and per-interface failure notifications."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application while dialogs are exercised."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a themed owner, monitor, and isolated gateway test double."""
        self.owner = QWidget()
        apply_dark_theme(self.owner, '#4288aa')
        self.monitor = SerialInterfaceMonitor(self.owner)
        self.gateway = SimpleNamespace(settings=SimpleNamespace(local_testing_mode=False, qubes=False,
                                                               settings_reset_warning=''),
                                       test_run=False, tx_serial=SimpleNamespace(port='/dev/ttyUSB0'),
                                       drain_serial_events=Mock(return_value=[]))

    def tearDown(self) -> None:
        """Stop polling and release dialogs before the next test."""
        self.monitor.stop()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_popup_uses_parent_theme_caution_color_exact_text_and_close_button(self) -> None:
        self.monitor.show_error(SerialInterfaceError.OPEN_FAILED)
        dialog = self.owner.findChild(SerialInterfaceDialog)
        assert dialog is not None
        self.assertIs(dialog.parentWidget(), self.owner)
        self.assertTrue(self.owner.styleSheet())
        self.assertEqual(dialog.message.text(), SerialInterfaceError.OPEN_FAILED)
        self.assertIn(TEXT_CAUTION, dialog.message.styleSheet())
        self.assertTrue(dialog.isVisible())
        close = dialog.findChild(ActionButton)
        assert close is not None
        close.click()
        self.assertFalse(dialog.isVisible())
        self.assertIsNone(self.monitor._dialog)

    def test_failure_changes_update_one_popup_and_dismissal_suppresses_duplicates(self) -> None:
        self.monitor.show_error(SerialInterfaceError.DISCONNECTED)
        dialog = self.monitor._dialog
        assert dialog is not None
        self.monitor.show_error(SerialInterfaceError.OPEN_FAILED)
        self.assertIs(self.monitor._dialog, dialog)
        self.assertEqual(dialog.message.text(), SerialInterfaceError.OPEN_FAILED)
        dialog.accept()
        self.monitor.show_error(SerialInterfaceError.OPEN_FAILED)
        self.assertIsNone(self.monitor._dialog)
        self.monitor.reset()
        self.monitor.show_error(SerialInterfaceError.OPEN_FAILED)
        self.assertIsNotNone(self.monitor._dialog)

    def test_idle_unplug_and_a_second_disconnect_are_detected_without_worker_io(self) -> None:
        self.monitor.watch(cast(Gateway, cast(object, self.gateway)))
        with patch.object(os.path, os.path.exists.__name__, return_value=False):
            self.monitor.poll()
            dialog = self.monitor._dialog
            assert dialog is not None
            self.assertEqual(dialog.message.text(), SerialInterfaceError.DISCONNECTED)
            dialog.accept()
            self.monitor.poll()
            self.assertIsNone(self.monitor._dialog)
        with patch.object(os.path, os.path.exists.__name__, return_value=True):
            self.monitor.poll()
        with patch.object(os.path, os.path.exists.__name__, return_value=False):
            self.monitor.poll()
        self.assertIsNotNone(self.monitor._dialog)

    def test_worker_error_recovery_and_new_error_update_the_expected_port(self) -> None:
        self.monitor.watch(cast(Gateway, cast(object, self.gateway)))
        with patch.object(os.path, os.path.exists.__name__, return_value=True):
            self.gateway.drain_serial_events.return_value = [(SerialInterfaceError.OPEN_FAILED, '')]
            self.monitor.poll()
            dialog = self.monitor._dialog
            assert dialog is not None
            self.assertEqual(dialog.message.text(), SerialInterfaceError.OPEN_FAILED)
            self.gateway.drain_serial_events.return_value = [('', '/dev/ttyUSB2')]
            self.monitor.poll()
            self.assertIsNone(self.monitor._dialog)
            self.assertEqual(self.monitor._expected_port, '/dev/ttyUSB2')
            self.gateway.drain_serial_events.return_value = [(SerialInterfaceError.OPEN_FAILED, '')]
            self.monitor.poll()
            self.assertIsNotNone(self.monitor._dialog)

    def test_socket_qubes_and_test_run_modes_never_monitor_serial_devices(self) -> None:
        for field, container in (('local_testing_mode', self.gateway.settings),
                                 ('qubes', self.gateway.settings), ('test_run', self.gateway)):
            with self.subTest(mode=field):
                setattr(container, field, True)
                self.monitor.watch(cast(Gateway, cast(object, self.gateway)))
                setattr(container, field, False)
                self.assertFalse(self.monitor._timer.isActive())
                self.assertIsNone(self.monitor._gateway)
        self.monitor.stop()
        self.monitor.show_error(SerialInterfaceError.OPEN_FAILED)
        self.assertIsNone(self.monitor._dialog)

    def test_poll_before_watch_and_after_stop_does_not_read_events_or_check_devices(self) -> None:
        """Inactive polling must leave worker events and the filesystem untouched."""
        with patch.object(os.path, os.path.exists.__name__) as exists:
            self.monitor.poll()
            self.monitor.watch(cast(Gateway, cast(object, self.gateway)))
            self.monitor.stop()
            self.monitor.poll()
        self.gateway.drain_serial_events.assert_not_called()
        exists.assert_not_called()
        self.assertIsNone(self.monitor._dialog)

    def test_recovery_without_open_popup_sets_port_without_creating_a_dialog(self) -> None:
        """A dismissed failure can recover before a serial handle is available locally."""
        self.gateway.tx_serial = None
        self.monitor.watch(cast(Gateway, cast(object, self.gateway)))
        self.assertEqual(self.monitor._expected_port, '')
        self.monitor.show_error(SerialInterfaceError.OPEN_FAILED)
        dialog = self.monitor._dialog
        assert dialog is not None
        dialog.accept()
        self.gateway.drain_serial_events.return_value = [('', '/dev/ttyUSB2')]
        with patch.object(os.path, os.path.exists.__name__, return_value=True):
            self.monitor.poll()
        self.assertEqual(self.monitor._expected_port, '/dev/ttyUSB2')
        self.assertEqual(self.monitor._last_error, '')
        self.assertFalse(self.monitor._device_missing)
        self.assertIsNone(self.monitor._dialog)

    def test_configured_interface_warnings_repeat_only_after_dismissal_and_delay(self) -> None:
        """Retain each lane warning until clicked and rearm it only after its delay."""
        self.monitor._poll_interface_health()
        events: Queue[tuple[str, str, bool]] = Queue()
        interfaces = [SerialInterfaceSettings('/dev/ttyUSB0', 'Primary', True),
                      SerialInterfaceSettings('/dev/ttyUSB1', '', True),
                      SerialInterfaceSettings('/dev/ttyUSB2', 'Disabled', False)]
        self.gateway.settings.local_testing_mode = True
        self.gateway.settings.serial_interfaces = interfaces
        self.gateway.serial_health_events = events
        self.gateway.dead_interface_notification_delay_s = SimpleNamespace(value=10)
        self.gateway.local_test_input = None
        self.gateway.local_test_output = None
        self.monitor.watch(cast(Gateway, cast(object, self.gateway)), configured_interfaces=True)
        self.owner.resize(800, 600)
        self.owner.show()
        for device in ('/dev/ttyUSB0', '/dev/ttyUSB1', '/dev/ttyUSB2', '/dev/ttyUSB9'):
            events.put(('Output', device, True))
        with patch('src.gui.common.serial_interface.time.monotonic', return_value=100):
            self.monitor.poll()
        first  = self.monitor._notifications[('Output', '/dev/ttyUSB0')]
        second = self.monitor._notifications[('Output', '/dev/ttyUSB1')]
        self.assertEqual(len(self.monitor._notifications), 2)
        label = first.findChild(QLabel)
        assert label is not None
        self.assertIn('Primary (/dev/ttyUSB0)', label.text())
        label = second.findChild(QLabel)
        assert label is not None
        self.assertIn('Output interface /dev/ttyUSB1 is not delivering', label.text())
        self.assertEqual(first.x(), 800 - first.width() - 16)
        self.assertEqual(second.y(), first.y() + first.height() + 10)
        self.owner.resize(300, 600)
        self.assertEqual(first.x(), 0)
        with patch('src.gui.common.serial_interface.time.monotonic', return_value=111):
            self.monitor.poll()
        self.assertIs(self.monitor._notifications[('Output', '/dev/ttyUSB0')], first)
        dismissed = QSignalSpy(first.dismissed)
        QTest.mouseClick(first, Qt.MouseButton.LeftButton)
        self.assertEqual(dismissed.count(), 1)
        self.assertNotIn(('Output', '/dev/ttyUSB0'), self.monitor._notifications)
        self.assertEqual(second.y(), 16)
        with patch('src.gui.common.serial_interface.time.monotonic', return_value=115):
            self.monitor.poll()
        self.assertNotIn(('Output', '/dev/ttyUSB0'), self.monitor._notifications)
        with patch('src.gui.common.serial_interface.time.monotonic', return_value=122):
            self.monitor.poll()
        self.assertIsInstance(self.monitor._notifications[('Output', '/dev/ttyUSB0')], SerialInterfaceNotification)
        self.gateway.settings.serial_interfaces = interfaces[1:]
        with patch('src.gui.common.serial_interface.time.monotonic', return_value=123):
            self.monitor.poll()
        self.assertNotIn(('Output', '/dev/ttyUSB0'), self.monitor._notifications)
        self.assertNotIn(('Output', '/dev/ttyUSB0'), self.monitor._failed_interfaces)
        for device in ('/dev/ttyUSB0', '/dev/ttyUSB1', '/dev/ttyUSB2', '/dev/ttyUSB9'):
            events.put(('Output', device, False))
        self.monitor.poll()
        self.assertFalse(self.monitor._failed_interfaces)
        self.monitor.stop()
        self.assertFalse(self.monitor._notifications)

    def test_reset_settings_warning_is_shown_before_serial_monitoring_is_skipped(self) -> None:
        """Explain recovered settings even when local testing uses no serial port."""
        self.gateway.settings.settings_reset_warning = 'Invalid serial settings were reset.'
        self.gateway.settings.local_testing_mode = True
        self.monitor.watch(cast(Gateway, cast(object, self.gateway)))
        dialogs = self.owner.findChildren(SerialInterfaceDialog)
        self.assertEqual(len(dialogs), 1)
        self.assertEqual(dialogs[0].message.text(), 'Invalid serial settings were reset.')
        self.assertTrue(dialogs[0].isVisible())
        self.assertFalse(self.monitor._timer.isActive())
        self.assertIsNone(self.monitor._gateway)
        dialogs[0].accept()

    def test_local_interface_warnings_use_the_selected_direction_link(self) -> None:
        """Resolve mock interface names and enable states from each direction's link."""
        events: Queue[tuple[str, str, bool]] = Queue()
        self.gateway.serial_health_events = events
        self.gateway.dead_interface_notification_delay_s = SimpleNamespace(value=0)
        self.gateway.settings.serial_interfaces = []
        self.gateway.local_test_input = SimpleNamespace(
            interfaces=[SerialInterfaceSettings('/dev/ttyUSB0', 'Receiver', True)])
        self.gateway.local_test_output = SimpleNamespace(
            interfaces=[SerialInterfaceSettings('/dev/ttyUSB0', 'Transmitter', True)])
        self.monitor.watch(cast(Gateway, cast(object, self.gateway)), configured_interfaces=True)
        events.put(('Input', '/dev/ttyUSB0', True))
        events.put(('Output', '/dev/ttyUSB0', True))
        self.monitor.poll()
        for direction, name in (('Input', 'Receiver'), ('Output', 'Transmitter')):
            notification = self.monitor._notifications[(direction, '/dev/ttyUSB0')]
            label = notification.findChild(QLabel)
            assert label is not None
            self.assertIn(f'{direction} interface {name} (/dev/ttyUSB0)', label.text())
