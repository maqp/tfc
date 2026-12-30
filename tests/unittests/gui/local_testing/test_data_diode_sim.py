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

import json
import multiprocessing.connection
import os
import queue
import runpy
import socket
import unittest

from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast, ClassVar, Optional as O, TYPE_CHECKING
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QPushButton, QWidget

from src.common.gateway.local_test import LocalTestDiodeLink
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.statics import DataDiodeLaunchArguments as DDLA, DataDiodeSimState as DDS, SocketNumber
from src.gui.common.theme.colors import ACCENT_HIGHLIGHT, CARD_OUTLINE, DANGER, DANGER_HIGHLIGHT
from src.gui.local_testing import data_diode_sim as diode

if TYPE_CHECKING:
    import multiprocessing.managers as managers


class TestDataDiodeSim(unittest.TestCase):
    """Verify local-test fault injection, native controls and deterministic transport teardown."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for real diagrams, controls and bridge signals."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own test surfaces and bridges without binding fixed network ports."""
        self.root = QWidget()
        self.root.show()
        self.bridges: list[diode.DataDiodeBridge] = []

    def tearDown(self) -> None:
        """Retire every bridge from the fork-cleanup registry and release native widgets."""
        for bridge in self.bridges:
            bridge.stop()
            bridge.deleteLater()
        self.root.close()
        self.root.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def bridge(self, settings: O[diode.DataDiodeSimulatorSettings] = None) -> diode.DataDiodeBridge:
        """Create an unstarted real bridge for injected transport boundaries."""
        bridge = diode.DataDiodeBridge(12345, 12346, settings or diode.DataDiodeSimulatorSettings())
        self.bridges.append(bridge)
        return bridge

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_diagram_orientation_and_indicators_preserve_idle_status_during_blinks(self) -> None:
        """Render both orientations and distinguish normal, dropped and malformed flow indicators."""
        for orientation in DDLA:
            with self.subTest(orientation=orientation):
                diagram = diode.DataDiodeDiagram(orientation)
                diagram.setParent(self.root)
                diagram.show()
                self.assertEqual(diagram.sizeHint().width(), 160)
                self.assertEqual(diagram.sizeHint().height(), 230)
                self.assertEqual(diagram._data_flows_right_to_left(), orientation in (DDLA.NCDCLR, DDLA.SCNCRL))
                diagram.set_runtime_status('Waiting for Rx')
                self.assertEqual(diagram.toolTip(), 'Waiting for Rx')
                for action, color in ((DDS.DATA_FLOW, ACCENT_HIGHLIGHT), ('Dropped', DANGER), ('Malformed', DANGER_HIGHLIGHT)):
                    diagram.set_signal_state(action, True)
                    diagram.set_runtime_status('Waiting for Tx')
                    self.assertEqual(diagram.toolTip(), action)
                    self.assertEqual(diagram._light_arrow_color(), color)
                    diagram.grab()
                diagram.set_signal_state(DDS.IDLE, False)
                self.assertEqual(diagram._light_arrow_color(), CARD_OUTLINE)
                self.assertEqual(diagram.toolTip(), 'Waiting for Tx')
                diagram.grab()

    def test_profile_endpoints_and_mirrored_layout_keep_directions_distinct(self) -> None:
        """Both endpoint pairs move by the same profile offset while orientations follow the actual pane order."""
        self.assertEqual(diode.profile_socket_number(SocketNumber.SRC_DD_LISTEN, 2), int(SocketNumber.SRC_DD_LISTEN) + 10)
        self.assertEqual(diode.diode_orientation_map(False), {'source_to_relay': DDLA.SCNCLR, 'relay_to_destination': DDLA.NCDCLR})
        self.assertEqual(diode.diode_orientation_map(True), {'source_to_relay': DDLA.SCNCRL, 'relay_to_destination': DDLA.NCDCRL})
        first, fourth = diode.diode_endpoints(1), diode.diode_endpoints(4)
        for key in first:
            self.assertEqual(tuple(b - a for a, b in zip(first[key], fourth[key])), (30, 30))
        self.assertNotEqual(first['source_to_relay'], first['relay_to_destination'])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_settings_dialog_gates_invalid_ranges_and_exports_exact_draft_values(self) -> None:
        """Invalid bounds disable Save; valid edits produce an independent settings snapshot."""
        original = diode.DataDiodeSimulatorSettings()
        dialog = diode.DataDiodeSettingsDialog(self.root, 'Source', original)
        dialog.show()
        accepted = QSignalSpy(dialog.accepted)
        dialog._min_error_bytes.setValue(3)
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        self.assertEqual(accepted.count(), 0)
        self.assertIn('Max values', dialog._validation_label.text())
        dialog._max_error_bytes.setValue(4)
        dialog._packet_drop_rate.setValue(12.5)
        dialog._error_rate.setValue(37.5)
        self.assertEqual(dialog.settings(), diode.DataDiodeSimulatorSettings(12.5, 37.5, 3, 4, 1, 1))
        self.assertEqual(original, diode.DataDiodeSimulatorSettings())
        QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
        self.assertEqual(accepted.count(), 1)
        dialog._min_error_bytes.setValue(0)
        dialog._max_error_bytes.setValue(0)
        self.assertIn('Malform is disabled', dialog._validation_label.text())
        dialog.show()
        rejected = QSignalSpy(dialog.rejected)
        cancel = next(button for button in dialog.findChildren(QPushButton) if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        self.assertEqual(rejected.count(), 1)

    def test_panel_buttons_animation_and_settings_affect_only_the_bound_bridge(self) -> None:
        """Native fault actions are mutually exclusive; canceled settings do not persist or replace the draft."""
        sink = Mock()
        with patch.object(diode.DataDiodeBridge, 'start'):
            panel = diode.DataDiodePanel('source_to_relay', 'Source', DDLA.SCNCLR, 1, 2,
                                        diode.DataDiodeSimulatorSettings(), sink)
        panel.setParent(self.root)
        self.bridges.append(panel._bridge)
        panel.show()
        QTest.mouseClick(panel._drop_button, Qt.MouseButton.LeftButton)
        self.assertEqual(panel._drop_button.text(), 'Drop Armed')
        QTest.mouseClick(panel._malform_button, Qt.MouseButton.LeftButton)
        self.assertEqual(panel._drop_button.text(), 'Drop Packet')
        self.assertEqual(panel._malform_button.text(), 'Malform Armed')
        panel._bridge.packet_flow.emit('Malformed')
        self.assertTrue(panel._timer.isActive())
        self.assertTrue(panel._diagram._signal_high)
        panel._bridge.status_changed.emit('Waiting')
        self.assertEqual(panel._diagram.toolTip(), 'Malformed')
        for _ in range(diode.DIODE_ANIMATION_TICKS):
            panel._advance_animation()
        self.assertFalse(panel._timer.isActive())
        self.assertEqual(panel._diagram.toolTip(), 'Waiting')
        panel._bridge.status_changed.emit(DDS.IDLE)
        self.assertEqual(panel._diagram.toolTip(), DDS.IDLE)
        dialog = diode.DataDiodeSettingsDialog(panel, 'Source', panel._settings)
        button = next(button for button in panel.findChildren(QPushButton) if button.text() == 'Settings')
        with patch('src.gui.local_testing.data_diode_sim.DataDiodeSettingsDialog', return_value=dialog), \
                patch('PySide6.QtWidgets.QDialog.exec', return_value=QDialog.DialogCode.Rejected):
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        sink.assert_not_called()
        dialog._min_error_bytes.setValue(0)
        dialog._max_error_bytes.setValue(0)
        with patch('src.gui.local_testing.data_diode_sim.DataDiodeSettingsDialog', return_value=dialog), \
                patch('PySide6.QtWidgets.QDialog.exec', return_value=QDialog.DialogCode.Accepted):
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        sink.assert_called_once_with('source_to_relay', dialog.settings())
        self.assertFalse(panel._malform_button.isEnabled())
        self.assertEqual(panel._malform_button.text(), 'Malform Packet')
        panel.stop()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_json_settings_sanitize_invalid_external_values_and_nonfinite_numbers(self) -> None:
        """Malformed values and nonfinite numbers return defaults instead of arming unintended faults or raising."""
        self.assertEqual(diode.DataDiodeSimulatorSettings.from_json([]), diode.DataDiodeSimulatorSettings())
        settings = diode.DataDiodeSimulatorSettings.from_json({
            'packet_drop_rate': 150, 'error_rate': -1, 'min_error_bytes': '3',
            'max_error_bytes': {}, 'min_error_chunk_bytes': -10, 'max_error_chunk_bytes': 2_000_000})
        self.assertEqual(settings, diode.DataDiodeSimulatorSettings(100.0, 0.0, 3, 1, 0, 1_000_000))
        invalid_values: tuple[object, ...] = (None, {}, 'bad', float('nan'), float('inf'), float('-inf'))
        for value in invalid_values:
            with self.subTest(value=value):
                settings = diode.DataDiodeSimulatorSettings.from_json({'packet_drop_rate': value, 'max_error_bytes': value})
                self.assertEqual((settings.packet_drop_rate, settings.max_error_bytes), (0.0, 1))
        settings = diode.DataDiodeSimulatorSettings.from_json({'packet_drop_rate': 10 ** 1000})
        self.assertEqual(settings.packet_drop_rate, 0.0)
        self.assertFalse(diode.DataDiodeSimulatorSettings(max_error_bytes=0).can_malform_packet())
        self.assertFalse(diode.DataDiodeSimulatorSettings(min_error_chunk_bytes=3).can_malform_packet())

    def test_settings_files_roundtrip_and_unavailable_or_corrupt_files_use_defaults(self) -> None:
        """Real files preserve independent diode settings; read/write failures keep local testing usable."""
        with TemporaryDirectory() as directory, patch('src.gui.local_testing.data_diode_sim.get_working_dir', return_value=directory):
            path = Path(directory) / diode.DIODE_SETTINGS_FILE_NAME
            defaults = diode.load_diode_settings()
            defaults['source_to_relay'].packet_drop_rate = 25.0
            diode.save_diode_settings(defaults)
            self.assertEqual(json.loads(path.read_text())['source_to_relay'], asdict(defaults['source_to_relay']))
            self.assertEqual(diode.load_diode_settings(), defaults)
            for payload in (b'not JSON', b'[]', b'\xff'):
                path.write_bytes(payload)
                self.assertEqual(diode.load_diode_settings()['source_to_relay'], diode.DataDiodeSimulatorSettings())
            path.unlink()
            path.mkdir()
            self.assertEqual(diode.load_diode_settings()['relay_to_destination'], diode.DataDiodeSimulatorSettings())
            diode.save_diode_settings(defaults)
            self.assertTrue(path.is_dir())

    def test_bridge_initialization_does_not_require_platform_fork_hooks(self) -> None:
        """Platforms without register_at_fork can still create and retire an unstarted bridge."""
        with patch.object(os, 'register_at_fork', create=True):
            del os.register_at_fork
            source_path = diode.__file__
            assert source_path is not None
            namespace = runpy.run_path(source_path)
        bridge_type = namespace['DataDiodeBridge']
        bridge = bridge_type(12345, 12346, diode.DataDiodeSimulatorSettings())
        self.addCleanup(bridge.deleteLater)
        self.assertIn(bridge, namespace['_diode_bridges_for_fork_cleanup'])
        bridge.stop()
        self.assertNotIn(bridge, namespace['_diode_bridges_for_fork_cleanup'])

    def test_manual_faults_are_single_use_and_override_random_policy_without_cross_arming(self) -> None:
        """Drop/malform each consumes one packet and invalid malform settings clear the armed state."""
        bridge = self.bridge()
        armed = QSignalSpy(bridge.armed_changed)
        bridge.arm_malform_next()
        bridge.arm_drop_next()
        self.assertEqual(armed.at(armed.count() - 1), [True, False])
        self.assertEqual(bridge._prepare_packet(b'packet'), ('Dropped', b'packet', True))
        bridge.arm_malform_next()
        action, packet, manual = bridge._prepare_packet(b'packet')
        self.assertEqual((action, manual), ('Malformed', True))
        self.assertNotEqual(packet, b'packet')
        self.assertEqual(len(packet), 6)
        bridge.set_settings(diode.DataDiodeSimulatorSettings(max_error_bytes=0))
        bridge.arm_malform_next()
        self.assertEqual(bridge._prepare_packet(b'packet'), (DDS.DATA_FLOW, b'packet', False))
        bridge.set_settings(diode.DataDiodeSimulatorSettings(packet_drop_rate=100))
        self.assertEqual(bridge._prepare_packet(b'packet'), ('Dropped', b'packet', False))
        bridge.set_settings(diode.DataDiodeSimulatorSettings(error_rate=100))
        self.assertEqual(bridge._prepare_packet(b'packet')[0], 'Malformed')

    def test_corruption_preserves_packet_length_and_changes_even_a_repeated_random_byte(self) -> None:
        """Empty or disabled packets stay exact; bounded chunks change existing bytes without extending the packet."""
        settings = diode.DataDiodeSimulatorSettings()
        self.assertEqual(diode.malform_packet(b'', settings), b'')
        self.assertEqual(diode.malform_packet(b'A', diode.DataDiodeSimulatorSettings(max_error_bytes=0)), b'A')
        with patch('src.gui.local_testing.data_diode_sim.random.randrange', return_value=65):
            self.assertEqual(diode.malform_packet(b'A', settings), b'B')
        settings = diode.DataDiodeSimulatorSettings(min_error_bytes=20, max_error_bytes=20,
                                                   min_error_chunk_bytes=20, max_error_chunk_bytes=20)
        self.assertEqual(len(diode.malform_packet(b'ab', settings)), 2)
        packet = b'packet'
        malformed = diode.malform_packet(packet, diode.DataDiodeSimulatorSettings())
        self.assertEqual(sum(a != b for a, b in zip(packet, malformed)), 1)

    def test_receive_loop_retries_busy_listener_then_enqueues_and_releases_a_connection(self) -> None:
        """An unavailable input port is reported; a later connection forwards exact bytes and EOF cleans handles."""
        bridge = self.bridge()
        status = QSignalSpy(bridge.status_changed)
        received = QSignalSpy(bridge.packet_received)
        listener = Mock(spec=multiprocessing.connection.Listener)
        interface = Mock(spec=diode.SocketConnection)
        listener.accept.return_value = interface
        packets = iter((b'one',))

        def receive() -> bytes:
            """Finish the input stream after the only packet."""
            try:
                return next(packets)
            except StopIteration:
                bridge._stop_event.set()
                raise EOFError from None

        interface.recv.side_effect = receive
        with patch('multiprocessing.connection.Listener', side_effect=[OSError('busy'), listener]), \
                patch('src.gui.local_testing.data_diode_sim.time.sleep') as sleep:
            bridge._rx_loop()
        self.assertEqual(bridge._queue.get_nowait(), b'one')
        self.assertEqual(received.count(), 1)
        self.assertIn(['Input 12345 busy'], [status.at(index) for index in range(status.count())])
        self.assertIn(call(0.1), sleep.call_args_list)
        listener.close.assert_called_once_with()
        interface.close.assert_called_once_with()
        self.assertIsNone(bridge._rx_interface)
        self.assertIsNone(bridge._listener)

    def test_start_and_stop_retire_real_worker_threads_and_suppress_post_stop_packet_signals(self) -> None:
        """Starting creates actual threads; cancellation while recv returns cannot publish fresh packet notifications."""
        bridge = self.bridge()
        received = QSignalSpy(bridge.packet_received)
        listener = Mock(spec=multiprocessing.connection.Listener)
        interface = Mock(spec=diode.SocketConnection)
        listener.accept.return_value = interface

        def receive() -> bytes:
            """Model stop arriving while the transport completes its current read."""
            bridge._stop_event.set()
            return b'late packet'

        interface.recv.side_effect = receive
        with patch('multiprocessing.connection.Listener', return_value=listener), \
                patch('multiprocessing.connection.Client', side_effect=OSError('output not ready')):
            bridge.start()
            self.assertEqual(bridge._queue.get(timeout=1), b'late packet')
            bridge.stop()
        self.assertEqual(len(bridge._threads), 2)
        self.assertTrue(all(not thread.is_alive() for thread in bridge._threads))
        self.assertEqual(received.count(), 0)
        bridge.stop()

        connected = self.bridge()
        sender, receiver = socket.socketpair()
        with sender, receiver:
            # Retain a second descriptor as a forked worker would.
            output = multiprocessing.connection.Connection(os.dup(sender.fileno()))
            connected._tx_interface = cast(diode.SocketConnection, cast(object, output))
            connected.stop()
            receiver.settimeout(1.0)
            self.assertEqual(receiver.recv(1), b'')
        connected.stop()

    def test_output_retry_idle_queue_and_manual_faults_preserve_flow_before_delivery(self) -> None:
        """Reconnect and idle waits preserve one packet; manual drop suppresses sending and failure still disarms."""
        for action in ('normal', 'drop', 'malform', 'failure', 'cancel', 'automatic_drop', 'cancel_before_flow'):
            with self.subTest(action=action):
                bridge = self.bridge()
                flow = QSignalSpy(bridge.packet_flow)
                armed = QSignalSpy(bridge.armed_changed)
                interface = Mock(spec=diode.SocketConnection)
                bridge._queue.put(b'packet')
                if action == 'drop':
                    bridge.arm_drop_next()
                elif action in ('malform', 'failure'):
                    bridge.arm_malform_next()
                elif action == 'automatic_drop':
                    bridge.set_settings(diode.DataDiodeSimulatorSettings(packet_drop_rate=100.0))
                operations: list[str] = []

                def report_flow(_message: str) -> None:
                    """Observe the signal ordering and cancel drop-only work after consumption."""
                    operations.append('flow')
                    if action in ('drop', 'automatic_drop'):
                        bridge._stop_event.set()

                def send(_packet: bytes) -> None:
                    """Model transport completion or a broken output connection."""
                    operations.append('send')
                    bridge._stop_event.set()
                    if action == 'failure':
                        raise BrokenPipeError('receiver closed')

                def delay() -> None:
                    """Model cancellation during the visible animation wait."""
                    if action == 'cancel':
                        bridge._stop_event.set()

                bridge.packet_flow.connect(report_flow)
                interface.send.side_effect = send
                real_get = bridge._queue.get

                def get_packet(*, timeout: float) -> bytes:
                    """Model one idle queue timeout before an incoming packet becomes available."""
                    if queue_get.call_count == 1:
                        raise queue.Empty
                    if action == 'cancel_before_flow':
                        bridge._stop_event.set()
                    return real_get(timeout=timeout)

                with (
                        patch('multiprocessing.connection.Client', side_effect=[OSError('not ready'), interface]),
                        patch('src.gui.local_testing.data_diode_sim.time.sleep'),
                        patch('src.gui.local_testing.data_diode_sim.DataDiodeBridge._wait_for_animation_delay',
                              side_effect=delay),
                        patch.object(bridge._queue, real_get.__name__, side_effect=get_packet) as queue_get,
                ):
                    bridge._tx_loop()
                if action == 'cancel_before_flow':
                    self.assertEqual(flow.count(), 0)
                    self.assertEqual(operations, [])
                else:
                    self.assertEqual(flow.count(), 1)
                    self.assertEqual(operations, ['flow'] if action in ('drop', 'automatic_drop', 'cancel') else ['flow', 'send'])
                    expected_action = 'Dropped' if action in ('drop', 'automatic_drop') else 'Malformed' if action in ('malform', 'failure') else DDS.DATA_FLOW
                    self.assertEqual(flow.at(0), [expected_action])
                if action in ('drop', 'automatic_drop', 'cancel', 'cancel_before_flow'):
                    interface.send.assert_not_called()
                if action in ('automatic_drop', 'cancel_before_flow'):
                    self.assertEqual(armed.count(), 0)
                if action in ('malform', 'failure'):
                    self.assertNotEqual(interface.send.call_args.args[0], b'packet')
                elif action == 'normal':
                    interface.send.assert_called_once_with(b'packet')
                if action in ('drop', 'malform', 'failure'):
                    self.assertEqual(armed.at(armed.count() - 1), [False, False])
                self.assertIsNone(bridge._tx_interface)
                interface.close.assert_called_once_with()
                self.assertIsNone(bridge._connect_output())

    def test_animation_wait_status_projection_and_fork_cleanup_are_cancellable(self) -> None:
        """Timing ends at its deadline; shutdown suppresses status and inherited handle-close races stay contained."""
        bridge = self.bridge()
        status = QSignalSpy(bridge.status_changed)
        bridge._set_endpoint_state()
        bridge._set_endpoint_state(rx_connected=True)
        bridge._set_endpoint_state(tx_connected=True)
        bridge._set_endpoint_state(rx_connected=False)
        self.assertEqual([status.at(index) for index in range(status.count())],
                         [['Waiting'], ['Waiting for Rx'], [DDS.IDLE], ['Waiting for Tx']])
        with patch('src.gui.local_testing.data_diode_sim.time.monotonic', side_effect=[10.0, 10.5, 11.0]), \
                patch('src.gui.local_testing.data_diode_sim.time.sleep') as sleep:
            bridge._wait_for_animation_delay()
        sleep.assert_called_once_with(0.05)
        handle = Mock(spec=diode.SocketConnection)
        handle.close.side_effect = OSError('closed')
        bridge._rx_interface = handle
        broken = Mock(spec=diode.DataDiodeBridge)
        broken.close_inherited_socket_handles.side_effect = OSError('inherited handle already closed')
        with patch.object(diode, '_diode_bridges_for_fork_cleanup', [bridge, broken]):
            diode._close_inherited_diode_handles_after_fork()
        handle.close.assert_called_once_with()
        broken.close_inherited_socket_handles.assert_called_once_with()
        bridge._stop_event.set()
        bridge._set_endpoint_state(rx_connected=True)
        self.assertEqual(status.count(), 4)
        bridge._wait_for_animation_delay()
        connecting = self.bridge()
        flow = QSignalSpy(connecting.packet_flow)
        with patch('multiprocessing.connection.Client', side_effect=OSError('not ready')), \
                patch('src.gui.local_testing.data_diode_sim.time.sleep', side_effect=lambda _delay: connecting._stop_event.set()):
            connecting._tx_loop()
        self.assertEqual(flow.count(), 0)
        self.assertIsNone(connecting._tx_interface)

    def test_legacy_interface_selection_disables_unconnected_and_disabled_diodes(self) -> None:
        """Keep legacy faults on the first enabled diode and preserve selection across edits."""
        with patch.object(diode.DataDiodeBridge, 'start'):
            panel = diode.DataDiodePanel('source_to_relay', 'Source', DDLA.SCNCLR, 1, 2,
                                        diode.DataDiodeSimulatorSettings(), Mock())
        panel.setParent(self.root)
        self.bridges.append(panel._bridge)
        panel.refresh_local_diodes()
        panel.set_interfaces([])
        interfaces = [SerialInterfaceSettings('/dev/ttyUSB0', '', True),
                      SerialInterfaceSettings('/dev/ttyUSB1', 'Spare', True)]
        panel.set_interfaces(interfaces)
        panel.set_interfaces(interfaces)
        self.assertEqual(panel._diode_count.text(), '2 diodes')
        panel._select_diode(1)
        self.assertEqual(panel._interface_label.text(), 'Spare')
        self.assertEqual(panel._diagram.toolTip(), 'Not connected')
        self.assertFalse(panel._drop_button.isEnabled())
        panel._bridge.packet_flow.emit(DDS.DATA_FLOW)
        panel._bridge.status_changed.emit('Waiting')
        panel._bridge.armed_changed.emit(True, True)
        self.assertFalse(panel._timer.isActive())
        self.assertEqual(panel._diagram.toolTip(), 'Not connected')
        self.assertEqual(panel._drop_button.text(), 'Drop Packet')
        panel.set_interfaces(list(reversed(interfaces)))
        self.assertEqual(panel._selected_diode, 0)
        self.assertEqual(panel._interface_label.toolTip(), '/dev/ttyUSB1')
        panel.set_interfaces([SerialInterfaceSettings('/dev/ttyUSB1', 'Spare', False)])
        self.assertEqual(panel._interface_label.text(), 'Spare (disabled)')
        self.assertEqual(panel._diagram.toolTip(), 'Disabled')
        panel._start_animation(DDS.DATA_FLOW)
        panel._set_runtime_status('Waiting')
        self.assertFalse(panel._timer.isActive())
        self.assertEqual(panel._diagram.toolTip(), 'Disabled')
        panel.set_interfaces([])
        self.assertEqual(panel._diode_count.text(), '1 diode')
        self.assertEqual(panel._interface_label.text(), 'Data Diode 1')
        self.assertTrue(panel._drop_button.isEnabled())

    def test_local_diodes_keep_faults_signals_and_settings_bound_to_each_device(self) -> None:
        """Retain per-device drafts and bridge state through selection, disabling and removal."""
        interfaces = [SerialInterfaceSettings('/dev/ttyUSB0', 'First', True),
                      SerialInterfaceSettings('/dev/ttyUSB1', '', True)]
        link = LocalTestDiodeLink('/tmp/tfc-test-diodes',
                                  cast('managers.ListProxy[SerialInterfaceSettings]', cast(object, interfaces)))
        sink = Mock()
        with patch.object(diode.DataDiodeBridge, 'start') as start:
            panel = diode.DataDiodePanel('source_to_relay', 'Source', DDLA.SCNCLR, 1, 2,
                                        diode.DataDiodeSimulatorSettings(), sink, local_link=link)
            self.addCleanup(panel.stop)
            panel.setParent(self.root)
            self.assertEqual(start.call_count, 2)
            first, second = panel._bridges['/dev/ttyUSB0'], panel._bridges['/dev/ttyUSB1']
            self.assertEqual(second._input_socket, link.address('/dev/ttyUSB1', 'input'))
            first.arm_drop_next()
            self.assertEqual(panel._drop_button.text(), 'Drop Armed')
            second.arm_malform_next()
            second._set_endpoint_state(rx_connected=True)
            second.packet_flow.emit('Malformed')
            self.assertFalse(panel._timer.isActive())
            self.assertEqual(panel._drop_button.text(), 'Drop Armed')
            self.assertEqual(panel._diagram.toolTip(), DDS.IDLE)
            panel._select_diode(1)
            self.assertIs(panel._bridge, second)
            self.assertEqual(panel._malform_button.text(), 'Malform Armed')
            self.assertEqual(panel._diagram.toolTip(), 'Waiting for Rx')
            second.packet_flow.emit('Malformed')
            self.assertTrue(panel._timer.isActive())
            second._set_endpoint_state(tx_connected=True)
            self.assertEqual(panel._runtime_status, DDS.IDLE)
            panel._timer.stop()
            dialog = diode.DataDiodeSettingsDialog(panel, 'Source', panel._settings)
            dialog._packet_drop_rate.setValue(25)
            with patch.object(diode, 'DataDiodeSettingsDialog', return_value=dialog), \
                    patch.object(QDialog, 'exec', return_value=QDialog.DialogCode.Accepted):
                panel._open_settings()
            sink.assert_called_once_with('source_to_relay:/dev/ttyUSB1', dialog.settings())
            self.assertEqual(panel._fault_settings['/dev/ttyUSB1'].packet_drop_rate, 25)
            panel._select_diode(0)
            self.assertEqual(panel._settings.packet_drop_rate, 0)
            interfaces[1] = SerialInterfaceSettings('/dev/ttyUSB1', '', False)
            panel.refresh_local_diodes()
            self.assertTrue(second._stop_event.is_set())
            self.assertNotIn('/dev/ttyUSB1', panel._bridges)
            panel._select_diode(1)
            self.assertFalse(panel._settings_button.isEnabled())
            interfaces[1] = SerialInterfaceSettings('/dev/ttyUSB1', '', True)
            panel.refresh_local_diodes()
            self.assertEqual(panel._settings.packet_drop_rate, 25)
            self.assertIsNot(panel._bridge, second)
            interfaces.clear()
            panel.refresh_local_diodes()
            panel.refresh_local_diodes()
            self.assertFalse(panel._bridges)
            self.assertEqual(panel._diode_count.text(), '0 diodes')
            self.assertEqual(panel._interface_label.text(), 'No data diodes')
            self.assertEqual(panel._diagram.toolTip(), 'Disabled')
            self.assertFalse(panel._drop_button.isEnabled())
            panel._local_packet_flow('/dev/ttyUSB0', DDS.DATA_FLOW)
            panel._local_armed_state('/dev/ttyUSB0', True, True)
            panel._local_status('/dev/ttyUSB0', 'Waiting')
            self.assertEqual(panel._diagram.toolTip(), 'Disabled')
            interfaces.append(SerialInterfaceSettings('/dev/ttyUSB0', 'First', True))
            panel.refresh_local_diodes()
            self.assertEqual(panel._diode_count.text(), '1 diode')
            self.assertTrue(panel._drop_button.isEnabled())

    def test_unix_listener_accepts_packet_scoped_reconnections_without_rebinding(self) -> None:
        """Reuse the Unix listener after EOF and forward packets without animation delay."""
        bridge = diode.DataDiodeBridge('/tmp/tfc-test-input.sock', '/tmp/tfc-test-output.sock',
                                       diode.DataDiodeSimulatorSettings())
        self.bridges.append(bridge)
        listener      = Mock(spec=multiprocessing.connection.Listener)
        first, second = Mock(spec=diode.SocketConnection), Mock(spec=diode.SocketConnection)

        listener.accept.side_effect = [first, second]
        first.recv.side_effect      = EOFError

        def receive() -> bytes:
            """Stop after the second packet-scoped connection delivers its packet."""
            bridge._stop_event.set()
            return b'packet'

        second.recv.side_effect = receive
        with patch('multiprocessing.connection.Listener', return_value=listener) as listen, \
                patch('src.gui.local_testing.data_diode_sim.time.sleep') as sleep:
            bridge._rx_loop()
        listen.assert_called_once_with('/tmp/tfc-test-input.sock')
        self.assertEqual(listener.accept.call_count, 2)
        self.assertEqual(bridge._queue.get_nowait(), b'packet')
        listener.close.assert_called_once_with()
        first.close.assert_called_once_with()
        second.close.assert_called_once_with()
        sleep.assert_not_called()
        bridge._stop_event.clear()
        bridge._queue.put(b'forward')
        output = Mock(spec=diode.SocketConnection)
        output.send.side_effect = lambda _packet: bridge._stop_event.set()
        with patch('multiprocessing.connection.Client', return_value=output), \
                patch.object(bridge, '_wait_for_animation_delay') as delay:
            bridge._tx_loop()
        output.send.assert_called_once_with(b'forward')
        delay.assert_not_called()
