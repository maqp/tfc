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
import multiprocessing
import multiprocessing.connection
import os
import queue
import random
import socket
import threading
import time

from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from math import isfinite
from pathlib import Path
from typing import cast, Optional as O, Protocol, TypeAlias

from PySide6.QtCore import QObject, QPointF, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPen, QPolygonF
from PySide6.QtWidgets import QButtonGroup, QDialog, QDoubleSpinBox, QFormLayout, QFrame, QHBoxLayout, QLabel, QRadioButton, QScrollArea, QSizePolicy, QSpinBox, QVBoxLayout, QWidget

from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.gateway.local_test import LocalTestDiodeLink
from src.common.statics import DataDiodeLaunchArguments as DDLA, DataDiodeSimState as DDS, NetworkLiterals, SocketNumber
from src.common.utils.io import get_working_dir, read_bounded_file
from src.gui.common.theme.colors import ACCENT, ACCENT_HIGHLIGHT, BG_1_PANEL, CARD_OUTLINE, DANGER, DANGER_HIGHLIGHT, TEXT_HEADER, TEXT_MUTED
from src.gui.common.widgets.buttons import ActionButton


DIODE_SETTINGS_FILE_NAME         = 'data_diode_simulators.json'
DIODE_COLUMN_WIDTH               = 190
DIODE_ANIMATION_TICKS            = 16
DIODE_ANIMATION_INTERVAL_MS      = 40
DIODE_ANIMATION_DURATION_SECONDS = DIODE_ANIMATION_TICKS * DIODE_ANIMATION_INTERVAL_MS / 1000.0


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘


@dataclass(slots=True)
class DataDiodeSimulatorSettings:
    """Persistent fault-injection settings for one GUI data diode simulator."""
    packet_drop_rate      : float = 0.0
    error_rate            : float = 0.0
    min_error_bytes       : int   = 1
    max_error_bytes       : int   = 1
    min_error_chunk_bytes : int   = 1
    max_error_chunk_bytes : int   = 1

    @classmethod
    def from_json(cls, data: object) -> 'DataDiodeSimulatorSettings':
        """Return sanitized settings loaded from JSON."""
        if not isinstance(data, dict):
            return cls()

        defaults = cls()
        return cls(packet_drop_rate      = _clamp_float(data.get('packet_drop_rate'),    defaults.packet_drop_rate,      0.0,     100.0),
                   error_rate            = _clamp_float(data.get('error_rate'),          defaults.error_rate,            0.0,     100.0),
                   min_error_bytes       = _clamp_int(data.get('min_error_bytes'),       defaults.min_error_bytes,       0,   1_000_000),
                   max_error_bytes       = _clamp_int(data.get('max_error_bytes'),       defaults.max_error_bytes,       0,   1_000_000),
                   min_error_chunk_bytes = _clamp_int(data.get('min_error_chunk_bytes'), defaults.min_error_chunk_bytes, 0,   1_000_000),
                   max_error_chunk_bytes = _clamp_int(data.get('max_error_chunk_bytes'), defaults.max_error_chunk_bytes, 0,   1_000_000))

    def can_malform_packet(self) -> bool:
        """Return True when the settings can change at least one packet byte."""
        return (self.max_error_bytes > 0
                and self.max_error_bytes >= self.min_error_bytes
                and self.max_error_chunk_bytes > 0
                and self.max_error_chunk_bytes >= self.min_error_chunk_bytes)


def _clamp_float(value   : object,
                 default : float,
                 minimum : float,
                 maximum : float,
                 ) -> float:
    """Return a bounded float loaded from JSON."""
    if not isinstance(value, (str, bytes, bytearray, memoryview, int, float)):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not isfinite(parsed):
        return default
    return max(minimum, min(maximum, parsed))


def _clamp_int(value   : object,
               default : int,
               minimum : int,
               maximum : int,
               ) -> int:
    """Return a bounded integer loaded from JSON."""
    if not isinstance(value, (str, bytes, bytearray, memoryview, int, float)):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(minimum, min(maximum, parsed))


def profile_socket_number(base_socket: SocketNumber, local_test_profile: int) -> int:
    """Return a local-testing socket number for the active profile."""
    return int(base_socket) + ((int(local_test_profile) - 1) * 10)


def diode_orientation_map(mirrored_layout: bool) -> dict[str, DDLA]:
    """Return diode orientation variants for the current visual layout."""
    if mirrored_layout: return {'source_to_relay': DDLA.SCNCRL, 'relay_to_destination': DDLA.NCDCRL}
    else:               return {'source_to_relay': DDLA.SCNCLR, 'relay_to_destination': DDLA.NCDCLR}


def diode_endpoints(local_test_profile: int) -> dict[str, tuple[int, int]]:
    """Return input/output sockets for both GUI data diode simulators."""
    return {'source_to_relay'      : (profile_socket_number(SocketNumber.SRC_DD_LISTEN, local_test_profile),
                                      profile_socket_number(SocketNumber.RP_LISTEN,     local_test_profile)),
            'relay_to_destination' : (profile_socket_number(SocketNumber.DST_DD_LISTEN, local_test_profile),
                                      profile_socket_number(SocketNumber.DST_LISTEN,    local_test_profile))}


def load_diode_settings() -> dict[str, DataDiodeSimulatorSettings]:
    """Load persistent data diode simulator settings for this local-test profile."""
    path = Path(get_working_dir()) / DIODE_SETTINGS_FILE_NAME
    try:
        raw = json.loads(read_bounded_file(path, 16 * 1024).decode())
    except (OSError, ValueError, RecursionError):
        raw = {}

    raw = raw if isinstance(raw, dict) else {}
    return {'source_to_relay'      : DataDiodeSimulatorSettings.from_json(raw.get('source_to_relay')),
            'relay_to_destination' : DataDiodeSimulatorSettings.from_json(raw.get('relay_to_destination'))}


def save_diode_settings(settings_by_key: dict[str, DataDiodeSimulatorSettings]) -> None:
    """Persist data diode simulator settings for this local-test profile."""
    path    = Path(get_working_dir()) / DIODE_SETTINGS_FILE_NAME
    payload = {key: asdict(settings) for key, settings in settings_by_key.items()}
    try:
        path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding='utf-8')
    except OSError:
        return


class SocketConnection(Protocol):
    """Portable multiprocessing connection operations used by a diode bridge."""

    def fileno(self) -> int:
        """Return the descriptor for the connection's socket."""

    def recv(self) -> bytes:
        """Receive one serialized packet."""

    def send(self, packet: bytes) -> None:
        """Send one serialized packet."""

    def close(self) -> None:
        """Close the connection."""


SocketHandle: TypeAlias = multiprocessing.connection.Listener | SocketConnection

_diode_bridges_for_fork_cleanup: list['DataDiodeBridge'] = []


def _close_inherited_diode_handles_after_fork() -> None:
    """Close GUI data diode socket handles inherited by forked backend workers."""
    for bridge in tuple(_diode_bridges_for_fork_cleanup):
        try:
            bridge.close_inherited_socket_handles()
        except OSError:
            pass


if hasattr(os, 'register_at_fork'):
    os.register_at_fork(after_in_child=_close_inherited_diode_handles_after_fork)


class DataDiodeBridge(QObject):
    """Background socket bridge for one GUI data diode simulator."""

    packet_flow     = Signal(str)
    packet_received = Signal()
    armed_changed   = Signal(bool, bool)
    status_changed  = Signal(str)

    def __init__(self,
                 input_socket  : int | str,
                 output_socket : int | str,
                 settings      : DataDiodeSimulatorSettings,
                 ) -> None:
        """Create a bridge between a program output socket and input socket."""
        super().__init__()
        self._input_socket               = input_socket
        self._output_socket              = output_socket
        self._settings                   = settings
        self._queue : queue.Queue[bytes] = queue.Queue()
        self._lock                       = threading.Lock()
        self._drop_next                  = False
        self._malform_next               = False
        self._rx_connected               = False
        self._tx_connected               = False

        self._status: str = DDS.IDLE

        self._stop_event                      = threading.Event()
        self._threads: list[threading.Thread] = []

        self._listener     : O[multiprocessing.connection.Listener] = None
        self._rx_interface : O[SocketConnection]                    = None
        self._tx_interface : O[SocketConnection]                    = None
        _diode_bridges_for_fork_cleanup.append(self)

    def start(self) -> None:
        """Start the receiver and transmitter bridge threads."""
        self._listener = self._open_input_listener()
        for target in (self._rx_loop, self._tx_loop):
            thread = threading.Thread(target=target, daemon=True)
            self._threads.append(thread)
            thread.start()

    def stop(self) -> None:
        """Ask bridge threads to stop."""
        self._stop_event.set()

        # Closing our copy can leave the reader waiting on a copy inherited by a worker.
        output = self._tx_interface
        if output is not None:
            try:
                with socket.socket(fileno=os.dup(output.fileno())) as connection:
                    connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        self._close_socket_handles()
        for thread in self._threads:
            thread.join(timeout=0.2)
        try:
            _diode_bridges_for_fork_cleanup.remove(self)
        except ValueError:
            pass

    def close_inherited_socket_handles(self) -> None:
        """Close copied bridge sockets in forked backend worker processes."""
        self._close_socket_handles()

    def set_settings(self, settings: DataDiodeSimulatorSettings) -> None:
        """Apply updated fault-injection settings."""
        with self._lock:
            self._settings = settings
            if not settings.can_malform_packet():
                self._malform_next = False
                self.armed_changed.emit(self._drop_next, self._malform_next)

    def presentation_state(self) -> tuple[str, bool, bool]:
        """Read connection and one-shot state for the selected diode view."""
        with self._lock:
            return self._status, self._drop_next, self._malform_next

    def arm_drop_next(self) -> None:
        """Drop the next packet that reaches this bridge."""
        with self._lock:
            self._drop_next    = True
            self._malform_next = False
            self.armed_changed.emit(self._drop_next, self._malform_next)

    def arm_malform_next(self) -> None:
        """Malform the next packet that reaches this bridge."""
        with self._lock:
            if not self._settings.can_malform_packet():
                return
            self._drop_next    = False
            self._malform_next = True
            self.armed_changed.emit(self._drop_next, self._malform_next)

    def _rx_loop(self) -> None:
        """Accept packets from the transmitting local-test program.

        Retain the Unix listener between packet-scoped connections so GUI and
        sender-process writes can both arrive without replacing the listener.
        """
        while not self._stop_event.is_set():
            listener = self._listener
            interface: O[SocketConnection] = None
            if listener is None:
                listener = self._open_input_listener()
            if listener is None:
                time.sleep(0.1)
                continue

            try:
                self._set_endpoint_state(rx_connected=False)
                accepted_interface = cast(SocketConnection, cast(object, listener.accept()))
                interface = accepted_interface
                self._rx_interface = accepted_interface
                self._set_endpoint_state(rx_connected=True)

                while not self._stop_event.is_set():
                    packet = accepted_interface.recv()
                    self._queue.put(packet)
                    if not self._stop_event.is_set():
                        self.packet_received.emit()
            except (EOFError, KeyboardInterrupt, OSError):
                if isinstance(self._input_socket, int):
                    time.sleep(0.05)
            finally:
                self._close_handle(interface)
                if isinstance(self._input_socket, int) or interface is None or self._stop_event.is_set():
                    self._close_handle(listener)
                    self._listener = None
                self._rx_interface = None
                self._set_endpoint_state(rx_connected=False)

    def _open_input_listener(self) -> O[multiprocessing.connection.Listener]:
        """Open the simulator input listener for the configured profile socket."""
        try:
            address = ((NetworkLiterals.LOCALHOST, self._input_socket)
                       if isinstance(self._input_socket, int) else self._input_socket)
            listener = multiprocessing.connection.Listener(address)
        except OSError:
            self.status_changed.emit(f'Input {self._input_socket} busy')
            return None

        self._listener = listener
        return listener

    def _tx_loop(self) -> None:
        """Forward queued packets to the receiving local-test program."""
        while not self._stop_event.is_set():
            interface = self._connect_output()
            if interface is None:
                continue

            try:
                while not self._stop_event.is_set():
                    try:
                        packet = self._queue.get(timeout=0.1)
                    except queue.Empty:
                        continue
                    action, packet, manual_action = self._prepare_packet(packet)
                    if not self._stop_event.is_set():
                        self.packet_flow.emit(action)
                    if isinstance(self._input_socket, int):
                        self._wait_for_animation_delay()
                    if action == 'Dropped':
                        if manual_action:
                            self._emit_armed_state()
                        continue
                    try:
                        if not self._stop_event.is_set():
                            interface.send(packet)
                    finally:
                        if manual_action:
                            self._emit_armed_state()
            except (BrokenPipeError, EOFError, KeyboardInterrupt, OSError):
                time.sleep(0.05)
            finally:
                self._close_handle(interface)
                self._tx_interface = None
                self._set_endpoint_state(tx_connected=False)

    def _connect_output(self) -> O[SocketConnection]:
        """Connect to the receiving local-test program."""
        self._set_endpoint_state(tx_connected=False)
        while not self._stop_event.is_set():
            try:
                address = ((NetworkLiterals.LOCALHOST, self._output_socket)
                           if isinstance(self._output_socket, int) else self._output_socket)
                interface = cast(SocketConnection, cast(
                    object,
                    multiprocessing.connection.Client(address)))
                self._tx_interface = interface
                self._set_endpoint_state(tx_connected=True)
                return interface
            except socket.error:
                time.sleep(0.05)
        return None

    def _close_socket_handles(self) -> None:
        """Close active socket handles so worker threads can leave blocking calls."""
        for handle in (self._rx_interface, self._tx_interface, self._listener):
            self._close_handle(handle)

    def _wait_for_animation_delay(self) -> None:
        """Hold packets until the visible blink animation has finished."""
        deadline = time.monotonic() + DIODE_ANIMATION_DURATION_SECONDS
        while not self._stop_event.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(0.05, remaining))

    @staticmethod
    def _close_handle(handle: O[SocketHandle]) -> None:
        """Close a socket-like handle and ignore teardown races."""
        if handle is None:
            return
        try:
            handle.close()
        except OSError:
            pass

    def _set_endpoint_state(self,
                            *,
                            rx_connected: O[bool] = None,
                            tx_connected: O[bool] = None,
                            ) -> None:
        """Emit combined bridge status from both socket sides."""
        with self._lock:
            if rx_connected is not None:
                self._rx_connected = rx_connected
            if tx_connected is not None:
                self._tx_connected = tx_connected

            status: str
            if self._rx_connected and self._tx_connected: status = DDS.IDLE
            elif self._rx_connected:                      status = 'Waiting for Rx'
            elif self._tx_connected:                      status = 'Waiting for Tx'
            else:                                         status = 'Waiting'
            self._status = status

        if self._stop_event.is_set():
            return

        self.status_changed.emit(status)

    def _prepare_packet(self, packet: bytes) -> tuple[str, bytes, bool]:
        """Apply manual or random drop/malform decisions to a packet."""
        with self._lock:
            settings = self._settings
            if self._drop_next:
                self._drop_next = False
                return 'Dropped', packet, True
            if self._malform_next:
                self._malform_next = False
                return 'Malformed', malform_packet(packet, settings), True

        if random.uniform(0.0, 100.0) < settings.packet_drop_rate:
            return 'Dropped', packet, False
        if settings.can_malform_packet() and random.uniform(0.0, 100.0) < settings.error_rate:
            return 'Malformed', malform_packet(packet, settings), False
        return DDS.DATA_FLOW, packet, False

    def _emit_armed_state(self) -> None:
        """Emit current one-shot arm state."""
        with self._lock:
            drop_next    = self._drop_next
            malform_next = self._malform_next
        self.armed_changed.emit(drop_next, malform_next)

def malform_packet(packet: bytes, settings: DataDiodeSimulatorSettings) -> bytes:
    """Return a copy of a packet with randomly changed bytes."""
    if not packet or not settings.can_malform_packet():
        return packet

    packet_bytes = bytearray(packet)
    total_errors = min(len(packet_bytes), random.randint(max(1, settings.min_error_bytes),
                                                         settings.max_error_bytes))
    errors_written = 0

    while errors_written < total_errors:
        chunk_size = random.randint(max(1, settings.min_error_chunk_bytes), settings.max_error_chunk_bytes)
        chunk_size = min(chunk_size, total_errors - errors_written, len(packet_bytes))
        start      = random.randint(0, len(packet_bytes) - chunk_size)

        for offset in range(chunk_size):
            index     = start + offset
            old_value = packet_bytes[index]
            new_value = random.randrange(256)

            if new_value == old_value:
                new_value = (new_value + 1) % 256

            packet_bytes[index] = new_value
            errors_written += 1

    return bytes(packet_bytes)

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘


class DataDiodeSettingsDialog(QDialog):
    """Dialog for one simulator's fault-injection settings."""

    def __init__(self,
                 parent   : QWidget,
                 title    : str,
                 settings : DataDiodeSimulatorSettings,
                 ) -> None:
        """Create the settings dialog."""
        super().__init__(parent)
        self.setWindowTitle(f'{title} Settings')
        self.setModal(False)
        self._packet_drop_rate      = QDoubleSpinBox()
        self._error_rate            = QDoubleSpinBox()
        self._min_error_bytes       = QSpinBox()
        self._max_error_bytes       = QSpinBox()
        self._min_error_chunk_bytes = QSpinBox()
        self._max_error_chunk_bytes = QSpinBox()

        for rate_spin_box in (self._packet_drop_rate, self._error_rate):
            rate_spin_box.setRange(0.0, 100.0)
            rate_spin_box.setDecimals(1)
            rate_spin_box.setSingleStep(0.1)
            rate_spin_box.setSuffix('%')

        for byte_spin_box in (self._min_error_bytes,
                              self._max_error_bytes,
                              self._min_error_chunk_bytes,
                              self._max_error_chunk_bytes):
            byte_spin_box.setRange(0, 1_000_000)

        self._packet_drop_rate.setValue(settings.packet_drop_rate)
        self._error_rate.setValue(settings.error_rate)
        self._min_error_bytes.setValue(settings.min_error_bytes)
        self._max_error_bytes.setValue(settings.max_error_bytes)
        self._min_error_chunk_bytes.setValue(settings.min_error_chunk_bytes)
        self._max_error_chunk_bytes.setValue(settings.max_error_chunk_bytes)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(14)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.addRow('packet_drop_rate',      self._packet_drop_rate)
        form.addRow('error_rate',            self._error_rate)
        form.addRow('min_error_bytes',       self._min_error_bytes)
        form.addRow('max_error_bytes',       self._max_error_bytes)
        form.addRow('min_error_chunk_bytes', self._min_error_chunk_bytes)
        form.addRow('max_error_chunk_bytes', self._max_error_chunk_bytes)
        layout.addLayout(form)

        self._validation_label = QLabel()
        self._validation_label.setProperty('role', 'mutedLabel')
        layout.addWidget(self._validation_label)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.reject)
        self._save_button = ActionButton('Save')
        self._save_button.clicked.connect(self.accept)
        buttons.addWidget(cancel_button)
        buttons.addWidget(self._save_button)
        layout.addLayout(buttons)

        for byte_spin_box in (self._min_error_bytes,
                              self._max_error_bytes,
                              self._min_error_chunk_bytes,
                              self._max_error_chunk_bytes):
            byte_spin_box.valueChanged.connect(self._update_validation)
        self._update_validation()

    def settings(self) -> DataDiodeSimulatorSettings:
        """Return settings from the dialog fields."""
        return DataDiodeSimulatorSettings(packet_drop_rate      = self._packet_drop_rate.value(),
                                          error_rate            = self._error_rate.value(),
                                          min_error_bytes       = self._min_error_bytes.value(),
                                          max_error_bytes       = self._max_error_bytes.value(),
                                          min_error_chunk_bytes = self._min_error_chunk_bytes.value(),
                                          max_error_chunk_bytes = self._max_error_chunk_bytes.value())

    def _update_validation(self) -> None:
        """Update validation text and save button state."""
        settings = self.settings()
        valid    = settings.max_error_bytes >= settings.min_error_bytes
        valid    = valid and settings.max_error_chunk_bytes >= settings.min_error_chunk_bytes
        self._save_button.setEnabled(valid)
        if valid:
            if settings.can_malform_packet():
                text = 'Settings saved here are used by random errors and one-shot malform.'
            else:
                text = 'Malform is disabled because max error bytes or max chunk bytes is 0.'
            self._validation_label.setText(text)
        else:
            self._validation_label.setText('Max values must be equal to or greater than min values.')

class DataDiodeDiagram(QWidget):
    """Vector-rendered DIP8 optocoupler-style data diode diagram."""
    VIEWBOX_WIDTH  = 180.0
    VIEWBOX_HEIGHT = 240.0

    def __init__(self, orientation: DDLA) -> None:
        """Create the component diagram."""
        super().__init__()
        self._orientation = orientation

        self._action         : str  = DDS.IDLE
        self._runtime_status : str  = DDS.IDLE
        self._signal_high    : bool = False

        self.setMinimumSize(150, 190)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def sizeHint(self) -> QSize:
        """Return the preferred diagram size."""
        return QSize(160, 230)

    def set_runtime_status(self, status: str) -> None:
        """Set the connection-status tooltip shown for the component."""
        self._runtime_status = status
        if not self._signal_high:
            self.setToolTip(status)
        self.update()

    def set_signal_state(self, action: str, high: bool) -> None:
        """Set the center light-arrow blink state."""
        self._action      = action
        self._signal_high = high
        self.setToolTip(action if high else self._runtime_status)
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        """Draw the component."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        target = QRectF(6.0, 6.0, max(1.0, self.width() - 12.0), max(1.0, self.height() - 12.0))
        scale  = min(target.width() / self.VIEWBOX_WIDTH, target.height() / self.VIEWBOX_HEIGHT)
        width  = self.VIEWBOX_WIDTH * scale
        height = self.VIEWBOX_HEIGHT * scale

        painter.translate(target.center().x() - width / 2.0, target.center().y() - height / 2.0)
        painter.scale(scale, scale)
        if self._data_flows_right_to_left():
            painter.translate(self.VIEWBOX_WIDTH / 2.0, self.VIEWBOX_HEIGHT / 2.0)
            painter.rotate(180)
            painter.translate(-self.VIEWBOX_WIDTH / 2.0, -self.VIEWBOX_HEIGHT / 2.0)

        self._draw_component(painter)

    def _data_flows_right_to_left(self) -> bool:
        """Return True when packets move from the right program pane to the left."""
        return self._orientation in (DDLA.NCDCLR, DDLA.SCNCRL)

    def _draw_component(self, painter: QPainter) -> None:
        """Draw the DIP8 body, pins, LED, photodiode, and light arrows."""
        outline_pen = QPen(QColor(TEXT_MUTED),   2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        circuit_pen = QPen(QColor(TEXT_HEADER),  2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        muted_pen   = QPen(QColor(CARD_OUTLINE), 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)

        body   = QRectF(30.0, 20.0, 120.0, 200.0)
        pin_ys = (42.0, 86.0, 130.0, 174.0)
        painter.setPen(muted_pen)
        painter.setBrush(QColor(TEXT_MUTED))
        for y in pin_ys:
            painter.drawRect(QRectF(8.0,   y, 22.0, 18.0))
            painter.drawRect(QRectF(150.0, y, 22.0, 18.0))

        painter.setPen(outline_pen)
        painter.setBrush(QColor(BG_1_PANEL))
        painter.drawRect(body)
        painter.drawArc(QRectF(77.0, 13.0, 26.0, 18.0), 180 * 16, 180 * 16)

        painter.setPen(circuit_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        self._draw_led_side(painter)
        self._draw_photodiode_side(painter)
        self._draw_light_arrows(painter)

    @staticmethod
    def _draw_led_side(painter: QPainter) -> None:
        """Draw the LED side of the optocoupler."""
        x = 64.0
        painter.drawLine(QPointF(30.0,  51.0), QPointF(x, 51.0))
        painter.drawLine(QPointF(x,     51.0), QPointF(x, 106.0))
        painter.drawLine(QPointF(30.0, 183.0), QPointF(x, 183.0))
        painter.drawLine(QPointF(x,    183.0), QPointF(x, 142.0))

        led_triangle = QPolygonF([QPointF(52.0, 142.0),
                                  QPointF(76.0, 142.0),
                                  QPointF(   x, 106.0)])

        painter.drawPolygon(led_triangle)
        painter.drawLine(QPointF(50.0, 106.0),
                         QPointF(78.0, 106.0))

    @staticmethod
    def _draw_photodiode_side(painter: QPainter) -> None:
        """Draw the photodiode side of the optocoupler."""
        x = 116.0
        painter.drawLine(QPointF(150.0, 51.0),  QPointF(x, 51.0))
        painter.drawLine(QPointF(    x, 51.0),  QPointF(x, 102.0))
        painter.drawLine(QPointF(150.0, 183.0), QPointF(x, 183.0))
        painter.drawLine(QPointF    (x, 183.0), QPointF(x, 138.0))

        photodiode_triangle = QPolygonF([QPointF(104.0, 102.0),
                                         QPointF(128.0, 102.0),
                                         QPointF(    x, 138.0)])

        painter.drawPolygon(photodiode_triangle)
        painter.drawLine(QPointF(102.0, 138.0),
                         QPointF(130.0, 138.0))

    def _draw_light_arrows(self, painter: QPainter) -> None:
        """Draw the three center light arrows."""
        color = self._light_arrow_color()
        painter.setPen(QPen(QColor(color), 2.8, Qt.PenStyle.SolidLine,
                            Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))

        painter.setBrush(QColor(color))
        for start, end in ((QPointF(73.9, 116.7), QPointF(99.7,  108.1)),
                           (QPointF(76.3, 123.9), QPointF(102.1, 115.3)),
                           (QPointF(78.7, 131.1), QPointF(104.5, 122.5))):
            self._draw_arrow(painter, start, end)

    def _light_arrow_color(self) -> str:
        """Return the current light-arrow color."""
        if not self._signal_high:       return CARD_OUTLINE
        if self._action == 'Dropped':   return DANGER
        if self._action == 'Malformed': return DANGER_HIGHLIGHT
        return ACCENT_HIGHLIGHT

    @staticmethod
    def _draw_arrow(painter : QPainter,
                    start   : QPointF,
                    end     : QPointF,
                    ) -> None:
        """Draw one arrow in component coordinates."""
        dx = end.x() - start.x()
        dy = end.y() - start.y()

        length = max(1.0, (dx * dx + dy * dy) ** 0.5)

        unit_x = dx / length
        unit_y = dy / length

        normal_x = -unit_y
        normal_y = unit_x

        head_length = 6.0
        head_width  = 4.2

        base = QPointF(end.x() - unit_x * head_length,
                       end.y() - unit_y * head_length)

        painter.drawLine(start, end)
        painter.drawPolygon(QPolygonF([
            end,
            QPointF(base.x() + normal_x * head_width, base.y() + normal_y * head_width),
            QPointF(base.x() - normal_x * head_width, base.y() - normal_y * head_width),
        ]))

class DataDiodePanel(QFrame):
    """Narrow GUI data diode simulator panel."""

    def __init__(self,
                 key           : str,
                 title         : str,
                 orientation   : DDLA,
                 input_socket  : int,
                 output_socket : int,
                 settings      : DataDiodeSimulatorSettings,
                 settings_sink : Callable[[str, DataDiodeSimulatorSettings], None],
                 *,
                 local_link    : O[LocalTestDiodeLink] = None,
                 ) -> None:
        """Create a simulator panel and bridge."""
        super().__init__()

        self.setProperty('role', 'panel')
        self.setMinimumWidth(DIODE_COLUMN_WIDTH)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)

        self._key            = key
        self._title          = title
        self._orientation    = orientation
        self._settings       = settings
        self._settings_sink  = settings_sink
        self._animation_tick = 0

        self._animation_action : str = DDS.IDLE
        self._runtime_status   : str = DDS.IDLE

        self._interfaces: tuple[SerialInterfaceSettings, ...] = ()
        self._selected_diode = 0

        self._armed_state = (False, False)

        self._local_link = local_link
        self._bridges: dict[str, DataDiodeBridge] = {}
        self._fault_settings: dict[str, DataDiodeSimulatorSettings] = {}

        if local_link is not None:
            self._bridge = DataDiodeBridge(local_link.address('/dev/ttyUSB0', 'input'),
                                           local_link.address('/dev/ttyUSB0', 'output'), settings)
            self._bridges['/dev/ttyUSB0'] = self._bridge
            self._fault_settings['/dev/ttyUSB0'] = settings
            self._connect_local_bridge('/dev/ttyUSB0', self._bridge)
        else:
            self._bridge = DataDiodeBridge(input_socket, output_socket, settings)

            self._bridge.packet_flow   .connect(self._start_animation)
            self._bridge.armed_changed .connect(self._apply_armed_state)
            self._bridge.status_changed.connect(self._set_runtime_status)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        self._diode_count = QLabel('1 diode')
        self._diode_count.setProperty('role', 'panelFill')
        self._diode_count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._diode_count)

        selector = QWidget()
        selector.setProperty('role', 'panelFill')
        selector.setStyleSheet(f'''
            QRadioButton {{
                background: {BG_1_PANEL};
                border: 1px solid {CARD_OUTLINE};
                border-radius: 12px;
                color: {TEXT_MUTED};
                padding: 0 8px;
            }}
            QRadioButton::indicator {{
                width: 0;
                height: 0;
                border: none;
                background: transparent;
                image: none;
            }}
            QRadioButton:checked {{
                background: {ACCENT};
                color: {TEXT_HEADER};
            }}
        ''')
        self._diode_buttons = QButtonGroup(self)
        self._diode_buttons.idClicked.connect(self._select_diode)
        self._selector_layout = QHBoxLayout(selector)
        self._selector_layout.setContentsMargins(0, 0, 0, 0)
        self._selector_layout.setSpacing(4)
        self._selector_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._add_diode_button(0, 'Data Diode 1')

        selector_scroll = QScrollArea()
        selector_scroll.setWidgetResizable(True)
        selector_scroll.setFrameShape(QFrame.Shape.NoFrame)
        selector_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        selector_scroll.setFixedHeight(42)
        selector_scroll.setWidget(selector)
        layout.addWidget(selector_scroll)

        self._interface_label = QLabel('Data Diode 1')
        self._interface_label.setProperty('role', 'panelFill')
        self._interface_label.setTextFormat(Qt.TextFormat.PlainText)
        self._interface_label.setWordWrap(True)
        self._interface_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._interface_label)

        self._diagram = DataDiodeDiagram(orientation)
        layout.addWidget(self._diagram, stretch=1)

        self._drop_button    = ActionButton('Drop Packet')
        self._malform_button = ActionButton('Malform Packet')

        self._apply_button_role(self._drop_button,    'dataDiodeFaultAction')
        self._apply_button_role(self._malform_button, 'dataDiodeFaultAction')

        self._drop_button   .clicked.connect(self._drop_next)
        self._malform_button.clicked.connect(self._malform_next)

        layout.addWidget(self._drop_button)
        layout.addWidget(self._malform_button)

        self._settings_button = ActionButton('Settings')
        self._apply_button_role(self._settings_button, 'dataDiodeSettingsAction')
        self._settings_button.clicked.connect(self._open_settings)
        layout.addWidget(self._settings_button)

        self._timer = QTimer(self)
        self._timer.setInterval(DIODE_ANIMATION_INTERVAL_MS)
        self._timer.timeout.connect(self._advance_animation)
        self._refresh_controls()
        self._diagram.set_runtime_status(self._runtime_status)
        self._bridge.start()
        if local_link is not None:
            self.refresh_local_diodes()

    def _drop_next(self) -> None:
        """Arm a drop on the currently selected bridge."""
        self._bridge.arm_drop_next()

    def _malform_next(self) -> None:
        """Arm corruption on the currently selected bridge."""
        self._bridge.arm_malform_next()

    def _connect_local_bridge(self, device: str, bridge: DataDiodeBridge) -> None:
        """Route a bridge's signals only to its own selected diagram."""
        bridge.packet_flow   .connect(partial(self._local_packet_flow, device))
        bridge.armed_changed .connect(partial(self._local_armed_state, device))
        bridge.status_changed.connect(partial(self._local_status,      device))

    def _local_packet_flow(self, device: str, action: str) -> None:
        """Animate a packet only when its diode is selected."""
        if self._interfaces and self._interfaces[self._selected_diode].serial_interface == device:
            self._start_animation(action)

    def _local_armed_state(self,
                           device        : str,
                           drop_armed    : bool,
                           malform_armed : bool,
                           ) -> None:
        """Show one-shot state only for the selected diode."""
        if self._interfaces and self._interfaces[self._selected_diode].serial_interface == device:
            self._apply_armed_state(drop_armed, malform_armed)

    def _local_status(self, device: str, status: str) -> None:
        """Show connection status only for the selected diode."""
        if self._interfaces and self._interfaces[self._selected_diode].serial_interface == device:
            self._set_runtime_status(status)

    def refresh_local_diodes(self) -> None:
        """Apply in-memory edits to this direction's independent socket bridges."""
        if self._local_link is None:
            return
        interfaces = self._local_link.interfaces[:]
        enabled    = {interface.serial_interface for interface in interfaces if interface.enabled}
        for device in tuple(self._bridges):
            if device not in enabled:
                bridge = self._bridges.pop(device)
                bridge.stop()
                bridge.deleteLater()
        for interface in interfaces:
            device = interface.serial_interface
            if device not in self._fault_settings:
                self._fault_settings[device] = DataDiodeSimulatorSettings()
            if device in enabled and device not in self._bridges:
                bridge = DataDiodeBridge(self._local_link.address(device, 'input'),
                                         self._local_link.address(device, 'output'), self._fault_settings[device])
                self._bridges[device] = bridge
                self._connect_local_bridge(device, bridge)
                bridge.start()
        self.set_interfaces(interfaces)

    def set_interfaces(self, interfaces: Sequence[SerialInterfaceSettings]) -> None:
        """Display configured diodes, retaining selection by device path.

        An empty list keeps a legacy single simulator or clears a local link.
        """
        configured = tuple(interfaces)
        if configured == self._interfaces and (self._local_link is None or configured):
            return
        selected_path = (self._interfaces[self._selected_diode].serial_interface
                         if self._interfaces else None)
        self._interfaces = configured

        for button in self._diode_buttons.buttons():
            self._diode_buttons.removeButton(button)
            self._selector_layout.removeWidget(button)
            button.hide()
            button.deleteLater()

        selected = 0
        for index, interface in enumerate(configured):
            self._add_diode_button(index, interface.serial_interface)
            if interface.serial_interface == selected_path:
                selected = index
        if not configured and self._local_link is None:
            self._add_diode_button(0, 'Data Diode 1')

        count = len(configured) if self._local_link is not None else max(1, len(configured))
        self._diode_count.setText(f'{count} diode' if count == 1 else f'{count} diodes')
        if not count:
            self._interface_label.setText('No data diodes')
            self._interface_label.setToolTip('')
            self._diagram.set_runtime_status('Disabled')
            self._diagram.set_signal_state('Disabled', False)
            self._timer.stop()
            self._refresh_controls()
            return
        self._select_diode(selected)

    def _add_diode_button(self, index: int, tooltip: str) -> None:
        """Add one compact, keyboard-selectable radio pill."""
        button = QRadioButton(str(index + 1))
        button.setAccessibleName(f'Select data diode {index + 1}')
        button.setToolTip(tooltip)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setFixedHeight(24)
        self._diode_buttons.addButton(button, index)
        self._selector_layout.addWidget(button)
        button.setChecked(index == 0)

    def _select_diode(self, index: int) -> None:
        """Show the selected diode without transferring the active bridge state."""
        self._selected_diode = index
        cast(QRadioButton, self._diode_buttons.button(index)).setChecked(True)
        self._timer.stop()

        name   = f'Data Diode {index + 1}'
        status = self._runtime_status if index == 0 else 'Not connected'
        path   = ''
        if self._interfaces:
            interface = self._interfaces[index]
            name      = interface.name or name
            path      = interface.serial_interface
            if self._local_link is not None and path in self._bridges:
                self._bridge = self._bridges[path]
                self._settings = self._fault_settings[path]
                status, drop_armed, malform_armed = self._bridge.presentation_state()
                self._runtime_status = status
                self._armed_state = (drop_armed, malform_armed)
            if not interface.enabled:
                name   = f'{name} (disabled)'
                status = 'Disabled'
        self._interface_label.setText(name)
        self._interface_label.setToolTip(path)
        self._diagram.set_runtime_status(status)
        self._diagram.set_signal_state(status, False)
        self._refresh_controls()

    def stop(self) -> None:
        """Stop the socket bridge."""
        if self._local_link is None:
            self._bridge.stop()
        else:
            for bridge in self._bridges.values():
                bridge.stop()
            self._bridges.clear()

    @staticmethod
    def _apply_button_role(button: ActionButton, role: str) -> None:
        """Apply a simulator-specific dynamic stylesheet role."""
        button.setProperty('role',    role)
        button.setProperty('variant', None)
        button.style().unpolish(button)
        button.style().polish(button)
        button.update()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_settings(self) -> None:
        """Open simulator settings."""
        dialog = DataDiodeSettingsDialog(self, self._title, self._settings)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        self._settings = dialog.settings()
        self._bridge.set_settings(self._settings)
        key = self._key
        if self._local_link is not None:
            device = self._interfaces[self._selected_diode].serial_interface
            self._fault_settings[device] = self._settings
            key = f'{key}:{device}'
        self._settings_sink(key, self._settings)
        self._refresh_controls()

    def _start_animation(self, action: str) -> None:
        """Blink the simulator indicator for a forwarded or dropped packet."""
        if (self._local_link is None and self._selected_diode != 0
                or self._interfaces and not self._interfaces[self._selected_diode].enabled):
            return
        self._animation_action = action
        self._animation_tick   = 0
        self._timer.start()
        self._diagram.set_signal_state(action, True)

    def _advance_animation(self) -> None:
        """Advance the packet-flow animation."""
        self._animation_tick += 1
        if self._animation_tick >= DIODE_ANIMATION_TICKS:
            self._timer.stop()
            self._animation_action = self._runtime_status
            self._diagram.set_signal_state(self._runtime_status, False)
            return

        self._diagram.set_signal_state(self._animation_action, self._animation_tick % 2 == 0)

    def _set_runtime_status(self, status: str) -> None:
        """Set idle status text from bridge connection state."""
        self._runtime_status = status
        if (self._local_link is None and self._selected_diode != 0
                or self._interfaces and not self._interfaces[self._selected_diode].enabled):
            return
        self._diagram.set_runtime_status(status)
        if not self._timer.isActive():
            self._animation_action = status
            self._diagram.set_signal_state(status, False)

    def _apply_armed_state(self, drop_armed: bool, malform_armed: bool) -> None:
        """Reflect one-shot button arm state."""
        self._armed_state = (drop_armed, malform_armed)
        if not self._drop_button.isEnabled():
            drop_armed = malform_armed = False
        self._drop_button   .setText('Drop Armed'    if drop_armed    else 'Drop Packet')
        self._malform_button.setText('Malform Armed' if malform_armed else 'Malform Packet')

    def _refresh_controls(self) -> None:
        """Enable controls based on current settings."""
        active = self._selected_diode == 0 and (not self._interfaces or self._interfaces[0].enabled)
        if self._local_link is not None:
            active = bool(self._interfaces and self._interfaces[self._selected_diode].enabled)
        self._drop_button.setEnabled(active)
        self._malform_button.setEnabled(active and self._settings.can_malform_packet())
        self._settings_button.setEnabled(active)
        self._apply_armed_state(*self._armed_state)
