"""Shared serial failure popup and worker-event monitoring.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import time

from queue import Empty
from typing import Optional as O

from PySide6.QtCore import QEvent, QObject, Qt, QTimer, Signal
from PySide6.QtGui import QCloseEvent, QMouseEvent
from PySide6.QtWidgets import QDialog, QLabel, QVBoxLayout, QWidget

from src.common.exceptions import SerialInterfaceError
from src.common.gateway.gateway import Gateway
from src.gui.common.theme.colors import BG_2_RAISED, TEXT_CAUTION
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.chrome import Panel
from src.gui.common.widgets.dialogs import show_modeless_dialog


class SerialInterfaceDialog(QDialog):
    """Present serial failures using the owning program's application theme."""

    def __init__(self, owner: QWidget, message: str) -> None:
        super().__init__(owner)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.setWindowTitle('Serial Interface')
        self.setMinimumWidth(480)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)
        title = QLabel('Serial Interface')
        title.setObjectName('pageTitle')
        layout.addWidget(title)
        self.message = QLabel(message)
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        self.message.setWordWrap(True)
        self.message.setStyleSheet(f'color: {TEXT_CAUTION};')
        layout.addWidget(self.message)
        close = ActionButton('Close')
        close.clicked.connect(self.accept)
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)


class SerialInterfaceNotification(Panel):
    """Keep a lane-failure overlay visible until dismissed or resolved."""

    dismissed = Signal()

    def __init__(self, owner: QWidget, message: str) -> None:
        """Present a persistent warning with the message-notification appearance."""
        super().__init__()
        self.setParent(owner)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setFixedWidth(360)
        self.setStyleSheet(f'QFrame {{ background: {BG_2_RAISED}; border-radius: 4px; }} '
                           'QLabel { background: transparent; }')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        label = QLabel(message)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        label.setStyleSheet(f'color: {TEXT_CAUTION};')
        label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        layout.addWidget(label)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Dismiss this warning on a click, with no countdown."""
        self.close()
        event.accept()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Release the monitor's reference when the warning closes."""
        self.dismissed.emit()
        super().closeEvent(event)


class SerialInterfaceMonitor(QObject):
    """Show one popup per failure episode, including failures from forked workers."""

    def __init__(self, owner: QWidget) -> None:
        super().__init__(owner)
        self._owner          = owner
        self._gateway        = None  # type: O[Gateway]
        self._dialog         = None  # type: O[SerialInterfaceDialog]
        self._last_error     = ''
        self._expected_port  = ''
        self._device_missing = False
        self._stopped        = False

        self._configured_interfaces = False

        self._failed_interfaces : dict[tuple[str, str], float]                       = {}
        self._notifications     : dict[tuple[str, str], SerialInterfaceNotification] = {}

        owner.installEventFilter(self)

        self._timer = QTimer(self)
        self._timer.setInterval(250)
        self._timer.timeout.connect(self.poll)

    def show_error(self, message: str) -> None:
        """Reuse the current popup and suppress repeated reports after dismissal."""
        if self._stopped or message == self._last_error:
            return
        self._last_error = message
        if self._dialog is not None:
            self._dialog.message.setText(message)
            return
        dialog       = SerialInterfaceDialog(self._owner, message)
        self._dialog = dialog
        dialog.finished.connect(self._dialog_finished)
        show_modeless_dialog(self._owner, dialog)

    def _dialog_finished(self, _result: int) -> None:
        self._dialog = None

    def watch(self,
              gateway               : Gateway,
              *,
              configured_interfaces : bool = False,
              ) -> None:
        """Show settings recovery warnings and watch serial connection health."""
        if gateway.settings.settings_reset_warning:
            dialog = SerialInterfaceDialog(self._owner, gateway.settings.settings_reset_warning)
            show_modeless_dialog(self._owner, dialog)

        if gateway.settings.local_testing_mode and not configured_interfaces:
            return
        if gateway.settings.qubes or gateway.test_run:
            return
        self._configured_interfaces = configured_interfaces

        self._gateway       = gateway
        self._expected_port = str(gateway.tx_serial.port) if gateway.tx_serial is not None else ''
        self._last_error    = ''

        self._timer.start()

    def poll(self) -> None:
        """Present worker failures and detect serial device removal while idle."""
        if self._stopped or self._gateway is None:
            return
        if self._configured_interfaces:
            self._poll_interface_health()
            return
        for message, port in self._gateway.drain_serial_events():
            if message:
                self.show_error(message)
            else:
                self._expected_port  = port
                self._last_error     = ''
                self._device_missing = False
                if self._dialog is not None:
                    self._dialog.accept()
        # Detect unplugging even when an idle Transmitter is not writing packets.
        missing = bool(self._expected_port) and not os.path.exists(self._expected_port)
        if missing and not self._device_missing:
            self.show_error(SerialInterfaceError.DISCONNECTED)
        elif not missing and self._device_missing:
            self._last_error = ''
        self._device_missing = missing

    def _poll_interface_health(self) -> None:
        """Show threshold alerts and repeat only dismissed, still-failed warnings."""
        gateway = self._gateway
        if gateway is None:
            return
        while True:
            try:
                direction, device, failed = gateway.serial_health_events.get_nowait()
            except Empty:
                break
            key = (direction, device)
            if failed:
                self._failed_interfaces.setdefault(key, float('-inf'))
            else:
                self._failed_interfaces.pop(key, None)
                notification = self._notifications.get(key)
                if notification is not None:
                    notification.close()

        now = time.monotonic()
        for key, last_shown in tuple(self._failed_interfaces.items()):
            direction, device = key
            interfaces = gateway.settings.serial_interfaces
            link = gateway.local_test_input if direction == 'Input' else gateway.local_test_output
            if link is not None:
                interfaces = link.interfaces[:]
            if not any(interface.enabled and interface.serial_interface == device for interface in interfaces):
                self._failed_interfaces.pop(key, None)
                notification = self._notifications.get(key)
                if notification is not None:
                    notification.close()
                continue
            if now - last_shown < gateway.dead_interface_notification_delay_s.value:
                continue
            self._failed_interfaces[key] = now
            if key in self._notifications:
                continue
            name    = next((interface.name for interface in interfaces if interface.serial_interface == device), '')
            label   = f'{name} ({device})' if name else device
            message = (f'{direction} interface {label} is not delivering packets. '
                       'Repeated logical transmissions have failed on this interface. '
                       'Check the adapter and data diode. Click to dismiss.')

            notification = SerialInterfaceNotification(self._owner, message)
            notification.dismissed.connect(lambda current_key=key: self._notification_finished(current_key))
            self._notifications[key] = notification
            notification.show()
            notification.raise_()
        self._position_notifications()

    def _notification_finished(self, key: tuple[str, str]) -> None:
        """Release only the dismissed lane's overlay."""
        self._notifications.pop(key, None)
        self._position_notifications()

    def _position_notifications(self) -> None:
        """Stack visible interface warnings at the owning window's top right."""
        y_pos = 16
        for notification in self._notifications.values():
            notification.adjustSize()
            notification.move(max(0, self._owner.width() - notification.width() - 16), y_pos)
            y_pos += notification.height() + 10

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Keep persistent warnings anchored after a window resize."""
        if watched is self._owner and event.type() == QEvent.Type.Resize:
            self._position_notifications()
        return super().eventFilter(watched, event)

    def reset(self) -> None:
        """Allow a fresh startup attempt to report the same failure again."""
        self._last_error = ''

    def stop(self) -> None:
        """Stop monitoring and retire the popup when its owning program closes."""
        self._stopped = True
        self._timer.stop()
        if self._dialog is not None:
            self._dialog.reject()
        for notification in tuple(self._notifications.values()):
            notification.close()
        self._failed_interfaces.clear()
