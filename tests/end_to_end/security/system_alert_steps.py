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

import time

from collections.abc import Callable
from datetime import datetime
from typing import Literal, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel

from src.common.statics import DatagramHeader, FieldLength
from src.gui.common.theme.colors import BUTTON_CANVAS, TEXT_CAUTION, TEXT_DANGER
from src.gui.receiver.application_shell.whois_notification import WhoisNotification
from src.gui.receiver.common import MANAGED_NOTICE_TEXT, SYSTEM_LOG_UID


if TYPE_CHECKING:
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


WARNING_PREFIX = 'Warning! Discarded Relay packet 9223372036854775808:'
DANGER_PREFIX  = 'Error: Received packet payload failed validation.'


# noinspection PyProtectedMember
def queue_alert_packet(journey  : 'PreparedUsersJourney',
                       severity : Literal['warning', 'danger'],
                       ) -> str:
    """Submit invalid transport data to the real Receiver dispatcher, not the GUI."""
    rx: 'ReceiverMainWindow' = journey.window.receiver._conversation_page
    backend = rx._backend
    if backend is None:
        raise AssertionError('A system alert requires the authenticated Receiver backend')
    if severity == 'warning':
        # An excessive gap is rejected before changing the legitimate packet sequence.
        packet = (2 ** 63).to_bytes(FieldLength.ENCODED_INTEGER) + b'alert gap'
        prefix = WARNING_PREFIX
    else:
        # Invalid bootstrap length cannot replace the installed local key.
        packet = DatagramHeader.LOCAL_KEY + b'not a local key'
        prefix = DANGER_PREFIX
    wire = backend.gateway.add_error_correction(packet)
    backend.queues.from_gwr_to_dispatcher_datagrams.put((datetime.now(), wire))
    return prefix


# noinspection PyProtectedMember
def check_alert_preview(journey : 'PreparedUsersJourney',
                        text    : str,
                        color   : str,
                        ) -> WhoisNotification:
    """Require the actual System overlay with plain text and matching severity colors."""
    popup: O[WhoisNotification] = journey.window.receiver._whois_notification
    if popup is None or not popup.isVisible():
        raise AssertionError('Receiver did not display its system alert preview')
    labels = [label for label in popup.findChildren(QLabel) if label is not popup._countdown]
    if [label.text() for label in labels] != ['System', text]:
        raise AssertionError('The system alert preview showed the wrong author or diagnostic')
    if any(label.textFormat() != Qt.TextFormat.PlainText or f'color: {color};' not in label.styleSheet()
           for label in labels):
        raise AssertionError('The system alert preview lost its severity color or plain-text rendering')
    return popup


# noinspection PyProtectedMember
def receive_alert(journey      : 'PreparedUsersJourney',
                  severity     : Literal['warning', 'danger'],
                  continuation : Callable[[str], None],
                  ) -> None:
    """Wait for one real diagnostic and its matching notification signal and overlay."""
    rx: 'ReceiverMainWindow' = journey.window.receiver._conversation_page
    prefix    = WARNING_PREFIX if severity == 'warning' else DANGER_PREFIX
    before    = sum(row.content.startswith(prefix) for row in rx._conversation_state.system_log_messages)
    requested = QSignalSpy(rx.system_alert_requested)
    queue_alert_packet(journey, severity)

    # noinspection PyProtectedMember
    def received() -> bool:
        """Accept only a new worker diagnostic rather than an existing warning."""
        return sum(row.content.startswith(prefix) for row in rx._conversation_state.system_log_messages) > before

    # noinspection PyProtectedMember
    def shown() -> None:
        """Compare the notification against the actual diagnostic emitted by the worker."""
        messages = [row for row in rx._conversation_state.system_log_messages if row.content.startswith(prefix)]
        color    = TEXT_CAUTION if severity == 'warning' else TEXT_DANGER
        if len(messages) != before + 1 or requested.count() != 1 or requested.at(0) != [messages[-1].content, color]:
            raise AssertionError('A real system diagnostic was duplicated or emitted the wrong alert')
        check_alert_preview(journey, messages[-1].content, color)
        continuation(messages[-1].content)

    journey.wait('real Receiver diagnostic and colored system alert', received, shown)


# noinspection PyProtectedMember
def check_blinking_indicator(journey: 'PreparedUsersJourney', color: str) -> None:
    """Observe both painted blink phases using the running application timer."""
    rx: 'ReceiverMainWindow' = journey.window.receiver._conversation_page
    indicator = rx.system_log_indicator
    styles: set[str] = set()
    started = time.monotonic()
    while time.monotonic() - started < 2:
        styles.add(indicator.styleSheet())
        QTest.qWait(50)
    if (not indicator._blink_timer.isActive() or indicator._unread_color != color
            or not any(f'background: {color};' in style for style in styles)
            or not any(f'background: {BUTTON_CANVAS};' in style for style in styles)):
        raise AssertionError('The unread System Log indicator did not alternate its severity color and gray')
    if indicator.isChecked() or rx._conversation_state.active_uid != journey.contact_uid():
        raise AssertionError('An unread system alert unexpectedly selected System Log')


# noinspection PyProtectedMember
def read_system_alerts(journey: 'PreparedUsersJourney', texts: list[str]) -> None:
    """Read alerts through Source navigation and require visible colored history and reset."""
    tx = journey.window.transmitter._conversation_page
    rx: 'ReceiverMainWindow' = journey.window.receiver._conversation_page
    QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)

    # noinspection PyProtectedMember
    def read() -> bool:
        """Wait until the authenticated navigation command selects and renders System Log."""
        return rx._conversation_state.active_uid == SYSTEM_LOG_UID and all(text in rx._messages.toPlainText() for text in texts)

    # noinspection PyProtectedMember
    def cleared() -> None:
        """Require reading to stop both blink phases without removing the diagnostics."""
        indicator = rx.system_log_indicator
        if (not indicator.isChecked() or indicator._blink_timer.isActive()
                or indicator._unread_color is not None or indicator.styleSheet()):
            raise AssertionError('Reading System Log did not reset its unread alert indication')
        html = rx._conversation_state.rendered_transcript_html or ''
        for text in texts:
            color = TEXT_CAUTION if text.startswith(WARNING_PREFIX) else TEXT_DANGER
            if f'color: {color};' not in html:
                raise AssertionError('The System Log diagnostic lost its severity color')
        journey.finish_command()

    journey.wait('Source selects the Receiver System Log and shows its alerts', read, cleared)


# noinspection PyProtectedMember
def check_warning_alert(journey: 'PreparedUsersJourney') -> None:
    """Dismiss a warning while keeping its unread blink until Source selects System Log."""
    tx = journey.window.transmitter._conversation_page
    rx: 'ReceiverMainWindow' = journey.window.receiver._conversation_page
    selected = tx.selected_address

    # noinspection PyProtectedMember
    def warning_shown(text: str) -> None:
        """Keep the active chat, explain passive Receiver navigation, and dismiss only the preview."""
        popup = check_alert_preview(journey, text, TEXT_CAUTION)
        QTest.mouseClick(rx.system_log_indicator, Qt.MouseButton.LeftButton)
        if (tx.selected_address != selected or rx._conversation_state.active_uid != journey.contact_uid()
                or not rx._managed_notice.isVisible() or rx._managed_notice.text() != MANAGED_NOTICE_TEXT):
            raise AssertionError('Clicking Receiver System Log changed Source navigation or hid its ownership notice')
        dismissed = QSignalSpy(popup.dismissed)
        QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
        if dismissed.count() != 1 or journey.window.receiver._whois_notification is not None:
            raise AssertionError('Clicking the alert did not dismiss exactly its preview')
        check_blinking_indicator(journey, TEXT_CAUTION)
        read_system_alerts(journey, [text])

    receive_alert(journey, 'warning', warning_shown)


def read_error_alert(journey: 'PreparedUsersJourney') -> None:
    """Open System Log from Transmitter after observing the Receiver blink red."""
    def error_shown(text: str) -> None:
        """Observe the unread error and then read it in System Log."""
        check_blinking_indicator(journey, TEXT_DANGER)
        read_system_alerts(journey, [text])

    receive_alert(journey, 'danger', error_shown)


# noinspection PyProtectedMember
def check_danger_priority(journey: 'PreparedUsersJourney') -> None:
    """Prioritize an unread error over warnings, even after its newer preview expires."""
    shell = journey.window.receiver
    rx: 'ReceiverMainWindow' = shell._conversation_page
    texts: list[str] = []

    def warning_shown(text: str) -> None:
        """Start with an ordinary caution alert before a more severe error arrives."""
        texts.append(text)
        check_blinking_indicator(journey, TEXT_CAUTION)
        receive_alert(journey, 'danger', danger_shown)

    def danger_shown(text: str) -> None:
        """Replace the warning overlay and promote the unread indicator to danger."""
        texts.append(text)
        check_blinking_indicator(journey, TEXT_DANGER)
        receive_alert(journey, 'warning', later_warning)

    # noinspection PyProtectedMember
    def later_warning(text: str) -> None:
        """Keep the indicator red when a newer caution preview replaces the error."""
        texts.append(text)
        check_blinking_indicator(journey, TEXT_DANGER)
        # Headless Qt can leave the overlay hovered after moving the pointer away.
        QTest.mouseMove(rx.system_log_indicator)
        popup = shell._whois_notification
        if popup is not None and popup._hovered:
            QApplication.sendEvent(popup, QEvent(QEvent.Type.Leave))

        def expired() -> None:
            """Retain unread severity after preview timeout, then read all alerts."""
            check_blinking_indicator(journey, TEXT_DANGER)
            read_system_alerts(journey, texts)

        # noinspection PyProtectedMember
        journey.wait('system alert preview expires without reading System Log',
                     lambda: shell._whois_notification is None, expired)

    receive_alert(journey, 'warning', warning_shown)


# noinspection PyProtectedMember
def check_locked_alerts(journey: 'PreparedUsersJourney') -> None:
    """Hide a live preview and newly arriving errors until the correct password unlocks Receiver."""
    shell = journey.window.receiver
    rx: 'ReceiverMainWindow' = shell._conversation_page
    backend = rx._backend
    if backend is None:
        raise AssertionError('Locked alert coverage requires the authenticated Receiver backend')
    queues = backend.queues
    requested = QSignalSpy(rx.system_alert_requested)
    refreshes = QSignalSpy(shell._conversation_refresh_timer.timeout)

    # noinspection PyProtectedMember
    def warning_shown(text: str) -> None:
        """Lock over a visible warning, then queue real caution and danger diagnostics."""
        popup = check_alert_preview(journey, text, TEXT_CAUTION)
        journey.lock_receiver_over_preview(popup)
        before  = tuple(rx._conversation_state.system_log_messages)
        emitted = requested.count()
        queue_alert_packet(journey, 'warning')
        queue_alert_packet(journey, 'danger')
        prefixes = (WARNING_PREFIX, DANGER_PREFIX)
        ticks    = refreshes.count()

        # noinspection PyProtectedMember
        def private() -> bool:
            """Observe queued worker events across refreshes without exposing or consuming them."""
            if (shell._locked_widget is not rx or shell._stack.currentWidget() is not shell._login_page
                    or rx.isVisible() or shell._whois_notification is not None or requested.count() != emitted
                    or tuple(rx._conversation_state.system_log_messages) != before
                    or any(p.isVisible() for p in shell.findChildren(WhoisNotification))):
                raise AssertionError('Locked Receiver exposed or consumed a system alert')
            for label in shell.findChildren(QLabel):
                if label.isVisible() and any(prefix in label.text() for prefix in [text, *prefixes]):
                    raise AssertionError('A visible lock-screen label exposed the system diagnostic')
            return queues.receiver_system_messages.qsize() >= 2 and refreshes.count() >= ticks + 2

        # noinspection PyProtectedMember
        def unlocked() -> None:
            """Reveal queued diagnostics after authentication with danger winning the batch."""
            messages = rx._conversation_state.system_log_messages[len(before):]
            if len(messages) != 2 or requested.count() != emitted + 1:
                raise AssertionError('Unlocking Receiver lost, duplicated, or separately exposed batched alerts')
            error = next(message.content for message in messages if message.content.startswith(DANGER_PREFIX))
            check_alert_preview(journey, error, TEXT_DANGER)
            check_blinking_indicator(journey, TEXT_DANGER)
            read_system_alerts(journey, [text, *(message.content for message in messages)])

        def correct_password() -> None:
            """Keep diagnostics private after rejection, then authenticate the retained page."""
            if not private():
                raise AssertionError('A rejected Receiver password lost the queued diagnostics')
            journey.submit_login('receiver', journey.password_old)
            # noinspection PyProtectedMember
            journey.wait('authenticated Receiver drains its pending system diagnostics',
                         lambda: shell._locked_widget is None
                         and len(rx._conversation_state.system_log_messages) >= len(before) + 2, unlocked)

        def wrong_password() -> None:
            """Reject a wrong password while worker-generated diagnostics stay queued."""
            journey.submit_login('receiver', 'wrong-system-alert-password')
            # noinspection PyProtectedMember
            journey.wait('incorrect Receiver password rejected with private alerts',
                         lambda: 'Invalid master password' in shell._login_page._status.text(), correct_password)

        journey.wait('real diagnostics queued while Receiver remains locked', private, wrong_password)

    receive_alert(journey, 'warning', warning_shown)
