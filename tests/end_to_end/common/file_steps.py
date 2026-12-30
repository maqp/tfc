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
import random
import subprocess
import time

from functools import partial
from pathlib import Path
from typing import Callable
from unittest.mock import patch
from urllib.parse import unquote

from PySide6.QtCore import QPoint, Qt, QUrl
from PySide6.QtGui import QContextMenuEvent, QDesktopServices
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QLabel, QLineEdit, QMenu, QPushButton, QWidget

from src.backend.relay.classify_file import read_classified_file
from src.common.statics import DataDir
from src.gui.common.file_manager import reveal_file_in_manager
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay
from src.gui.receiver.common import RECEIVED_FILE_LINK_PREFIX
from tests.end_to_end.common.e2e_settings import GUI_RENDER_TIMEOUT_SECONDS, GUI_UPDATE_TIMEOUT_SECONDS
from tests.end_to_end.common.gui_input import check_action_password, reject_action_password
from tests.end_to_end.common.history_steps import HistorySteps
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.statics import User
from tests.end_to_end.help.help_steps import check_help_page, close_help
from tests.end_to_end.one_on_one_files.classification_packets import read_classification_probe


FILE_BYTES = random.Random(2609).randbytes(512)


def select_file(picker: QFileDialog, path: Path) -> None:
    """Open the file's directory, type its filename, and accept the exact selection."""
    picker.setDirectory(str(path.parent))
    filename = picker.findChild(QLineEdit, 'fileNameEdit')
    if filename is None:
        raise AssertionError('The file picker had no filename editor')
    filename.selectAll()
    if path.name.isascii() and path.name.isprintable():
        QTest.keyClicks(filename, path.name)
    else:
        # QFileDialog accepts pasted filenames that QtTest cannot type key by key.
        QApplication.clipboard().setText(path.name)
        QTest.keyClick(filename, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
    if picker.selectedFiles() != [str(path)]:
        raise AssertionError(f'The file picker selected a different path: {picker.selectedFiles()!r}')
    picker.accept()


def is_stored_file_name(actual: str, sent: str) -> bool:
    """Match Receiver's mandatory numeric suffix for a stored file."""
    prefix = f'{sent}.'
    return actual.startswith(prefix) and actual[len(prefix):].isdigit()


def choose_open_file_location(viewport: QWidget, position: QPoint) -> None:
    """Right-click the attachment and choose Open file location from Receiver's menu."""
    QApplication.sendEvent(viewport, QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                                       viewport.mapToGlobal(position)))
    menu = QApplication.activePopupWidget()
    if not isinstance(menu, QMenu) or not menu.isVisible():
        raise AssertionError('Receiver did not show a context menu for the received file')
    actions = menu.actions()
    labels  = [action.text() for action in actions]
    if labels != ['Open file location'] or not actions[0].isEnabled():
        menu.close()
        raise AssertionError(f'Expected only an enabled Open file location action, got {labels!r}')
    QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(actions[0]).center())


# noinspection PyProtectedMember
class FileSteps(HistorySteps):
    """Drive the visible file picker and inspect Receiver file events."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.expected_file_name = ''
        self.last_file_report   = 0.0
        self.relay_files_before = 0
        self.saw_file_progress  = False
        self.original_progress_handler: Callable[[list[FileReceptionDisplay]], None]

        self.classification_tokens: list[bytes] = []

    def reject_classification_during_masking(self) -> None:
        """Try the disabled menu row and reject an activation that reaches the backend."""
        tx    = self.window.transmitter._conversation_page
        relay = self.window.relay
        if not tx.traffic_masking_enabled():
            raise AssertionError('Classification rejection requires active traffic masking')
        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open during masking')
        if menu.classify_item.isEnabled() or menu.classify_item.toolTip() != 'Disabled during Traffic Masking':
            raise AssertionError('The Classify menu item did not explain its masking restriction')
        QTest.mouseClick(menu.classify_item, Qt.MouseButton.LeftButton)
        menu.close()

        # A queued activation must still be rejected if the menu was opened before masking started.
        tx.request_classify()
        if tx.backend.settings.auth_classify:
            self.authenticate_history_action()
        if tx._status.text() != 'Classify is disabled during Traffic Masking.':
            raise AssertionError('The backend did not visibly reject classification during masking')
        until = time.monotonic() + 1.5

        def blocked() -> bool:
            """Reject delayed picker, approval, authorization, or imported-file side effects."""
            backend = relay._backend
            prompt  = relay._classify_prompt
            if backend is None or backend.classify_file_token is not None:
                raise AssertionError('Rejected classification authorized an import on Relay')
            if prompt.file_dialog is not None or prompt.popover is not None:
                raise AssertionError('Rejected classification opened a Relay file prompt')
            if (Path.home() / 'Downloads' / 'tfc' / 'classified').exists():
                raise AssertionError('Rejected classification saved a file on Receiver')
            return time.monotonic() >= until

        self.wait('classification remains blocked during masking', blocked, self.finish_command)

    def check_no_contact_file_transfer(self) -> None:
        """Observe that local import/export actions never become ordinary contact attachments."""
        until = time.monotonic() + 1.5

        def no_attachment() -> bool:
            """Inspect all conversations, pending file prompts, progress, and received-file storage."""
            tx    = self.window.transmitter._conversation_page
            state = self.window.receiver._conversation_page._conversation_state
            for messages in tx._message_history_by_uid.values():
                if any(message.file_name for message in messages):
                    raise AssertionError('A local file operation queued an outgoing contact attachment')
            for messages in state.live_messages_by_uid.values():
                if any(message.file_name for message in messages):
                    raise AssertionError('A local file operation appeared as a contact attachment on Receiver')
            if tx._traffic_masked_file_confirmation_popover is not None:
                raise AssertionError('A local file operation opened a masked contact-file confirmation')
            if state.file_transfers or state.multicast_file_receptions:
                raise AssertionError('A local file operation started an ordinary contact-file transfer')
            if any(path.is_file() for path in Path(DataDir.RECEIVED_FILES).rglob('*')):
                raise AssertionError('A local file operation saved an ordinary contact attachment')
            return time.monotonic() >= until

        self.wait('no contact attachment from local file operations', no_attachment, self.finish_command)

    def reject_passthrough_during_masking(self) -> None:
        """Check the disabled menu item and reject a stale activation before opening prompts."""
        tx = self.window.transmitter._conversation_page
        if not tx.traffic_masking_enabled():
            raise AssertionError('Passthrough rejection requires active traffic masking')
        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open during masking')
        if menu.passthrough_item.isEnabled() or menu.passthrough_item.toolTip() != 'Disabled during Traffic Masking':
            raise AssertionError('The Passthrough menu item did not explain its masking restriction')
        QTest.mouseClick(menu.passthrough_item, Qt.MouseButton.LeftButton)
        menu.close()

        tx.request_passthrough()
        if tx._status.text() != 'Passthrough is disabled during Traffic Masking.':
            raise AssertionError('Transmitter did not report that masking blocked Passthrough')
        if (tx._action_authentication_popover is not None or tx._action_confirmation_popover is not None
                or self.visible_file_pickers()):
            raise AssertionError('Blocked Passthrough opened a prompt')
        self.finish_command()

    def choose_passthrough_file(self) -> None:
        """Use the Passthrough menu with the expected password rule and real file picker."""
        tx   = self.window.transmitter._conversation_page
        path = Path.cwd() / self.expected_file_name

        def no_file_prompt() -> bool:
            """Keep both file prompts closed while authentication is pending."""
            return not self.visible_file_pickers() and tx._action_confirmation_popover is None

        def choose() -> None:
            """Answer the picker while its modal event loop is running."""
            dialogs = self.visible_file_pickers()
            if len(dialogs) != 1 or dialogs[0].windowTitle() != 'Select file for Passthrough':
                raise AssertionError('Expected one Passthrough file picker')
            if self.expected_method == 'cancel-picker':
                dialogs[0].reject()
            else:
                select_file(dialogs[0], path)

        if self.expected_method != 'wrong-password':
            self.later(lambda: self.wait('Passthrough file picker', lambda: bool(self.visible_file_pickers()), choose))

        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible() or not menu.passthrough_item.isEnabled():
            raise AssertionError('Passthrough was not available in the Transmitter menu')
        QTest.mouseClick(menu.passthrough_item, Qt.MouseButton.LeftButton)

        if self.expected_method == 'wrong-password':
            reject_action_password(tx, no_file_prompt, 'Authenticate to send a file to Destination Computer.')
        elif self.expected_enabled:
            if not no_file_prompt():
                raise AssertionError('Passthrough opened a file prompt before authentication')
            self.authenticate_history_action()
        elif tx._action_authentication_popover is not None:
            raise AssertionError('Passthrough asked for a password after its rule was turned off')

    def answer_passthrough_confirmation(self) -> None:
        """Check the selected filename and answer the Destination Computer prompt."""
        tx           = self.window.transmitter._conversation_page
        confirmation = tx._action_confirmation_popover
        if confirmation is None or not confirmation.isVisible():
            raise AssertionError('Selecting a file omitted the Passthrough confirmation')

        description = confirmation.findChild(QLabel, 'mutedLabel')
        name        = Path(self.expected_file_name).name
        if description is None or description.text() != f'Send a copy of file {name} to Destination Computer?':
            raise AssertionError('The Passthrough confirmation did not name the selected file and its destination')
        if confirmation.confirm_button.text() != 'Yes' or confirmation.cancel_button.text() != 'Cancel':
            raise AssertionError('The Passthrough confirmation did not offer Yes and Cancel')

        button = confirmation.cancel_button if self.expected_method == 'decline' else confirmation.confirm_button
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)

    def send_passthrough(self) -> None:
        """Watch Receiver's real desktop-open request while driving Passthrough from Transmitter."""
        tx           = self.window.transmitter._conversation_page
        directory    = Path.home() / 'tfc' / 'from_source_computer'
        prior_status = tx._status.text()

        # Capture the desktop handoff for the entire workflow without launching a native file manager.
        with patch.object(QDesktopServices, 'openUrl', return_value=True) as open_url:
            self.choose_passthrough_file()
            if self.error is not None:
                return
            if self.expected_method in ('send', 'decline', 'oversized'):
                self.answer_passthrough_confirmation()
            if tx._action_confirmation_popover is not None or tx._action_authentication_popover is not None:
                raise AssertionError('Passthrough left a prompt open')

            status = tx._status.text()
            if self.expected_method == 'send':
                if status != 'Passthrough file queued for Destination Computer':
                    raise AssertionError(f'Transmitter did not queue the approved Passthrough file: {status!r}')
                deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS
                while not open_url.called and time.monotonic() < deadline:
                    QTest.qWait(50)
                open_url.assert_called_once_with(QUrl.fromLocalFile(str(directory)))
            else:
                expected_status = ('Passthrough file exceeds the maximum decompressed file size.'
                                   if self.expected_method == 'oversized' else prior_status)
                if status != expected_status:
                    raise AssertionError(f'Transmitter showed an unexpected Passthrough status: {status!r}')
                QTest.qWait(1500)
                open_url.assert_not_called()
                if directory.exists():
                    raise AssertionError('An unsent Passthrough file created the Receiver directory')

        self.finish_command()

    def request_classification(self) -> None:
        """Request an import from Transmitter and wait for Relay's new picker."""
        tx       = self.window.transmitter._conversation_page
        relay    = self.window.relay
        previous = relay._classify_prompt.file_dialog

        def request_from_menu() -> None:
            """Choose Classify from the Transmitter menu."""
            QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
            menu = tx._main_menu
            if menu is None or not menu.isVisible() or not menu.classify_item.isEnabled():
                raise AssertionError('Classify was not available in the Transmitter menu')
            QTest.mouseClick(menu.classify_item, Qt.MouseButton.LeftButton)

        if self.expected_method == 'check_password_policy':
            profile = tx.backend.onion_service.profiles.active_profile_pub_key
            relay_backend = relay._backend

            def request_is_pending() -> bool:
                """Keep the active profile and leave Relay's import authorization untouched."""
                return (relay_backend is not None and relay_backend.classify_file_token is None
                        and relay._classify_prompt.file_dialog is previous
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile)

            check_action_password(tx, request_from_menu, request_is_pending, self.authenticate_history_action,
                                  self.expected_enabled, 'Authorize one file import from Relay to Receiver.')
        else:
            request_from_menu()
            if tx.backend.settings.auth_classify:
                self.authenticate_history_action()
        if tx._status.text() != 'Select the file to classify on Relay Program':
            raise AssertionError('Transmitter did not direct the user to Relay')
        if tx._action_authentication_popover is not None:
            raise AssertionError('Classification left a password prompt open')

        def picker_ready() -> bool:
            """Remember the real prompt token only after Relay opens its picker."""
            picker  = relay._classify_prompt.file_dialog
            backend = relay._backend
            if picker is None or picker is previous or not picker.isVisible() or backend is None:
                return False
            token = backend.classify_file_token
            if token is None or token in self.classification_tokens:
                raise AssertionError('A new classification request reused an earlier token')
            if relay._classify_prompt.popover is not None:
                raise AssertionError('A superseded approval remained open beside the new picker')
            self.classification_tokens.append(token)
            return True

        self.wait('Relay opens the classification picker', picker_ready, self.finish_command)

    def choose_classification_file(self) -> None:
        """Select a file on Relay or cancel its picker without approving an upload."""
        prompt = self.window.relay._classify_prompt
        picker = prompt.file_dialog
        if picker is None or not picker.isVisible() or picker.windowTitle() != 'Select file to classify':
            raise AssertionError('Relay classification picker disappeared')
        if self.expected_method == 'cancel':
            picker.reject()
            if prompt.popover is not None:
                raise AssertionError('Canceling the classification picker opened an approval')
        else:
            path = Path.cwd() / self.expected_file_name
            select_file(picker, path)
            popover = prompt.popover
            if popover is None or not popover.isVisible():
                raise AssertionError('Selecting a Relay file omitted explicit upload approval')
            labels = [label.text() for label in popover.findChildren(QLabel)]
            if f'Are you sure you want to upload file {path.name} to Destination Computer?' not in labels:
                raise AssertionError('Classification approval named the wrong file or destination')
            buttons = [button for button in popover.findChildren(QPushButton) if button.text() in ('Yes', 'No')]
            if len(buttons) != 2 or popover.focusWidget() is not next(b for b in buttons if b.text() == 'No'):
                raise AssertionError('Classification approval did not default to No')
        self.finish_command()

    def answer_classification_approval(self) -> None:
        """Approve, decline, close, or deliver a damaged version of the selected upload."""
        relay   = self.window.relay
        popover = relay._classify_prompt.popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Relay classification approval disappeared')
        method = self.expected_method
        if method == 'close':
            popover.close()
        else:
            answer = 'No' if method == 'cancel' else 'Yes'
            button = next(button for button in popover.findChildren(QPushButton) if button.text() == answer)
            if method in ('corrupt', 'conflicting', 'missing', 'hash-mismatch'):
                # Alter only the untrusted Relay stream; keep the actual read and diode transport.
                with patch('src.backend.relay.relay_program.read_classified_file',
                           side_effect=partial(read_classification_probe, method=method)):
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            else:
                if method == 'read-error':
                    (Path.cwd() / self.expected_file_name).unlink()
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        if relay._classify_prompt.popover is not None:
            raise AssertionError('Relay kept a completed classification approval open')
        backend = relay._backend
        if backend is None or backend.classify_file_token is not None:
            raise AssertionError('Relay retained a completed or canceled classification authorization')
        if method == 'read-error':
            status = relay.statusBar().currentMessage()
            if 'Unable to classify file:' not in status or Path(self.expected_file_name).name not in status:
                raise AssertionError(f'Relay did not report the selected file read failure: {status!r}')
        self.finish_command()

    def replay_classification(self) -> None:
        """Send a complete file using an unsolicited, superseded, or consumed token."""
        backend = self.window.relay._backend
        if backend is None:
            raise AssertionError('Relay backend was unavailable for the classification probe')
        if self.expected_method == 'unsolicited':
            token = b'U' * 32
        elif self.expected_method == 'previous':
            token = self.classification_tokens[-2]
        else:
            token = self.classification_tokens[-1]

        upload = read_classified_file(token, Path.cwd() / self.expected_file_name)
        backend.queues.classify_uploads.put(upload)
        self.finish_command()

    def check_classification_not_imported(self) -> None:
        """Keep checking that rejected packets add neither files nor successful-save messages."""
        directory = Path.home() / 'Downloads' / 'tfc' / 'classified'
        until     = time.monotonic() + 1.5

        def unchanged() -> bool:
            """Compare saved basenames and Receiver log entries while packets settle."""
            names = sorted(path.name for path in directory.iterdir()) if directory.exists() else []
            if names != sorted(self.expected_order):
                raise AssertionError(f'An unapproved or invalid classification created a file: {names!r}')
            rx    = self.window.receiver._conversation_page
            rows  = rx._conversation_state.system_log_messages
            saved = [row for row in rows if 'Classified file saved to' in row.content]
            if len(saved) != len(self.expected_order):
                raise AssertionError('Receiver reported a successful save for rejected classification packets')
            if self.expected_text and self.expected_text not in rx._messages.toPlainText():
                raise AssertionError('The classification error disappeared from Receiver before it could be read')
            if (self.expected_method == 'read-error'
                    and 'Unable to classify file:' not in self.window.relay.statusBar().currentMessage()):
                raise AssertionError('The classification read error disappeared from Relay')
            return time.monotonic() >= until

        self.wait('classification leaves saved files unchanged', unchanged, self.finish_command)

    def check_classified_file(self) -> None:
        """Wait for Receiver's actual saved file and its successful import message."""
        path = Path.home() / 'Downloads' / 'tfc' / 'classified' / self.expected_file_name

        def saved() -> bool:
            """Require both the filesystem result and the backend's system-log event."""
            rows = self.window.receiver._conversation_page._conversation_state.system_log_messages
            return path.is_file() and any(f'Classified file saved to {path}' in row.content for row in rows)

        self.wait('Receiver saves the classified file', saved, self.finish_command)

    def check_classification_error(self) -> None:
        """Show Receiver's system log and require the specific import error to stay readable."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)
        self.wait('classification error visible in Receiver system log',
                  lambda: self.expected_text in rx._messages.toPlainText(), self.finish_command)

    def reject_declassification_during_masking(self) -> None:
        """Check the disabled menu item and reject a stale activation without opening prompts."""
        tx = self.window.transmitter._conversation_page
        if not tx.traffic_masking_enabled():
            raise AssertionError('Declassification rejection requires active traffic masking')
        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open during masking')
        if menu.declassify_item.isEnabled() or menu.declassify_item.toolTip() != 'Disabled during Traffic Masking':
            raise AssertionError('The Declassify menu item did not explain its masking restriction')
        QTest.mouseClick(menu.declassify_item, Qt.MouseButton.LeftButton)
        menu.close()

        tx.request_declassify()
        if tx._status.text() != 'Declassify is disabled during Traffic Masking.':
            raise AssertionError('Transmitter did not report that masking blocked declassification')
        self.check_declassification_not_exported()

    def _click_declassify(self) -> None:
        """Choose Declassify from the Transmitter menu."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._main_menu
        if menu is None or not menu.isVisible() or not menu.declassify_item.isEnabled():
            raise AssertionError('Declassify was not available in the Transmitter menu')
        QTest.mouseClick(menu.declassify_item, Qt.MouseButton.LeftButton)

    def open_declassification(self) -> None:
        """Choose Declassify from the main menu and require a fresh password prompt."""
        self._click_declassify()
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible() or auth.password_input.text():
            raise AssertionError('Declassify did not request a fresh password')
        if tx._action_confirmation_popover is not None:
            raise AssertionError('Declassify showed its warning before authentication')
        self.finish_command()

    def reject_declassification_authentication(self) -> None:
        """Reject a wrong password, then cancel without opening the file picker."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Declassification authentication disappeared')
        QTest.keyClicks(auth.password_input, 'incorrect-declassification-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not auth or not auth.status_label.text():
            raise AssertionError('A wrong declassification password was accepted or omitted its error')
        if any(isinstance(widget, QFileDialog) and widget.isVisible() for widget in QApplication.topLevelWidgets()):
            raise AssertionError('A wrong password opened the declassification picker')
        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            raise AssertionError('Cancel did not close declassification authentication')
        self.finish_command()

    def choose_declassification_file(self) -> None:
        """Open the real file picker with the password or directly from Declassify."""
        path = Path.cwd() / self.expected_file_name

        def choose() -> None:
            """Answer the file picker while authentication runs its nested event loop."""
            dialogs: list[QFileDialog] = []
            for widget in QApplication.topLevelWidgets():
                if isinstance(widget, QFileDialog) and widget.isVisible():
                    dialogs.append(widget)
            if len(dialogs) != 1 or dialogs[0].windowTitle() != 'Select file to declassify':
                raise AssertionError('Expected one declassification file picker')
            if self.window.transmitter._conversation_page._action_authentication_popover is not None:
                raise AssertionError('The declassification picker opened with authentication still pending')
            if self.expected_method == 'cancel':
                dialogs[0].reject()
            else:
                select_file(dialogs[0], path)

        self.later(lambda: self.wait('declassification file picker',
                                    lambda: any(isinstance(widget, QFileDialog) and widget.isVisible()
                                                for widget in QApplication.topLevelWidgets()), choose))
        if self.expected_method == 'without-password':
            self._click_declassify()
        else:
            self.authenticate_history_action()
        if self.error is not None:
            return
        tx      = self.window.transmitter._conversation_page
        warning = tx._action_confirmation_popover
        if tx._action_authentication_popover is not None:
            raise AssertionError('The picker left a Declassify password prompt open')
        if self.expected_method == 'cancel':
            if warning is not None:
                raise AssertionError('Canceling the picker still opened the export warning')
        else:
            if warning is None or not warning.isVisible():
                raise AssertionError('Selecting a file omitted the plaintext-export warning')
            description = warning.findChild(QLabel, 'mutedLabel')
            if (description is None or path.name not in description.text()
                    or 'NOT be encrypted' not in description.text()
                    or 'Networked Computer' not in description.text()
                    or 'violate the endpoint security' not in description.text()):
                raise AssertionError('The warning did not explain the selected plaintext export')
            if warning.confirm_button.text() != 'Yes' or warning.focusWidget() is not warning.cancel_button:
                raise AssertionError('The export warning did not default to Cancel')
        self.finish_command()

    def answer_declassification_warning(self) -> None:
        """Answer the warning, inspect its help, or remove the source before approval."""
        tx      = self.window.transmitter._conversation_page
        warning = tx._action_confirmation_popover
        if warning is None or not warning.isVisible():
            raise AssertionError('The declassification warning disappeared')

        method = self.expected_method
        if method == 'help':
            button = warning.findChild(QPushButton, 'declassifyHelpButton')
            if button is None or not button.isVisible():
                raise AssertionError('The export warning omitted its Help button')
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            help_popover = tx._help_popover
            if help_popover is None:
                raise AssertionError('The export warning did not open Help')
            check_help_page(help_popover, '12_data_transport_1_declassify.md')
            if 'declassifying files' not in help_popover._help_text.toPlainText().casefold():
                raise AssertionError('Help did not show declassification instructions')

            close_help(help_popover)
            if tx._action_confirmation_popover is not warning or not warning.isVisible():
                raise AssertionError('Closing Help did not return to the same export warning')
            QTest.mouseClick(warning.cancel_button, Qt.MouseButton.LeftButton)
        elif method == 'cancel':
            QTest.mouseClick(warning.cancel_button, Qt.MouseButton.LeftButton)
        elif method == 'close':
            warning.close()
        else:
            if method == 'read-error':
                (Path.cwd() / self.expected_file_name).unlink()
            QTest.mouseClick(warning.confirm_button, Qt.MouseButton.LeftButton)
            status = tx._status.text()
            if method == 'read-error':
                if Path(self.expected_file_name).name not in status or 'queued' in status:
                    raise AssertionError(f'A source read failure did not show an error: {status!r}')
            elif status != 'Declassified file queued for export to Networked Computer':
                raise AssertionError(f'Transmitter did not queue the approved export: {status!r}')

        if tx._action_confirmation_popover is not None:
            raise AssertionError('The answered declassification warning remained open')
        self.finish_command()

    def check_declassification_not_exported(self) -> None:
        """Observe that denied or canceled requests never queue or save plaintext."""
        until = time.monotonic() + 1.5

        def unchanged() -> bool:
            """Keep checking the destination and both programs while events settle."""
            tx = self.window.transmitter._conversation_page
            if (tx._action_authentication_popover is not None or tx._action_confirmation_popover is not None
                    or any(isinstance(widget, QFileDialog) and widget.isVisible()
                           for widget in QApplication.topLevelWidgets())):
                raise AssertionError('A canceled declassification request left a prompt open')
            if ('Declassified file queued' in tx._status.text()
                    or 'Declassified file saved' in self.window.relay._log.toPlainText()
                    or (Path.home() / 'Downloads' / 'tfc' / 'declassified').exists()):
                raise AssertionError('A denied or canceled request exported plaintext or reported success')
            return time.monotonic() >= until

        self.wait('no plaintext exported after canceled request', unchanged, self.finish_command)

    def check_declassified_file(self) -> None:
        """Wait for the real Relay file and its successful-save log entry."""
        path = Path.home() / 'Downloads' / 'tfc' / 'declassified' / self.expected_file_name
        self.wait('Relay saves the declassified file',
                  lambda: path.is_file()
                  and f'Declassified file saved to {path}' in self.window.relay._log.toPlainText(),
                  self.finish_command)

    def check_declassification_write_failure(self) -> None:
        """Require Relay's storage error and reject a false successful-save entry."""
        def failed() -> bool:
            """Wait for the dispatcher to reject the obstructed destination."""
            text = self.window.relay._log.toPlainText()
            if 'Declassified file saved' in text:
                raise AssertionError('Relay reported success for an unwritable export destination')
            return 'Unable to store declassified file:' in text

        self.wait('Relay reports declassification write failure', failed, self.finish_command)

    def set_traffic_masking(self) -> None:
        """Confirm the visible traffic-masking toggle for the selected contact."""
        tx = self.window.transmitter._conversation_page
        enabled: bool = tx.traffic_masking_enabled()
        if enabled == self.expected_enabled:
            raise AssertionError('Traffic masking already has the requested state')

        if self.expected_method == 'protected':
            profile = tx.backend.onion_service.profiles.active_profile_pub_key
            address = tx.selected_address

            def masking_is_pending() -> bool:
                """Keep the current masking state and recipient until approval."""
                rx = self.window.receiver._conversation_page._backend
                return (tx.traffic_masking_enabled() == enabled and bool(rx.settings.traffic_masking) == enabled
                        and tx.selected_address == address
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile)

            if enabled:
                description = ('Disable Traffic Masking. Disabling traffic masking for this window means Transmitter '
                               'Program no longer hides quantity, schedule, and type of output data.')
            else:
                nick = tx.selected_recipient_name()
                description = ('Enable Traffic Masking. Traffic masking will hide when, how much, and what type of '
                               f'data you send to {nick}. It will block messaging to other contacts/groups and '
                               'considerably slow file transfers.')
            check_action_password(tx, lambda: QTest.mouseClick(tx._traffic_masking_button, Qt.MouseButton.LeftButton),
                                  masking_is_pending, self.authenticate_history_action, True, description)
        else:
            QTest.mouseClick(tx._traffic_masking_button, Qt.MouseButton.LeftButton)
            if self.expected_method == 'relaxed' and tx._action_authentication_popover is not None:
                raise AssertionError('Traffic Masking asked for a password after its rule was turned off')
            if tx.backend.settings.auth_traffic_masking:
                self.authenticate_history_action()

        if not tx.backend.settings.auth_traffic_masking:
            popover = tx._traffic_masking_popover.confirmation_popover
            if popover is None or not popover.isVisible():
                raise AssertionError('Traffic masking confirmation did not open')

            action  = 'Enable' if self.expected_enabled else 'Disable'
            buttons = [button for button in popover.findChildren(QPushButton) if button.text() == action]
            if len(buttons) != 1:
                raise AssertionError(f'Expected one {action} button')
            QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)

        self.wait('traffic masking state changes',
                  lambda: tx.traffic_masking_enabled() == self.expected_enabled,
                  self.finish_command)

    def send_file(self) -> None:
        """Choose a known file through Transmitter's attachment button."""
        tx = self.window.transmitter._conversation_page

        recipient = self.peer_address
        if self.expected_target == 'group':
            group = read_record(self.file(User.Alice, 'group'))
            if group is None:
                raise AssertionError('Group file recipient has no shared group ID')
            recipient = tx.group_selector(group['id'])
        if tx.selected_address != recipient:
            raise AssertionError('Wrong recipient selected for file sending')

        path = Path.cwd() / self.expected_file_name
        path.write_bytes(FILE_BYTES)
        self.open_attachment_picker(lambda: self.choose_file(path))

    @staticmethod
    def visible_file_pickers() -> list[QFileDialog]:
        """Find the file dialogs currently visible to the user."""
        dialogs: list[QFileDialog] = []
        for widget in QApplication.topLevelWidgets():
            if isinstance(widget, QFileDialog) and widget.isVisible():
                dialogs.append(widget)
        return dialogs

    def open_attachment_picker(self, continuation: Callable[[], None]) -> None:
        """Click the attachment button and wait for the real file picker."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.file_button, Qt.MouseButton.LeftButton)
        self.wait('Transmitter file picker', lambda: bool(self.visible_file_pickers()), continuation)

    def attachment_picker(self) -> QFileDialog:
        """Require a single open Select file to send dialog."""
        dialogs = self.visible_file_pickers()
        if len(dialogs) != 1 or dialogs[0].windowTitle() != 'Select file to send':
            raise AssertionError('Expected one Transmitter file picker')
        return dialogs[0]

    def reject_attachment(self, switch_to: str) -> None:
        """Choose a prepared file and require visible rejection with no outgoing attachment."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address:
            raise AssertionError('Wrong contact selected for the rejected attachment')
        path = Path.cwd() / self.expected_file_name

        def select_rejected_file() -> None:
            """Submit the selection, optionally after switching profiles with the picker open."""
            picker = self.attachment_picker()
            if switch_to:
                profile = self.profile(switch_to)
                self.click_profile(profile.profile_pub_key)
                if not self.profile(switch_to).active or not picker.isVisible():
                    raise AssertionError('Could not switch profiles with Select file to send still open')

            select_file(picker, path)
            if tx._action_authentication_popover is not None:
                self.authenticate_history_action()
            if tx._status.text() != self.expected_text:
                raise AssertionError(f'Expected {self.expected_text!r}, saw {tx._status.text()!r}')
            if tx._traffic_masked_file_confirmation_popover is not None:
                raise AssertionError('A rejected selection opened the Traffic Masking confirmation')
            if any(row.file_name == path.name for rows in tx._message_history_by_uid.values() for row in rows):
                raise AssertionError('A rejected selection appeared as an outgoing attachment')
            self.finish_command()

        self.open_attachment_picker(select_rejected_file)

    def choose_file(self, path: Path) -> None:
        """Accept the real file picker, then check the outgoing file row."""
        tx = self.window.transmitter._conversation_page
        address = tx.selected_address
        profile = tx.backend.onion_service.profiles.active_profile_pub_key
        select_file(self.attachment_picker(), path)

        if self.expected_method == 'reject_file_password':
            nick = tx.contacts_by_address[address].nick

            def attachment_is_pending() -> bool:
                """Keep the recipient and profile without adding an outgoing file."""
                uid = tx.message_history_uid(address)
                return (tx.selected_address == address
                        and tx.backend.onion_service.profiles.active_profile_pub_key == profile
                        and all(row.file_name != path.name for row in tx._message_history_by_uid.get(uid, [])))

            reject_action_password(tx, attachment_is_pending, f'Send {path.name} to {nick}.')
            self.finish_command()
            return

        if tx.traffic_masking_enabled() and tx.backend.settings.confirm_tm_files:
            self.wait('traffic-masked file confirmation',
                      lambda: tx._traffic_masked_file_confirmation_popover is not None,
                      self.confirm_file)
            return

        self.wait_for_outgoing_file()

    def confirm_file(self) -> None:
        """Queue the selected file through its visible masking confirmation."""
        tx = self.window.transmitter._conversation_page
        popover = tx._traffic_masked_file_confirmation_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Traffic-masked file confirmation disappeared')

        QTest.mouseClick(popover.queue_button, Qt.MouseButton.LeftButton)
        self.wait_for_outgoing_file()

    def wait_for_outgoing_file(self, expected_size: str = '') -> None:
        """Approve the file after any Queue File confirmation and verify its outgoing row."""
        tx = self.window.transmitter._conversation_page
        if self.expected_method == 'check_password_policy':
            auth = tx._action_authentication_popover
            if self.expected_enabled != (auth is not None and auth.isVisible()):
                raise AssertionError('The selected file did not follow the saved Send file password rule')
        if tx.backend.settings.auth_send_file:
            self.authenticate_history_action()

        recipient = self.peer_address
        if self.expected_target == 'group':
            group = read_record(self.file(User.Alice, 'group'))
            if group is None:
                raise AssertionError('Outgoing group file has no shared group ID')
            recipient = tx.group_selector(group['id'])
        publish(self.file(self.side, 'file_check'), {'status' : tx._status.text(),
                                                     'rows'   : repr([(row.file_name, row.file_size)
                                                                      for row in tx._message_history_by_uid
                                                                     .get(tx.message_history_uid(recipient), [])])})

        def check_size() -> None:
            """Require the expected size when checking a file edited after preparation."""
            if expected_size and not any(
                    row.file_name == self.expected_file_name and row.file_size == expected_size
                    for row in tx._message_history_by_uid.get(tx.message_history_uid(recipient), [])):
                raise AssertionError(f'Queued attachment did not show the prepared size {expected_size!r}')
            self.finish_command()

        self.wait('file queued by Transmitter',
                  lambda: tx._status.text() == f'File queued: {self.expected_file_name}'
                  or any(row.file_name == self.expected_file_name and row.file_size is not None
                         for row in tx._message_history_by_uid.get(tx.message_history_uid(recipient), [])),
                  check_size)

    def cancel_queued_file(self) -> None:
        """Use the composer command to cancel the queued masked file."""
        tx = self.window.transmitter._conversation_page
        if not tx.traffic_masking_enabled():
            raise AssertionError('Queued-file cancellation requires traffic masking')
        QTest.keyClicks(tx.message_input, '/cf')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if 'Cancelled files' not in tx._status.text():
            raise AssertionError(f'File cancellation failed: {tx._status.text()}')
        self.finish_command()

    def check_file_cancelled(self) -> None:
        """Check no completed file was exposed after a later message arrives."""
        state = self.window.receiver._conversation_page._conversation_state
        if any(message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)
               for messages in state.live_messages_by_uid.values() for message in messages):
            raise AssertionError('Receiver showed the canceled file')
        if any(is_stored_file_name(path.name, self.expected_file_name)
               for path in Path.cwd().rglob(f'{self.expected_file_name}.*')):
            raise AssertionError('Receiver saved the canceled file')
        self.finish_command()

    def check_pending_incoming_file(self) -> None:
        """Check the pending file snapshot and the controls inside the transcript."""
        page = self.window.receiver._conversation_page
        view = page._messages
        name = self.expected_file_name
        uid  = self.contact_uid()

        def matches() -> bool:
            """Match both the approval state and the buttons shown in the transcript."""
            pending = any(file.uid == uid and file.file_name == name for file in page._conversation_state.pending_files)
            visible = any(button.isVisible() and button.accessibleName() == f'Accept {name}'
                          for button in view.findChildren(QPushButton))
            return pending == visible == self.expected_enabled

        self.wait('Receiver shows the expected file approval state', matches, self.finish_command)

    def decide_incoming_file(self) -> None:
        """Check disk before deciding on a received file through the Receiver UI."""
        page   = self.window.receiver._conversation_page
        state  = page._conversation_state
        view   = page._messages
        name   = self.expected_file_name
        uid    = self.contact_uid()
        action = 'Accept' if self.expected_enabled else 'Reject'

        def pending() -> bool:
            """Check whether the file still awaits approval in this conversation."""
            return any(file.uid == uid and file.file_name == name for file in state.pending_files)

        def approval_button() -> QPushButton | None:
            """Find the visible decision button on the expected file card."""
            return next((button for button in view.findChildren(QPushButton)
                         if button.isVisible() and button.accessibleName() == f'{action} {name}'), None)

        def decide() -> None:
            """Verify the file is absent from disk, then click Accept or Reject."""
            if any(is_stored_file_name(path.name, name) for path in Path.cwd().rglob(f'{name}.*')):
                raise AssertionError('Receiver wrote the file before approval')
            button = approval_button()
            assert button is not None
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            self.wait('Receiver removes the pending file', lambda: not pending(), self.finish_command)

        self.wait('Receiver shows the file approval buttons', lambda: pending() and approval_button() is not None, decide)

    def check_file(self, stored_name: str) -> None:
        """Watch Receiver progress, then compare the saved file and visible link."""
        self.wait('Receiver file progress and saved bytes',
                  lambda: self.file_received(stored_name), self.finish_file_check)

    def open_received_file_link(self) -> None:
        """Reveal the exact attachment and optionally check the menu and a removed file."""
        rx    = self.window.receiver._conversation_page
        state = rx._conversation_state

        matches = [message for message in state.live_messages_by_uid.get(self.contact_uid(), [])
                   if message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)
                   and not message.is_from_user]
        if len(matches) != 1 or matches[0].file_path is None:
            raise AssertionError('Received-file link had no unique saved attachment')
        path = Path(matches[0].file_path).resolve()
        if not path.is_file():
            raise AssertionError('Received-file link pointed to a missing file')

        # Give the embedded transcript enough width to hit its filename link.
        self.window.resize(1600, 1000)
        view   = rx._messages
        cursor = view.document().find(matches[0].file_name)
        if cursor.isNull():
            raise AssertionError('Received-file name was missing from the transcript')
        cursor.setPosition(cursor.selectionStart() + 2)
        view.setTextCursor(cursor)
        view.ensureCursorVisible()
        anchor = cursor.charFormat().anchorHref()
        if (not anchor.startswith(RECEIVED_FILE_LINK_PREFIX)
                or Path(unquote(anchor[len(RECEIVED_FILE_LINK_PREFIX):])).resolve() != path):
            raise AssertionError('Received-file click did not target its exact saved path')

        def click_link() -> None:
            """Check the desktop request made by each gesture on the rendered link."""
            viewport = view.viewport()
            position = view.cursorRect(cursor).center()
            gestures: list[Callable[[], None]] = [partial(QTest.mouseDClick, viewport, Qt.MouseButton.LeftButton,
                                                          pos=position)]
            check_location = self.expected_method == 'file_location'
            if check_location:
                gestures.append(partial(choose_open_file_location, viewport, position))

            command = ['/usr/bin/gdbus', 'call', '--session',
                       '--dest', 'org.freedesktop.FileManager1',
                       '--object-path', '/org/freedesktop/FileManager1',
                       '--method', 'org.freedesktop.FileManager1.ShowItems',
                       json.dumps([path.as_uri()]), '']
            # Keep path validation and request construction live without launching a desktop application.
            with (patch('src.gui.receiver.main_window.conversation_pane.file_transfers_view.reveal_file_in_manager',
                        wraps=reveal_file_in_manager) as reveal,
                  patch('src.gui.common.file_manager.shutil.which', return_value='/usr/bin/gdbus'),
                  patch('src.gui.common.file_manager.subprocess.Popen') as launch):
                for gesture in gestures:
                    gesture()
                    reveal.assert_called_once_with(path)
                    launch.assert_called_once_with(command,
                                                   stdin=subprocess.DEVNULL,
                                                   stdout=subprocess.DEVNULL,
                                                   stderr=subprocess.DEVNULL,
                                                   start_new_session=True)
                    reveal.reset_mock()
                    launch.reset_mock()

                if check_location:
                    # Simulate the recipient removing the download while its link is still visible.
                    path.unlink()
                    for gesture in gestures:
                        if view.anchorAt(position) != anchor:
                            raise AssertionError('The removed file link was no longer at the click position')
                        gesture()
                        launch.assert_not_called()
            self.finish_command()

        click_deadline = time.monotonic() + GUI_RENDER_TIMEOUT_SECONDS

        def link_visible() -> bool:
            """Require the rendered anchor under the actual click position."""
            position = view.cursorRect(cursor).center()
            actual   = view.anchorAt(position)
            if actual != anchor and time.monotonic() >= click_deadline:
                raise AssertionError(f'Received-file link mismatch: {anchor!r}, got {actual!r}; '
                                     f'position={position!r}, viewport={view.viewport().rect()!r}, '
                                     f'visible={view.isVisible()}, receiver={rx.isVisible()}, '
                                     f'window={self.window.geometry()!r}')
            return bool(actual == anchor)

        self.wait('exact received-file link visible at its click position', link_visible, click_link)

    def watch_incoming_file(self) -> None:
        """Install the progress observer before Transmitter queues the file."""
        self.watch_file_progress()
        self.finish_command()

    def check_relay_file_retry_is_quiet(self) -> None:
        """Check Relay's visible log for misleading warnings during automatic retries."""
        log = self.window.relay._log.toPlainText()
        if 'Discarded incomplete delivery' in log or 'Discarded delivery with invalid' in log:
            raise AssertionError('Relay warned about a file it should retry automatically')
        self.finish_command()

    def wait_for_file_decryption_key(self, nick: str) -> None:
        """Observe the decryption key in Receiver's System Log before reopening."""
        state   = self.window.receiver._conversation_page._conversation_state
        message = f'Received file decryption key from {nick}'
        self.wait('Receiver has logged the file decryption key',
                  lambda: any(row.content == message for row in state.system_log_messages),
                  self.finish_command)

    def watch_blocked_file(self) -> None:
        """Record Relay's received-file count before the blocked attempt."""
        self.relay_files_before = self.window.relay._log.toPlainText().count('File from contact')
        self.finish_command()

    def watch_file_progress(self) -> None:
        """Record file progress from Receiver's normal GUI update path."""
        self.saw_file_progress = False
        rx = self.window.receiver._conversation_page
        self.original_progress_handler = rx.apply_file_reception_progress

        def record_progress(updates: list[FileReceptionDisplay]) -> None:
            """Observe real Receiver progress updates before completion clears them."""
            self.saw_file_progress |= any(update.uid == self.contact_uid() and update.current > 0
                                          for update in updates)
            self.original_progress_handler(updates)

        rx.apply_file_reception_progress = record_progress

    def finish_file_check(self) -> None:
        """Restore the Receiver update method after checking the real GUI events."""
        self.window.receiver._conversation_page.apply_file_reception_progress = self.original_progress_handler
        self.finish_command()

    def file_received(self, stored_name: str) -> bool:
        """Require progress plus exactly one matching completed-file event."""
        rx    = self.window.receiver._conversation_page
        state = rx._conversation_state
        uid   = self.contact_uid()

        self.saw_file_progress |= any(reception.uid == uid and reception.current > 0
                                      for reception in state.multicast_file_receptions.values())

        matches = [message for message in state.live_messages_by_uid.get(uid, [])
                   if message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)
                   and (not stored_name or message.file_name == stored_name)
                   and not message.is_from_user]
        if any(message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)
               for other_uid, messages in state.live_messages_by_uid.items() if other_uid != uid
               for message in messages):
            raise AssertionError('Receiver placed the file in a different conversation')

        if time.monotonic() - self.last_file_report >= 2:
            self.last_file_report = time.monotonic()
            publish(self.file(self.side, 'file_check'), {'progress': repr([(reception.uid, reception.current, reception.total)
                                                                           for reception in state.multicast_file_receptions.values()]),
                                                         'saw_progress': str(self.saw_file_progress),
                                                         'matching_events': repr([(message.file_name, message.file_path)
                                                                                  for message in matches]),
                                                         'all_file_events': repr([(message.file_name, message.file_path)
                                                                                  for messages in state.live_messages_by_uid.values()
                                                                                  for message in messages if message.file_name]),
                                                         'system': repr([message.content for message in state.system_log_messages[-5:]]),
                                                         'relay': self.window.relay._log.toPlainText()[-1200:]})

        if not matches:
            return False
        if len(matches) != 1:
            raise AssertionError('Receiver showed the file more than once')

        message = matches[0]
        if message.file_path is None or not Path(message.file_path).is_file():
            return False
        if Path(message.file_path).read_bytes() != FILE_BYTES:
            raise AssertionError('Saved file bytes differ from the sent file')
        if state.active_uid != uid:
            raise AssertionError('Completed file appeared in the wrong conversation')
        if RECEIVED_FILE_LINK_PREFIX not in (state.rendered_transcript_html or ''):
            raise AssertionError('Receiver did not show a link to the saved file')
        if not self.saw_file_progress:
            return False
        return True

    def check_file_blocked(self) -> None:
        """Wait for Relay to receive the file, then check Receiver stored none."""
        self.wait('Relay receives the blocked file',
                  self.file_rejected, self.finish_command)

    def file_rejected(self) -> bool:
        """Require Relay receipt before asserting Receiver rejected the file."""
        state = self.window.receiver._conversation_page._conversation_state
        if self.window.relay._log.toPlainText().count('File from contact') <= self.relay_files_before:
            return False
        if any(message.file_name and is_stored_file_name(message.file_name, self.expected_file_name)
               for messages in state.live_messages_by_uid.values() for message in messages):
            raise AssertionError('Receiver showed a file while reception was disabled')
        if any(is_stored_file_name(path.name, self.expected_file_name)
               for path in Path.cwd().rglob(f'{self.expected_file_name}.*')):
            raise AssertionError('Receiver saved a file while reception was disabled')
        return True
