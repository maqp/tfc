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
import shutil
import sys
import time

from pathlib import Path
from typing import TYPE_CHECKING, Callable, Optional as O
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QPushButton

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.launch_args import LaunchArgumentsLocalTest
from src.common.statics import KexMethod
from src.common.types_custom import BoolDataDiodeSockets, IntLocalTestProfile
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.e2e_settings import (
    KEY_EXCHANGE_WORKER_TIMEOUT_SECONDS,
    PSK_ACCOUNT_TIMEOUT_SECONDS,
    PSK_MESSAGE_TIMEOUT_SECONDS,
    PSK_SETUP_TIMEOUT_SECONDS,
    configure_qt_platform,
    run_e2e_local_test_gui,
)
from tests.end_to_end.common.file_steps import select_file
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney, publish, read_record
from tests.end_to_end.common.statics import User
from tests.end_to_end.key_exchanges.psk_exchange_steps import check_psk_export_collisions


if TYPE_CHECKING:
    from src.gui.receiver.backend_and_state.display_models import MessageDisplay
    from tests.end_to_end.key_exchanges.key_steps import KeySteps


# The platform-native picker cannot be reliably selected by QtTest. Keep the
# application's real QFileDialog workflow, rendered with Qt-owned controls.
QCoreApplication.setAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs, True)


# The workflow checks private widget state as its observable GUI contract.
# noinspection PyProtectedMember
class PSKJourney(HybridJourney):
    """Use real GUI and Relay paths, handing only PSK media and password off band."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 working  : Path,
                 deadline : float
                 ) -> None:
        """Track exported media and Receiver confirmations for the live PSK exchange."""
        super().__init__(side, shared, deadline)
        self.working              = working
        self.exported_file        = ''
        self.export_password      = ''
        self.first_receiver_code  = ''
        self.peer_media           = None  # type: O[Path]
        self.peer_password        = ''
        self.expected_trust_level = TrustLevel.COMPROMISED

        self.first_receiver_message : O['MessageDisplay'] = None

    def wait(self,
             stage        : str,
             predicate    : Callable[[], bool],
             continuation : Callable[[], None],
             *,
             deadline     : O[float] = None,
             ) -> None:
        """Allow extra time for Tor account discovery and delivery."""
        if deadline is None:
            if stage in ('both outgoing and incoming greetings in Receiver', 'both testing complete files'):
                allowance = PSK_MESSAGE_TIMEOUT_SECONDS
            elif stage == 'peer TFC address availability':
                allowance = PSK_ACCOUNT_TIMEOUT_SECONDS
            else:
                allowance = PSK_SETUP_TIMEOUT_SECONDS
            deadline = time.monotonic() + allowance
        super().wait(stage, predicate, continuation, deadline=deadline)

    def choose_contact_order(self) -> None:
        """Let both users export PSKs as soon as the peer account is known."""
        peer = read_record(self.file(self.other, 'address'))
        if peer is None:
            raise AssertionError('Peer address disappeared')
        self.peer_address = peer['address']
        self.add_contact()

    def enter_contact_details(self) -> None:
        """Choose the existing profile and PSK on the visible contact form."""
        self.stage = 'contact profile and PSK address form'
        tx         = self.window.transmitter._conversation_page
        selection  = tx._profile_selection_dialog
        if selection is None or selection.profile_combo.count() < 2:
            raise AssertionError('Profile selection did not open')

        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        selection.profile_combo.setCurrentIndex(1)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)

        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Add Contact Address did not open')

        form._address.full_address_paste_requested.emit(self.peer_address)
        QTest.keyClicks(form._nick, self.other.title())

        form._kex_type.setCurrentText(KexMethod.PSK)
        if form.address != self.peer_address or not form.can_submit:
            raise AssertionError(f'Peer address was rejected: {form._address_status.text()}')

        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('PSK disclaimer',
                  lambda: tx.active_key_exchange_dialog is not None
                  and tx.active_key_exchange_dialog.windowTitle() == 'PSK Disclaimer',
                  self.accept_disclaimer)

    def accept_disclaimer(self) -> None:
        """Proceed from the visible PSK warning into file export."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx._psk_disclaimer_proceed_button, Qt.MouseButton.LeftButton)
        self.wait('PSK setup screen',
                  lambda: tx.active_key_exchange_dialog is not None
                  and tx.active_key_exchange_dialog.windowTitle() != 'PSK Disclaimer',
                  self.export_psk)

    def export_psk(self: 'PSKJourney | KeySteps', *, check_collisions: bool = False) -> None:
        """Write the encrypted PSK file through the Transmitter's file option."""
        self.stage = 'PSK file export'
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if not isinstance(dialog, PSKKeyExchangeDialog):
            raise AssertionError('PSK export screen was missing')
        if not dialog._print_export_radio.isChecked() or dialog._file_export_radio.isChecked():
            raise AssertionError('Printable PDF was not the default PSK export choice')
        if dialog._print_export_radio.x() >= dialog._file_export_radio.x():
            raise AssertionError('Printable PDF was not to the left of Removable media')
        QTest.mouseClick(dialog._file_export_radio, Qt.MouseButton.LeftButton)
        if not dialog._file_export_radio.isChecked():
            raise AssertionError('Removable-media PSK export was not selected')
        export_dir = self.working / 'removable-media'
        export_dir.mkdir()
        self.export_password = f'test-only-PSK-{self.side}-passphrase-2026'
        QTest.keyClicks(dialog._password, self.export_password)
        QTest.keyClicks(dialog._password_confirm, self.export_password)
        dialog._directory.setText(str(export_dir))
        if not dialog._generate_psk_button.isEnabled():
            raise AssertionError(f'PSK generation unavailable: {dialog._setup_status.text()}')
        if check_collisions:
            own  = OnionPublicKeyContact.from_onion_address(self.own_address)
            peer = OnionPublicKeyContact.from_onion_address(self.peer_address)
            check_psk_export_collisions(dialog, export_dir / f'{own.short_address}.psk - Give to {peer.short_address}')
        QTest.mouseClick(dialog._generate_psk_button, Qt.MouseButton.LeftButton)
        result = dialog._psk_display
        if result is None:
            raise AssertionError(f'PSK export failed: {dialog._setup_status.text()}')
        source = Path(result.file_path)
        if not source.is_file() or source.stat().st_size == 0:
            raise AssertionError('Transmitter did not write a nonempty PSK file')
        self.exported_file = str(source)
        self.wait('own Receiver contact confirmation', self.receiver_confirmation_ready,
                  self.confirm_own_receiver)

    def confirm_own_receiver(self) -> None:
        """Confirm the initial key delivery and publish the actual encrypted file."""
        state = self.window.receiver._conversation_page._conversation_state
        contents = [message.content for message in state.confirmation_code_by_uid.values()
                    if 'Confirmation code (to Transmitter):' in message.content]
        if len(contents) != 1:
            raise AssertionError('Expected one own Receiver confirmation')
        self.first_receiver_code = contents[0].rsplit(':', 1)[1].strip()
        self.first_receiver_message = next(message for message in state.confirmation_code_by_uid.values()
                                           if message.content == contents[0])
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('PSK setup closed before Receiver confirmation')
        QTest.keyClicks(dialog._receiver_confirmation_code, self.first_receiver_code)
        if dialog.result() != QDialog.DialogCode.Accepted:
            raise AssertionError(f'PSK contact commitment failed: {dialog._receiver_status.text()}')
        source = Path(self.exported_file)
        media = self.shared / f'{self.side}.psk-media'
        media.mkdir()
        destination = media / source.name
        shutil.copy2(source, destination)
        publish(self.file(self.side, 'psk'), {
            'address': self.own_address, 'peer': self.peer_address,
            'file': str(destination), 'password': self.export_password})
        self.wait('peer PSK file delivered out of band',
                  lambda: read_record(self.file(self.other, 'psk')) is not None,
                  self.start_peer_import)

    def start_peer_import(self: 'PSKJourney | KeySteps') -> None:
        """Request the Receiver import through Transmitter's contact header."""
        self.stage = 'start Receiver PSK import'
        record = read_record(self.file(self.other, 'psk'))
        if record is None or record['peer'] != self.own_address:
            raise AssertionError('Peer PSK file is addressed to the wrong contact')
        media = Path(record['file'])
        self.peer_password = record['password']
        if not media.is_file():
            raise AssertionError('Peer PSK media file is missing')
        self.peer_media = media
        tx = self.window.transmitter._conversation_page
        self.wait('Start Contact PSK Import control',
                  lambda: tx.selected_address == self.peer_address
                  and tx.verification_button.isVisible()
                  and tx.verification_button.isEnabled(),
                  self.open_import)

    def open_import(self: 'PSKJourney | KeySteps') -> None:
        """Open import with the contact action while the pending composer is locked."""
        tx = self.window.transmitter._conversation_page
        if tx.verification_button.text() != 'Start Contact PSK Import':
            raise AssertionError('Contact was not awaiting a PSK import')
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_start_psk_import:
            auth = tx._action_authentication_popover
            if auth is None or not auth.isVisible():
                raise AssertionError('Starting PSK import did not request the master password')
            QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._contact_psk_import_popover is None:
            raise AssertionError(f'Contact PSK import popover did not open by button: '
                                 f'send_enabled={tx.send_button.isEnabled()}, '
                                 f'status={tx.status_text!r}')
        self.wait_for_receiver_import()

    def wait_for_receiver_import(self: 'PSKJourney | KeySteps') -> None:
        """Wait for Receiver to open the file picker from the stored exchange type."""
        self.wait('Receiver PSK file picker',
                  lambda: any(isinstance(widget, QFileDialog) and widget.isVisible()
                              for widget in QApplication.topLevelWidgets()),
                  self.select_peer_file)

    def select_peer_file(self: 'PSKJourney | KeySteps') -> None:
        """Hand the copied removable-media PSK file to Receiver's file picker."""
        dialogs: list[QFileDialog] = []
        for widget in QApplication.topLevelWidgets():
            if isinstance(widget, QFileDialog) and widget.isVisible():
                dialogs.append(widget)
        if len(dialogs) != 1 or self.peer_media is None:
            raise AssertionError('Expected one Receiver PSK file picker')
        select_file(dialogs[0], self.peer_media)
        self.wait('Receiver PSK password popover',
                  lambda: self.window.receiver._conversation_page._psk_import_popover is not None,
                  self.enter_peer_password)

    def enter_peer_password(self) -> None:
        """Decrypt the peer's actual PSK file with its off-band password."""
        receiver = self.window.receiver._conversation_page
        popover = receiver._psk_import_popover
        if popover is None or self.peer_media is None or popover.file_path != str(self.peer_media):
            raise AssertionError('Receiver did not select the transferred PSK file')
        QTest.keyClicks(popover._password, self.peer_password)
        QTest.keyClick(popover._password, Qt.Key.Key_Return)
        if receiver._psk_import_popover is not None:
            raise AssertionError(f'Receiver PSK import failed: {popover._status.text()}')
        self.wait('Receiver PSK import confirmation code', self.import_code_ready,
                  self.confirm_peer_import)

    def import_code_ready(self: 'PSKJourney | KeySteps') -> bool:
        """Wait for the contact-scoped confirmation created by file import."""
        state = self.window.receiver._conversation_page._conversation_state
        contacts = [uid for uid, item in state.conversations_by_uid.items()
                    if item.kind == 'contact' and item.identifier == self.peer_address]
        if len(contacts) != 1:
            return False
        message = state.confirmation_code_by_uid.get(contacts[0])
        return (message is not None and message != self.first_receiver_message
                and message.content.startswith('Confirmation code (to Transmitter): '))

    def confirm_peer_import(self: 'PSKJourney | KeySteps') -> None:
        """Return the Receiver's import code to Transmitter and unlock messaging."""
        state = self.window.receiver._conversation_page._conversation_state
        uid = next(uid for uid, item in state.conversations_by_uid.items()
                   if item.kind == 'contact' and item.identifier == self.peer_address)
        message = state.confirmation_code_by_uid.get(uid)
        if message is None or message == self.first_receiver_message:
            raise AssertionError('Receiver did not display a PSK import confirmation')
        tx = self.window.transmitter._conversation_page
        popover = tx._contact_psk_import_popover
        if popover is None:
            raise AssertionError('Transmitter PSK import popover closed early')
        QTest.keyClicks(popover._confirmation_code, message.content.rsplit(':', 1)[1].strip())
        self.wait('PSK import cleanup warning',
                  lambda: tx._psk_import_cleanup_warning_popover is not None,
                  self.acknowledge_cleanup)

    def acknowledge_cleanup(self: 'PSKJourney | KeySteps') -> None:
        """Acknowledge the post-import removable-media warning."""
        tx = self.window.transmitter._conversation_page
        warning = tx._psk_import_cleanup_warning_popover
        if warning is None:
            raise AssertionError('PSK media cleanup warning was missing')
        buttons = [button for button in warning.findChildren(QPushButton)
                   if button.text() == 'Close']
        if len(buttons) != 1:
            raise AssertionError('PSK cleanup Close button was missing')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        self.wait('PSK trust level selection',
                  lambda: tx._contact_psk_import_popover is not None
                  and tx._contact_psk_import_popover.trust_save_button is not None,
                  self.save_trust_level)

    def save_trust_level(self: 'PSKJourney | KeySteps') -> None:
        """Select a nondefault PSK trust level and authenticate its save."""
        tx = self.window.transmitter._conversation_page
        popover = tx._contact_psk_import_popover
        if popover is None or popover._trust_selector is None:
            raise AssertionError('PSK trust level selector was missing')
        slider = popover._trust_selector._slider
        old_level = popover._trust_selector.trust_level
        target = TrustLevel.LEVEL_3 if old_level != TrustLevel.LEVEL_3 else TrustLevel.LEVEL_1
        QTest.mouseClick(slider, Qt.MouseButton.LeftButton,
                         pos=QPoint(round(slider._position_for_value(int(target))),
                                    slider.height() // 2))
        self.expected_trust_level = popover._trust_selector.trust_level
        if self.expected_trust_level == old_level:
            raise AssertionError('PSK trust level did not change')
        QTest.mouseClick(popover.trust_save_button, Qt.MouseButton.LeftButton)
        self.wait('authenticate PSK trust level change',
                  lambda: tx._action_authentication_popover is not None,
                  self.authenticate_trust_change)

    def authenticate_trust_change(self: 'PSKJourney | KeySteps') -> None:
        """Enter the actual registration password in the master-password prompt."""
        tx = self.window.transmitter._conversation_page
        popover = tx._action_authentication_popover
        if popover is None:
            raise AssertionError('PSK trust authentication prompt was missing')
        QTest.keyClicks(popover.password_input,
                        f'test-only-hybrid-{self.side}-password')
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        if tx._action_authentication_popover is not None:
            raise AssertionError(f'Trust authentication failed: {popover.status_label.text()}')
        self.wait('stored PSK trust level and message composer',
                  lambda: self.message_composer_ready()
                  and tx.contacts_by_address[self.peer_address].trust_level == self.expected_trust_level,
                  self.send_greeting)


# Worker boundaries must turn any application failure into an IPC error record.
# noinspection PyBroadException
def main(side                 : User,
         shared               : Path,
         working              : Path,
         profile              : int,
         e2e_test_port_number : int,
         ) -> int:
    """Launch an isolated full local-testing stack and record worker failures."""
    configure_qt_platform()
    journey = PSKJourney(side, shared, working, time.monotonic() + KEY_EXCHANGE_WORKER_TIMEOUT_SECONDS)
    previous_cwd = Path.cwd()
    try:
        with small_argon2_costs(), \
             patch.dict(os.environ, {TFC_WORKING_DIR_ENV: str(working)}), \
             patch('src.gui.local_testing.local_testing.setup_working_dir'), \
             patch('src.gui.local_testing.local_testing.print_terminal_banner'), \
             patch('src.gui.local_testing.local_testing.process_arguments_local_test',
                   return_value=LaunchArgumentsLocalTest(local_test_profile=IntLocalTestProfile(profile),
                                                         data_diode_sockets=BoolDataDiodeSockets(False),
                                                         local_test_user=f'e2e-{side}',
                                                         e2e_test_port_number=e2e_test_port_number)):
            os.chdir(working)
            run_e2e_local_test_gui(on_window_ready=journey.ready)
    except Exception:
        import traceback
        publish(journey.file(side, 'error'),
                {'stage'     : journey.stage,
                 'traceback' : traceback.format_exc()})
        return 1
    finally:
        os.chdir(previous_cwd)
    if not journey.done and journey.error is None:
        publish(journey.file(side, 'error'), {
            'stage': journey.stage,
            'traceback': 'Local-testing application exited before both Receivers completed.'})
    return 0 if journey.done else 1


if __name__ == '__main__':
    sys.exit(main(User(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])))
