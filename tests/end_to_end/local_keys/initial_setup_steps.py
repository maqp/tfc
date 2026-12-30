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

from functools import partial
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import QEventLoop, Qt, QTimer
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QLabel, QPushButton, QWidget

from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.database.db_local_key import LocalKeyDB
from src.database.db_masterkey import MasterKey
from src.gui.common.master_key_login import MasterKeyLoginPageBase
from src.gui.common.registration_popovers import EmptyPasswordPopover, GeneratedPasswordPopover
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.common import LOCAL_KEY_CHECKSUM_ERROR, LOCAL_KEY_CHUNK_LETTERS, WARNING_STATUS_STYLE
from tests.end_to_end.common.e2e_settings import GUI_UPDATE_TIMEOUT_SECONDS
from tests.end_to_end.common.functionality_worker import FunctionalityJourney
from tests.end_to_end.common.gui_input import paste_text, reject_overlong_confirmation
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.statics import User
from tests.end_to_end.local_keys.decimal_key_steps import enter_decimal_key


def popover_button(popover: QWidget, text: str) -> QPushButton:
    """Find the visible action by its label."""
    for button in popover.findChildren(QPushButton):
        if button.text() == text and button.isVisible() and button.isEnabled():
            return button
    raise AssertionError(f'Missing active {text} button in the popover')


# noinspection PyProtectedMember
class InitialSetupJourney(FunctionalityJourney):
    """Drive fresh registration and local-key setup without adding any contacts."""

    window: LocalTestMainWindow

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        """Retain the requested decimal-key input method for this fresh setup."""
        super().__init__(side, shared, deadline)
        self.decimal_key_method = ''

    def ready(self, window: LocalTestMainWindow) -> None:
        """Expose the untouched registration screens or unlock this test's completed setup."""
        if os.environ.get('TFC_E2E_RESUME') == '1':
            passwords = read_record(self.file(self.side, 'registration_passwords'))
            if passwords is not None:
                self.window = window
                self.guarded(partial(self.unlock_registered_endpoints, passwords))
                return
            super().ready(window)
            return
        self.window = window
        self.guarded(self.registration_ready)

    def registration_ready(self) -> None:
        """Require both fresh login screens and absent password databases before the test starts."""
        for shell in (self.window.transmitter, self.window.receiver):
            page = shell._login_page
            if (shell._stack.currentWidget() is not page or not page._password_confirm.isVisible()
                    or MasterKey.login_database_exists(page._launch_arguments)):
                raise AssertionError('Initial setup did not start with an empty installation')
        publish(self.file(self.side, 'ready'), {'registration': 'fresh'})
        self.poll_commands()

    def run_command(self, command: dict[str, str]) -> None:
        """Run setup actions while keeping the existing application's close action available."""
        actions = {'create_master_passwords': self.register,
                   'register_with_generated_password': lambda: self.register_with_password_choice(generated=True),
                   'register_with_empty_password': lambda: self.register_with_password_choice(generated=False),
                   'complete_initial_setup': self.relay_setup,
                   'complete_decimal_setup': self.relay_setup,
                   'exchange_initial_contacts': self.choose_contact_order,
                   'check_initial_setup': self.check_initial_setup}
        action = command['action']
        if action not in actions:
            super().run_command(command)
            return
        self.last_command = command['id']
        self.pending_id   = command['id']
        self.stage        = action
        if action == 'complete_decimal_setup':
            method = command['method']
            if method not in ('keyboard', 'numpad', 'paste', 'paste-spaced'):
                raise AssertionError('Unknown decimal protection-key input method')
            self.decimal_key_method = method
        if action == 'create_master_passwords':
            self.register(reject_oversized=command.get('method') == 'oversized-pastes')
        else:
            actions[action]()

    def register(self, *, reject_oversized: bool = False) -> None:
        """Reject mismatched passwords on both endpoints before creating their real encrypted databases."""
        for endpoint in ('transmitter', 'receiver'):
            self.stage = f'{endpoint} password submission'
            publish(self.file(self.side, 'stage'), {'stage': self.stage})
            page = self.login_page(endpoint)
            if not page._password_confirm.isVisible() or MasterKey.login_database_exists(page._launch_arguments):
                raise AssertionError('Registration reused an existing master-password database')
            if reject_oversized:
                prefix       = 'p' * MAX_PASSWORD_INPUT_LENGTH
                password     = prefix + '1'
                confirmation = prefix + '2'

                paste_text(page._password, password)
                paste_text(page._password_confirm, confirmation)
                QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
                if (page._password.text() != password or page._password_confirm.text() != confirmation
                        or 'at most' not in page._status.text() or page._login_thread is not None
                        or MasterKey.login_database_exists(page._launch_arguments)):
                    raise AssertionError('Oversized passwords lost their suffixes or started registration')
                page._password.selectAll()
                page._password_confirm.selectAll()
            QTest.keyClicks(page._password, self.password_old)
            QTest.keyClicks(page._password_confirm, self.password_old + '-wrong')
            QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
            if (page._status.text() != 'Master passwords do not match.' or page._login_thread is not None
                    or MasterKey.login_database_exists(page._launch_arguments)):
                raise AssertionError('Mismatched master passwords started registration or wrote a database')
            page._password_confirm.selectAll()
            QTest.keyClicks(page._password_confirm, self.password_old)
            QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
            if page._status.text() != 'Deriving master key…':
                raise AssertionError('Matching master passwords did not start key derivation')
        self.wait('waiting for registration and backend startup', self.registration_complete, self.finish_command)

    def register_with_password_choice(self, *, generated: bool) -> None:
        """Visit About, decline password choices, and create both accounts after approval."""
        passwords: dict[str, str] = {}
        for endpoint in ('transmitter', 'receiver'):
            self.stage = f'{endpoint} registration'
            page = self.login_page(endpoint)
            self.visit_login_about(page)
            self.check_registration_pending(page)

            warning = self.open_empty_password_warning(page)
            QTest.mouseClick(popover_button(warning, 'No (back to safety)'), Qt.MouseButton.LeftButton)
            self.check_registration_pending(page)

            if generated:
                approval, password = self.choose_generated_password(page)
            else:
                approval = popover_button(self.open_empty_password_warning(page), 'Yes (dangerous)')
                password = ''

            self.approve_registration(page, approval)
            passwords[endpoint] = password

        # The recorded test passwords stand in for what the user writes down before closing TFC.
        publish(self.file(self.side, 'registration_passwords'), passwords)
        self.wait('both registered endpoints started', self.registration_complete, self.finish_command)

    @staticmethod
    def visit_login_about(page: MasterKeyLoginPageBase) -> None:
        """Open About from the login logo and return to the registration form."""
        QTest.mouseClick(page._logo, Qt.MouseButton.LeftButton)
        about = page._about_popover
        if about is None or not about.isVisible() or about.windowTitle() != 'About Tinfoil Chat':
            raise AssertionError('The login logo did not open About Tinfoil Chat')
        QTest.mouseClick(popover_button(about, 'Close'), Qt.MouseButton.LeftButton)
        if about.isVisible() or not page._password_confirm.isVisible():
            raise AssertionError('Closing About did not return to the registration form')

    @staticmethod
    def check_registration_pending(page: MasterKeyLoginPageBase, *, deciding: bool = False) -> None:
        """Require registration to stay idle while deciding or after canceling."""
        if (page._login_thread is not None or page._status.text()
                or MasterKey.login_database_exists(page._launch_arguments)):
            raise AssertionError('Registration started without approval')
        if (not page._password_confirm.isVisible() or page._unlock_button.text() != 'Create Account'
                or page._unlock_button.isEnabled() == deciding
                or (page._registration_popover is not None) != deciding):
            raise AssertionError('Create Account did not reflect the pending password choice')

    def open_empty_password_warning(self, page: MasterKeyLoginPageBase) -> EmptyPasswordPopover:
        """Press Create Account with blank fields and verify the warning blocks registration."""
        if page._password.text() or page._password_confirm.text():
            raise AssertionError('The registration password fields were not blank')
        QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
        warning = page._registration_popover
        if not isinstance(warning, EmptyPasswordPopover) or not warning.isVisible():
            raise AssertionError('Create Account did not warn about using an empty password')
        if not any(label.isVisible() and label.text() == 'Are you sure you want to use empty password?'
                   for label in warning.findChildren(QLabel)):
            raise AssertionError('The empty-password warning text was missing')
        self.check_registration_pending(page, deciding=True)
        return warning

    def open_password_generator(self, page: MasterKeyLoginPageBase) -> GeneratedPasswordPopover:
        """Open Generate Password without starting key derivation."""
        QTest.mouseClick(page._generate_password_button, Qt.MouseButton.LeftButton)
        generator = page._registration_popover
        if not isinstance(generator, GeneratedPasswordPopover) or not generator.isVisible():
            raise AssertionError('Generate Password did not open the passphrase popover')
        self.check_registration_pending(page, deciding=True)
        return generator

    def choose_generated_password(self, page: MasterKeyLoginPageBase) -> tuple[QPushButton, str]:
        """Cancel, regenerate, and reveal the new passphrase before accepting it."""
        canceled = self.open_password_generator(page)
        QTest.mouseClick(popover_button(canceled, 'Cancel'), Qt.MouseButton.LeftButton)
        self.check_registration_pending(page)
        if page._password.text() or page._password_confirm.text():
            raise AssertionError('Cancel left a generated password in the form')

        generator = self.open_password_generator(page)
        slider    = generator._contrast_slider
        QTest.keyClick(slider, Qt.Key.Key_Right)
        first    = generator._password_display.toPlainText()
        approval = popover_button(generator, 'Accept')

        QTest.mouseClick(popover_button(generator, 'New Password'), Qt.MouseButton.LeftButton)
        if slider.value() != 0 or approval.isEnabled():
            raise AssertionError('New Password did not hide the replacement and disable Accept')
        QTest.mouseClick(approval, Qt.MouseButton.LeftButton)
        self.check_registration_pending(page, deciding=True)

        QTest.keyClick(slider, Qt.Key.Key_Right)
        password = generator._password_display.toPlainText()
        if slider.value() <= 0 or len(first.split()) != 10 or len(password.split()) != 10 or first == password:
            raise AssertionError('New Password did not show a different ten-word passphrase')
        QTest.keyClick(slider, Qt.Key.Key_Home)
        if slider.value() != 0 or not approval.isEnabled():
            raise AssertionError('Hiding the revealed passphrase again did not preserve the ability to accept')
        return approval, password

    @staticmethod
    def approve_registration(page: MasterKeyLoginPageBase, approval: QPushButton) -> None:
        """Approve the choice and observe derivation feedback on the login page."""
        unlocked = QSignalSpy(page.unlocked)
        status   = page._status
        # Fast Argon2 calibration can set progress and Unlocked in the same event-loop turn.
        with patch.object(status, 'setText', wraps=status.setText) as set_status:
            QTest.mouseClick(approval, Qt.MouseButton.LeftButton)
            if not status.isVisible() or status.text() != 'Deriving master key…':
                raise AssertionError('Approving registration did not show key derivation')

            if not unlocked.count():
                # QSignalSpy.wait holds the GIL that the Python login worker needs.
                loop  = QEventLoop()
                timer = QTimer()
                timer.setSingleShot(True)
                timer.timeout.connect(loop.quit)
                page.unlocked.connect(loop.quit)
                timer.start(GUI_UPDATE_TIMEOUT_SECONDS * 1000)
                loop.exec()
                timer.stop()
                page.unlocked.disconnect(loop.quit)

            if not unlocked.count():
                raise AssertionError('The approved password did not unlock the endpoint')
            if not any(call.args[0].startswith('Trying time cost ') for call in set_status.call_args_list):
                raise AssertionError('The login page did not report Argon2 time-cost progress')

    def unlock_registered_endpoints(self, passwords: dict[str, str]) -> None:
        """Unlock the reopened installations with the passwords recorded during registration."""
        self.stage = 'unlock after registration restart'
        for endpoint in ('transmitter', 'receiver'):
            page = self.login_page(endpoint)
            if page._password_confirm.isVisible() or page._unlock_button.text() != 'Unlock':
                raise AssertionError(f'{endpoint} reopened without its saved registration')
            self.submit_login(endpoint, passwords[endpoint])
        self.wait('both reopened endpoints unlocked', self.registration_complete, self.publish_registration_ready)

    def publish_registration_ready(self) -> None:
        """Report that both reopened endpoints accepted their saved passwords."""
        publish(self.file(self.side, 'ready'), {'registration': 'unlocked'})
        self.poll_commands()

    def registration_complete(self) -> bool:
        """Wait for both persisted login databases and the normal Relay setup screen."""
        tx = self.window.transmitter
        rx = self.window.receiver
        for name, shell in (('Transmitter', tx), ('Receiver', rx)):
            page = shell._login_page
            # A failed attempt enables the form again after the worker stops.
            if shell._stack.currentWidget() is page and page._unlock_button.isEnabled():
                raise AssertionError(f'{name} returned to the login form: {page._status.text()}')
        # Closing on a Relay error must wait for both Qt login threads to stop.
        relay         = self.window.relay
        deriving_keys = any(shell._login_page._login_thread is not None for shell in (tx, rx))
        if relay.backend is None and not relay.backend_starting and not deriving_keys:
            for entry in relay._log.toPlainText().splitlines():
                _, _, message = entry.partition(' - ')
                if message.startswith('Relay backend startup failed:'):
                    raise AssertionError(message)

        return (tx._stack.currentWidget() is tx._relay_setup_page
                and MasterKey.login_database_exists(tx._login_page._launch_arguments)
                and MasterKey.login_database_exists(rx._login_page._launch_arguments)
                and tx.backend is not None and rx.backend is not None and relay.backend is not None)

    def relay_setup(self) -> None:
        """Require Relay's running-service status before accepting its setup confirmation."""
        tx     = self.window.transmitter
        dialog = self.window.relay._onion_status_dialog
        if dialog is not None and dialog._confirmation_code.isVisible():
            if dialog._status_label.text() != 'All Onion Services are now running':
                raise AssertionError('Relay offered a setup code without its running-service status')
            if self.decimal_key_method.startswith('paste') and tx._stack.currentWidget() is tx._relay_setup_page:
                field = tx._relay_setup_page._confirmation_code
                reject_overlong_confirmation(field, dialog._confirmation_code.text())
                QTest.keyClick(field, Qt.Key.Key_Return)
                if tx._stack.currentWidget() is not tx._relay_setup_page:
                    raise AssertionError('An oversized confirmation completed Relay setup')
                field.selectAll()
        super().relay_setup()

    def send_local_key(self) -> None:
        """Require hidden-key contrast gating before sending the displayed local key through the diode."""
        tx   = self.window.transmitter
        page = tx._local_key_page
        if tx._stack.currentWidget() is not page:
            self.wait('Transmitter local-key page', lambda: tx._stack.currentWidget() is page, self.send_local_key)
            return
        if page._contrast_slider.value() != 0 or page._resend_button.isEnabled():
            raise AssertionError('Initial local-key send was available before revealing the key')
        if self.decimal_key_method:
            QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
            if tx.backend is None or tx.backend.has_pending_local_key:
                raise AssertionError('Clicking the hidden-key Send button generated or sent a local key')
        super().send_local_key()
        if page._contrast_slider.value() <= 0 or page._resend_button.text() != 'New Local Key':
            raise AssertionError('Revealing and sending the local key did not expose New Local Key')
        if self.decimal_key_method and (len(page._key_display._chunk_labels) != 29
                                       or any(len(label.text()) != 3 for label in page._key_display._chunk_labels)):
            raise AssertionError('Source did not display its decimal key in 29 three-digit chunks')

    def receive_local_key(self) -> None:
        """Reject a bad checksum, install the authentic key, and validate Receiver's confirmation on Transmitter."""
        rx   = self.window.receiver
        page = rx._local_key_page
        if rx._stack.currentWidget() is not page:
            self.wait('Receiver local-key page', lambda: rx._stack.currentWidget() is page, self.receive_local_key)
            return
        if self.decimal_key_method:
            enter_decimal_key(page, self.initial_key, method=self.decimal_key_method)
        else:
            QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
            if page._contrast_slider.value() <= 0 or len(page._key_input._boxes) != len(LOCAL_KEY_CHUNK_LETTERS):
                raise AssertionError('Receiver did not reveal all local-key chunks')
            wrong_key = self.initial_key[:-1] + ('1' if self.initial_key[-1] != '1' else '2')
            for index, box in enumerate(page._key_input._boxes):
                QTest.keyClicks(box, wrong_key[index * 3:(index + 1) * 3])
            if (page._status.text() != LOCAL_KEY_CHECKSUM_ERROR or page._status.styleSheet() != WARNING_STATUS_STYLE
                    or page._success_panel.isVisible()):
                raise AssertionError('Receiver accepted a local key with a bad checksum or omitted its warning')
            for box in page._key_input._boxes:
                QTest.keyClick(box, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
                QTest.keyClick(box, Qt.Key.Key_Backspace)
            for index, box in enumerate(page._key_input._boxes):
                QTest.keyClicks(box, self.initial_key[index * 3:(index + 1) * 3])
        if not page._success_panel.isVisible() or page._contrast_slider_row.isVisible():
            raise AssertionError('Authentic local-key import did not show Receiver confirmation')
        code = page._confirmation_code.text()
        if len(code) != 2:
            raise AssertionError('Receiver did not display a complete confirmation code')
        tx           = self.window.transmitter
        confirmation = tx._local_key_page
        if confirmation._contrast_slider.value() <= 0:
            raise AssertionError('Transmitter hid its key before the confirmation input was clicked')
        QTest.mouseClick(confirmation._confirmation_code, Qt.MouseButton.LeftButton)
        if confirmation._contrast_slider.value() != 0:
            raise AssertionError('Clicking confirmation did not hide the displayed local key')
        QTest.keyClicks(confirmation._confirmation_code, '00' if code != '00' else '01')
        if confirmation._status.text() != 'Incorrect confirmation code':
            raise AssertionError('Transmitter accepted a confirmation unrelated to the imported local key')
        if self.decimal_key_method.startswith('paste'):
            reject_overlong_confirmation(confirmation._confirmation_code, code)
            QTest.keyClick(confirmation._confirmation_code, Qt.Key.Key_Return)
            if tx.backend is None or tx.backend.has_local_key or tx._stack.currentWidget() is not confirmation:
                raise AssertionError('An oversized confirmation installed the local protection key')
        QTest.keyClick(confirmation._confirmation_code, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(confirmation._confirmation_code, code)
        self.later(self.exchange_addresses)

    def local_setup_complete(self) -> bool:
        """Wait for installed keys, synchronized profiles, and normal conversation screens on both endpoints."""
        tx = self.window.transmitter
        rx = self.window.receiver
        if (tx._stack.currentWidget() is not tx._conversation_page or rx._stack.currentWidget() is not rx._conversation_page
                or tx.backend is None or rx.backend is None):
            return False
        return (tx.backend.has_local_key and rx.backend.local_key_db.has_keyset
                and len(tx.backend.list_profiles()) == 1 and len(rx.backend.list_profiles()) == 1)

    def setup_identity(self) -> dict[str, str]:
        """Compare live and freshly decrypted local-key databases and return their stable account and key hash."""
        tx = self.window.transmitter.backend
        rx = self.window.receiver.backend
        if tx is None or rx is None:
            raise AssertionError('Completed local-key setup has no active backends')
        if (tx.local_key_db.lkpk_hash != rx.local_key_db.lkpk_hash
                or tx.list_profiles()[0].profile_pub_key != rx.list_profiles()[0].profile_pub_key):
            raise AssertionError('Transmitter and Receiver installed different local keys or profiles')
        for backend in (tx, rx):
            saved = LocalKeyDB(backend.master_key, backend.settings)
            if not saved.has_keyset or saved.lkpk_hash != backend.local_key_db.lkpk_hash:
                raise AssertionError('Completed local key was not persisted in its encrypted database')
        if tx.list_contacts() or tx.list_groups() or rx.list_conversations():
            raise AssertionError('Initial setup created contacts or groups before their tests')
        return {'address': tx.list_profiles()[0].onion_address, 'lkpk_hash': tx.local_key_db.lkpk_hash.lkpk_bytes.hex()}

    def exchange_addresses(self) -> None:
        """Publish completed setup without performing any contact exchange."""
        self.wait('installed local keys and synchronized profiles', self.local_setup_complete, self.finish_initial_setup)

    def finish_initial_setup(self) -> None:
        """Save the profile identity from setup and finish the local-key action."""
        identity = self.setup_identity()
        self.own_address = identity['address']
        publish(self.file(self.side, 'address'), {'address': self.own_address})
        publish(self.file(self.side, 'initial_setup'), identity)
        self.finish_command()

    def publish_completion(self) -> None:
        """Finish the explicitly requested friendship after both Receivers exchange real greetings."""
        publish(self.file(self.side, 'initial_contacts'), {'address': self.own_address})
        self.wait('both new contacts exchange encrypted greetings',
                  lambda: all(self.file(side, 'initial_contacts').exists() for side in (User.Alice, User.Bob)),
                  self.finish_command)

    def check_initial_setup(self) -> None:
        """Require the original installed local key and profile after setup or restart."""
        if not self.local_setup_complete() or self.setup_identity() != self.required_record(self.side, 'initial_setup'):
            raise AssertionError('Initial address, local key, or normal endpoint screens changed')
        self.finish_command()

    def resume_state(self) -> None:
        """Reopen the original setup without expecting any peer accounts or contact keys."""
        self.wait('persisted local-key setup restored', self.local_setup_complete, self.publish_resumed_setup)

    def publish_resumed_setup(self) -> None:
        """Require the same persisted identity before returning control to the test."""
        identity = self.setup_identity()
        if identity != self.required_record(self.side, 'initial_setup'):
            raise AssertionError('Restart replaced an initial address or local key')
        publish(self.file(self.side, 'ready'), {'address': identity['address']})
        self.poll_commands()
