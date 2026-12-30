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

import hashlib
import os
import re
import shutil
import subprocess
import tempfile

from pathlib import Path
from typing import cast, Optional as O
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, Qt, QTimer, QUrl
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QAbstractButton, QApplication, QDialog, QMessageBox, QPushButton

from src.backend.transmitter.key_exchanges.fingerprint_display import format_fingerprint
from src.common.crypto.fingerprint import Fingerprint
from src.common.entities.window_uid import WindowUID
from src.gui.common.fp_paper_printing import FingerprintPrintEntry
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.relay.main_window.address_panel import RelayProfileTabBar
from src.gui.relay.main_window.tabs.fingerprints_tab import ordered_fingerprint_entries
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_popovers import KeyVerificationPopover
from tests.end_to_end.common.e2e_settings import PDF_INSPECTION_TIMEOUT_SECONDS
from tests.end_to_end.common.file_steps import FileSteps
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.psk_worker import PSKJourney
from tests.end_to_end.common.statics import User


def inspect_fingerprint_pdf(pdf_path: Path, entries: list[FingerprintPrintEntry]) -> str:
    """Inspect the real PDF's page size and participant rows, then return its extracted text."""
    if not pdf_path.read_bytes().startswith(b'%PDF-'):
        raise AssertionError('Printing did not produce a real PDF')
    extractor = shutil.which('pdftotext')
    inspector = shutil.which('pdfinfo')
    if extractor is None or inspector is None:
        raise AssertionError('Fingerprint PDF E2Es require pdftotext and pdfinfo from poppler-utils')
    environment = dict(os.environ, LC_ALL='C')
    info = subprocess.run([inspector, str(pdf_path)], check=True, capture_output=True,
                          text=True, timeout=PDF_INSPECTION_TIMEOUT_SECONDS, env=environment).stdout
    if re.search(r'^Pages:\s+1$', info, re.MULTILINE) is None or '(A4)' not in info:
        raise AssertionError('The fingerprint sheet was not a single A4 page')
    text = subprocess.run([extractor, '-layout', str(pdf_path), '-'], check=True,
                          capture_output=True, text=True, timeout=PDF_INSPECTION_TIMEOUT_SECONDS, env=environment).stdout
    if 'Cut along the outer line, then fold along the dashed line.' not in ' '.join(text.split()):
        raise AssertionError('The fingerprint PDF lost its cutting/folding instructions')
    lines     = [line.strip() for line in text.splitlines() if line.strip()]
    positions = []
    for entry in entries:
        if lines.count(entry.role) != 1:
            raise AssertionError('The printed sheet lost or duplicated a participant role')
        position = lines.index(entry.role)
        positions.append(position)
        if lines[position - 1] != entry.address:
            raise AssertionError('The PDF lost the address prefix/handwriting placeholder or associated the wrong role')
        if ' '.join(lines[position + 1:position + 4]) != ' '.join(entry.fingerprint.split()):
            raise AssertionError('The PDF changed a stored fingerprint or assigned it to the wrong participant')
    if positions != sorted(positions):
        raise AssertionError('The PDF printed the fingerprints out of numeric order')
    return text


# noinspection PyProtectedMember
class KeySteps(FileSteps):
    """Exercise contact-key controls without mutating backend state directly."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.replacement_mode             = False
        self.previous_relay_key           = ''
        self.exported_user_fingerprint    = ''
        self.exported_contact_fingerprint = ''
        self.relay_exports_before         = 0
        self.psk_mode                     = False
        self.working                      = shared / f'{side}-replacement'
        self.exported_file                = ''
        self.export_password              = ''
        self.first_receiver_message       = None  # type: O[MessageDisplay]
        self.prior_receiver_message       = None  # type: O[MessageDisplay]
        self.peer_media                   : O[Path] = None
        self.peer_password                = ''
        self.expected_trust_level         = None

    def open_replacement_method(self) -> None:
        """Authenticate the existing contact's New Key Exchange action."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        settings = tx.active_contact_settings_card
        if settings is None or not settings.isVisible():
            raise AssertionError('Contact Settings did not open for key replacement')

        QTest.mouseClick(settings.start_key_exchange_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('New key exchange did not require authentication')

        QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        method = tx._key_exchange_method_popover
        if method is None or not method.isVisible():
            raise AssertionError('Key-exchange method choice did not open')

    def cancel_new_key_exchange(self) -> None:
        """Leave existing keys usable when method selection is canceled."""
        tx       = self.window.transmitter._conversation_page
        before   = tx.contacts_by_address[self.peer_address]
        previous = (before.kex_status, before.user_fingerprint, before.contact_fingerprint)
        self.open_replacement_method()

        method = tx._key_exchange_method_popover
        QTest.mouseClick(method.cancel_button, Qt.MouseButton.LeftButton)

        settings = tx.active_contact_settings_card
        if settings is not None:
            settings.reject()

        after = tx.contacts_by_address[self.peer_address]

        if (after.kex_status, after.user_fingerprint, after.contact_fingerprint) != previous:
            raise AssertionError('Cancel changed the existing contact keys')

        self.finish_command()

    def contact_key_digests(self) -> dict[str, str]:
        """Read scoped static key digests without exposing secret key material."""
        tx      = self.window.transmitter._conversation_page
        rx      = self.window.receiver._conversation_page
        contact = tx.backend.contact_list.get_contact_by_address_or_nick(self.peer_address)

        key_store = tx.backend._synchronized_key_store()

        tx_keys = next(keys for keys in key_store.get_keysets_for_profile(contact.profile_pub_key)
                       if keys.onion_pub_key_contact == contact.onion_pub_key)
        rx_keys = next(keys for keys in rx._backend.key_store.get_keysets_for_profile(contact.profile_pub_key)
                       if keys.onion_pub_key_contact == contact.onion_pub_key)
        if tx_keys.tx_hk.raw_bytes != rx_keys.tx_hk.raw_bytes:
            raise AssertionError('Transmitter and Receiver disagree on the outgoing header key')
        display = tx.contacts_by_address[self.peer_address]
        return {'uid': str(WindowUID.for_contact(contact)),
                'outgoing': hashlib.sha256(tx_keys.tx_hk.raw_bytes).hexdigest(),
                'incoming': hashlib.sha256(rx_keys.rx_hk.raw_bytes).hexdigest(),
                'user_fingerprint': display.user_fingerprint,
                'contact_fingerprint': display.contact_fingerprint,
                'kex_status': display.kex_status.value.hex()}

    def capture_contact_keys(self) -> None:
        """Keep a before-operation snapshot of the selected contact's key identity."""
        publish(self.file(self.side, 'contact_keys'), self.contact_key_digests())
        self.finish_command()

    def check_contact_keys(self) -> None:
        """Require fresh static keys after replacement or unchanged keys after Cancel."""
        before = read_record(self.file(self.side, 'contact_keys'))
        if before is None:
            raise AssertionError('Contact-key check has no before-operation snapshot')
        after = self.contact_key_digests()
        if self.expected_method == 'fresh':
            if (before['uid'] != after['uid'] or before['outgoing'] == after['outgoing']
                    or before['incoming'] == after['incoming']):
                raise AssertionError('Key exchange did not replace both scoped contact keys')
        elif self.expected_method == 'unchanged':
            if before != after:
                raise AssertionError('Canceled contact removal changed the contact keys or fingerprints')
        else:
            raise AssertionError('Contact-key check requires fresh or unchanged keys')
        self.finish_command()

    def start_new_hybrid_exchange(self) -> None:
        """Replace the Private contact's hybrid keys through the GUI."""
        self.replacement_mode = True
        self.dedicated_mode   = True

        relay    = self.window.relay
        identity = (self.own_address, self.peer_address)

        self.previous_relay_key = relay._public_key_by_address.get(identity, '')
        self.open_replacement_method()

        method = self.window.transmitter._conversation_page._key_exchange_method_popover
        QTest.mouseClick(method.public_key_button, Qt.MouseButton.LeftButton)

        tx = self.window.transmitter._conversation_page
        self.wait('replacement hybrid exchange screen',
                  lambda: tx.active_key_exchange_dialog is not None,
                  self.exchange_keys)

    def peer_key_received(self) -> bool:
        """Ignore a stale Relay card from the previous exchange."""
        if not super().peer_key_received():
            return False
        if not self.replacement_mode:
            return True
        identity = (self.own_address, self.peer_address)

        public_key: str = self.window.relay._public_key_by_address[identity]
        return public_key != self.previous_relay_key

    def compare_dedicated_fingerprints(self) -> None:
        """Require a different verified pair after the Private key replacement."""
        if self.replacement_mode:
            old = read_record(self.file(self.side, 'old_dedicated_fingerprint'))
            new = read_record(self.file(self.side, 'dedicated_fingerprint'))
            if old is None or new is None or old['tx'] == new['tx'] or old['rx'] == new['rx']:
                raise AssertionError('Replacement did not change both contact fingerprints')
        super().compare_dedicated_fingerprints()

    def start_new_psk_exchange(self) -> None:
        """Switch the existing Private contact through the PSK method selector."""
        QCoreApplication.setAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs, True)
        self.dedicated_mode   = True
        self.replacement_mode = False
        self.psk_mode         = True

        self.working = Path(tempfile.mkdtemp(prefix=f'{self.side}-replacement-', dir=self.shared))

        self.prior_receiver_message = self.contact_confirmation_message()
        self.open_replacement_method()
        method = self.window.transmitter._conversation_page._key_exchange_method_popover
        QTest.mouseClick(method.psk_button, Qt.MouseButton.LeftButton)
        tx = self.window.transmitter._conversation_page
        self.wait('replacement PSK setup screen',
                  lambda: tx.active_key_exchange_dialog is not None
                  and tx.active_key_exchange_dialog.windowTitle() != 'PSK Disclaimer',
                  self.export_psk)

    def contact_confirmation_message(self) -> O[MessageDisplay]:
        """Read the Receiver confirmation associated with this contact only."""
        state = self.window.receiver._conversation_page._conversation_state
        uid   = next((uid for uid, item in state.conversations_by_uid.items()
                      if item.kind == 'contact' and item.identifier == self.peer_address), None)
        return state.confirmation_code_by_uid.get(uid) if uid is not None else None

    def receiver_confirmation_ready(self) -> bool:
        if self.psk_mode:
            message = self.contact_confirmation_message()
            if message is None:
                return False
            content = message.content
            return (message is not self.prior_receiver_message
                    and 'Confirmation code (to Transmitter):' in content)
        return super().receiver_confirmation_ready()

    def export_psk(self) -> None:
        """Export the replacement PSK through the shared GUI workflow."""
        PSKJourney.export_psk(self)

    def start_peer_import(self) -> None:
        """Start importing the peer PSK through the shared GUI workflow."""
        PSKJourney.start_peer_import(self)

    def open_import(self) -> None:
        """Open the shared Receiver PSK import workflow."""
        PSKJourney.open_import(self)

    def wait_for_receiver_import(self) -> None:
        """Wait for the shared Receiver PSK file picker."""
        PSKJourney.wait_for_receiver_import(self)

    def select_peer_file(self) -> None:
        """Select the peer media in the shared PSK file picker."""
        PSKJourney.select_peer_file(self)

    def import_code_ready(self) -> bool:
        """Check for the shared Receiver PSK import confirmation."""
        return PSKJourney.import_code_ready(self)

    def confirm_peer_import(self) -> None:
        """Confirm the peer import through the shared PSK workflow."""
        PSKJourney.confirm_peer_import(self)

    def acknowledge_cleanup(self) -> None:
        """Acknowledge the shared PSK media cleanup warning."""
        PSKJourney.acknowledge_cleanup(self)

    def save_trust_level(self) -> None:
        """Save trust through the shared PSK workflow."""
        PSKJourney.save_trust_level(self)

    def authenticate_trust_change(self) -> None:
        """Authenticate trust through the shared PSK workflow."""
        PSKJourney.authenticate_trust_change(self)

    def confirm_own_receiver(self) -> None:
        """Confirm this contact's fresh Receiver code and share its PSK media."""
        message = self.contact_confirmation_message()
        if message is None:
            raise AssertionError('Receiver did not show the replacement PSK code')

        if 'Confirmation code (to Transmitter):' not in message.content:
            raise AssertionError('Receiver did not show the replacement PSK code')

        self.first_receiver_message = message
        dialog = self.window.transmitter._conversation_page.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('PSK export closed before Receiver confirmation')

        QTest.keyClicks(dialog._receiver_confirmation_code,
                        message.content.rsplit(':', 1)[1].strip())
        if dialog.result() != QDialog.DialogCode.Accepted:
            raise AssertionError(f'PSK contact commitment failed: {dialog._receiver_status.text()}')

        source    = Path(self.exported_file)
        media_dir = self.working / 'replacement-psk-media'
        media_dir.mkdir()
        destination = media_dir / source.name
        shutil.copy2(source, destination)

        publish(self.file(self.side, 'psk'), {'address'  : self.own_address,
                                              'peer'     : self.peer_address,
                                              'file'     : str(destination),
                                              'password' : self.export_password})

        self.wait('peer replacement PSK file delivered out of band',
                  lambda: read_record(self.file(self.other, 'psk')) is not None,
                  self.start_peer_import)

    def enter_peer_password(self) -> None:
        """Reject a bad password and tampered media before a valid import."""
        receiver = self.window.receiver._conversation_page
        popover  = receiver._psk_import_popover

        if popover is None or self.peer_media is None or popover.file_path != str(self.peer_media):
            raise AssertionError('Receiver did not select the transferred PSK file')

        state = receiver._conversation_state
        uid   = next(uid for uid, item in state.conversations_by_uid.items()
                     if item.kind == 'contact' and item.identifier == self.peer_address)

        previous_code = state.confirmation_code_by_uid.get(uid)
        backend       = receiver._backend
        contact       = backend.contact_list.get_contact_by_address_or_nick(self.peer_address)

        def inbound_keys() -> tuple[bytes, bytes]:
            """Read Receiver's current inbound keys for the selected contact."""
            keyset = next(keyset for keyset in backend.key_store.get_keysets_for_profile(
                contact.profile_pub_key) if keyset.onion_pub_key_contact == contact.onion_pub_key)
            return keyset.rx_hk.raw_bytes, keyset.rx_mk.raw_bytes

        previous_keys = inbound_keys()
        QTest.keyClicks(popover._password, 'incorrect-PSK-password')
        QTest.keyClick(popover._password, Qt.Key.Key_Return)

        if (receiver._psk_import_popover is not popover
                or not popover._status.text()
                or state.confirmation_code_by_uid.get(uid) is not previous_code
                or inbound_keys() != previous_keys):
            raise AssertionError('Wrong PSK password did not fail without replacing the contact key')

        original_media = self.peer_media.read_bytes()
        if not original_media:
            raise AssertionError('Peer PSK media was empty')

        damaged_media = bytearray(original_media)
        damaged_media[-1] ^= 1

        try:
            self.peer_media.write_bytes(bytes(damaged_media))
            QTest.keyClicks(popover._password, self.peer_password)
            QTest.keyClick(popover._password, Qt.Key.Key_Return)
            if (receiver._psk_import_popover is not popover
                    or not popover._status.text()
                    or state.confirmation_code_by_uid.get(uid) is not previous_code
                    or inbound_keys() != previous_keys):
                raise AssertionError('Corrupt PSK file replaced the contact key')
        finally:
            self.peer_media.write_bytes(original_media)

        QTest.keyClicks(popover._password, self.peer_password)
        QTest.keyClick(popover._password, Qt.Key.Key_Return)

        if receiver._psk_import_popover is not None:
            raise AssertionError(f'Correct Receiver PSK import failed: {popover._status.text()}')

        self.wait('replacement PSK import confirmation code', self.import_code_ready,
                  self.confirm_peer_import)

    def publish_dedicated_completion(self) -> None:
        """Check method and new fingerprints before restoring the main route."""
        if self.psk_mode:
            tx      = self.window.transmitter._conversation_page
            contact = tx.contacts_by_address[self.peer_address]
            if not contact.uses_psk or contact.trust_level != self.expected_trust_level:
                raise AssertionError('Replacement contact did not switch to PSK')

            # Retain the test media to prove a second import cannot reinstall it.
            if self.peer_media is None:
                raise AssertionError('Replacement PSK media was missing')
            receiver = self.window.receiver._conversation_page
            before   = self.contact_key_digests()
            try:
                receiver._backend.import_contact_psk(before['uid'], str(self.peer_media), self.peer_password)
            except RuntimeError as error:
                if 'has already been imported' not in str(error):
                    raise AssertionError('Repeated PSK import failed for an unexpected reason') from error
            else:
                raise AssertionError('Receiver accepted the same contact PSK a second time')
            if self.contact_key_digests() != before:
                raise AssertionError('Rejected PSK re-import changed the installed contact keys')

        super().publish_dedicated_completion()

    def change_trust_level(self) -> None:
        """Cancel authentication once, then save a different trust level."""
        tx = self.window.transmitter._conversation_page
        before = int(tx.contacts_by_address[self.peer_address].trust_level)
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        if popover is None or popover._trust_selector is None:
            raise AssertionError('Trust selector did not open')

        QTest.keyClick(popover._trust_selector._slider, Qt.Key.Key_Right)
        after = int(popover.trust_level)
        if after == before:
            raise AssertionError('Trust slider did not change')

        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Trust change did not require authentication')

        QTest.mouseClick(auth.cancel_button, Qt.MouseButton.LeftButton)
        if int(tx.contacts_by_address[self.peer_address].trust_level) != before:
            raise AssertionError('Canceled trust change was saved')

        QTest.mouseClick(popover.save_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is None:
            raise AssertionError('Trust authentication did not reopen')

        QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('new trust level and header indicator',
                  lambda: int(tx.contacts_by_address[self.peer_address].trust_level) == after
                  and tx.verification_button.text() == str(after),
                  self.finish_command)

    def export_fingerprints(self) -> None:
        """Compare a Relay export with the visible fingerprints and reminder."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover
        if (popover is None or popover._user_fingerprint is None
                or popover._contact_fingerprint is None or popover._export_button is None):
            raise AssertionError('Fingerprint export control did not open')

        self.exported_user_fingerprint    = popover._user_fingerprint.text()
        self.exported_contact_fingerprint = popover._contact_fingerprint.text()

        original = read_record(self.file(self.side, 'fingerprint'))
        if original is None or (self.exported_user_fingerprint != original['tx']
                                or self.exported_contact_fingerprint != original['rx']):
            raise AssertionError('Visible fingerprints changed before replacement')

        self.relay_exports_before = len(self.window.relay._fingerprint_exports_by_key)
        QTest.mouseClick(popover._export_button, Qt.MouseButton.LeftButton)

        self.wait('fingerprint pair appears in Relay',
                  self.relay_fingerprints_match, self.finish_fingerprint_export)

    def print_fingerprints(self) -> None:
        """Click a real Relay/local print action, inspect its PDF, and retain the draft and trust state."""
        tx    = self.window.transmitter._conversation_page
        relay = self.window.relay
        field = tx.message_input

        contact  = tx.contacts_by_address[self.peer_address]
        original = read_record(self.file(self.side, 'fingerprint'))
        if (original is None or contact.user_fingerprint != original['tx']
                or contact.contact_fingerprint != original['rx'] or not self.selected_peer()):
            raise AssertionError('Printing requires the original confirmed hybrid fingerprints and selected peer')
        local = self.expected_method == 'local'
        if not local and self.expected_method != 'relay':
            raise AssertionError('Unknown fingerprint printing entry point')
        guide = 'Short Addr: _________'

        own_address  = self.own_address
        peer_address = self.peer_address

        ordered = [(contact.user_fingerprint_value,
                    FingerprintPrintEntry('You', own_address[:5] if local else guide, contact.user_fingerprint)),
                   (contact.contact_fingerprint_value,
                    FingerprintPrintEntry('Contact', peer_address[:5] if local else guide, contact.contact_fingerprint))]
        ordered.sort(key=lambda entry: entry[0])
        entries = [entry for _value, entry in ordered]

        QTest.keyClicks(field, f'{self.side} unsent print draft')
        draft     = field.toPlainText()
        submitted = QSignalSpy(field.returnPressed)
        whispered = QSignalSpy(field.whisperSubmitted)
        exports   = dict(relay._fingerprint_exports_by_key)

        popover: O[KeyVerificationPopover] = None
        button: QPushButton
        if local:
            QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
            popover = tx._key_verification_popover
            if popover is None or popover._print_button is None:
                raise AssertionError('Local fingerprint printing control did not open')
            button = popover._print_button
        else:
            keys = [key for key, export in exports.items()
                    if format_fingerprint(Fingerprint(export.user_fingerprint)) == original['tx']
                    and format_fingerprint(Fingerprint(export.contact_fingerprint)) == original['rx']]
            if len(keys) != 1:
                raise AssertionError('Relay did not retain the actual exported fingerprint pair')
            tabs = relay._profile_tabs
            QTest.mouseClick(tabs, Qt.MouseButton.LeftButton,
                             pos=tabs.tabRect(RelayProfileTabBar.FINGERPRINTS_INDEX).center())
            card    = relay._fingerprint_cards_by_key[keys[0]]
            buttons = [candidate for candidate in card.findChildren(QPushButton) if candidate.text() == 'Print']
            if len(buttons) != 1 or not buttons[0].isVisible():
                raise AssertionError('The exported Relay card had no visible unique Print button')
            button = buttons[0]

        notices: list[tuple[str, str]] = []

        def acknowledge_notice() -> None:
            """Acknowledge the actual modal fallback without replacing its presentation or content."""
            notice = QApplication.activeModalWidget()
            if not isinstance(notice, QMessageBox):
                return
            notices.append((notice.windowTitle(), notice.text()))
            ok_button = cast(O[QAbstractButton], notice.button(QMessageBox.StandardButton.Ok))
            if ok_button is None:
                raise AssertionError('The fingerprint print notice had no acknowledgement button')
            QTest.mouseClick(ok_button, Qt.MouseButton.LeftButton)

        timer = QTimer()
        timer.timeout.connect(lambda: self.guarded(acknowledge_notice))
        clicked = QSignalSpy(button.clicked)

        pdf_path: O[Path] = None

        log_before = relay._log.toPlainText().splitlines()
        try:
            # Keep PDF creation real; only replace the OS viewer boundary.
            with patch('PySide6.QtGui.QDesktopServices.openUrl', return_value=self.expected_enabled) as opened:
                timer.start(100)
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                timer.stop()
                if clicked.count() != 1 or opened.call_count != 1 or opened.call_args is None:
                    raise AssertionError('Printing did not hand exactly one generated PDF to OS services')
                url = opened.call_args.args[0]
                if not isinstance(url, QUrl) or not url.isLocalFile():
                    raise AssertionError('Fingerprint printing handed the OS a nonlocal URL')
                generated_path = Path(url.toLocalFile())
                pdf_path       = generated_path

            extracted = inspect_fingerprint_pdf(generated_path, entries)
            if own_address in extracted or peer_address in extracted:
                raise AssertionError('A fingerprint printout exposed a full address instead of its intended label')
            fallback = f'Fingerprint PDF was written to {pdf_path}'
            if local:
                wanted_notices = [] if self.expected_enabled else [('Fingerprint PDF created', fallback)]
                if (notices != wanted_notices or popover is None
                        or popover.prompt_verification_of_printed_fps
                        or popover._printed_fingerprint_reminder_popover is not None):
                    raise AssertionError('Local printing showed the wrong fallback or requested the Relay export reminder')
                QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
                if tx._key_verification_popover is not None:
                    raise AssertionError('Local fingerprint printing prevented ordinary verification-window closing')
            else:
                wanted   = 'Opened fingerprint PDF with OS services.' if self.expected_enabled else fallback
                new_logs = relay._log.toPlainText().splitlines()[len(log_before):]
                if notices or sum(line.endswith(' - ' + wanted) for line in new_logs) != 1:
                    raise AssertionError('Relay did not report exactly the expected OS-open result or fallback PDF path')
        finally:
            timer.stop()
            if pdf_path is not None:
                pdf_path.unlink(missing_ok=True)

        def unchanged() -> None:
            """Preserve all contact preferences, original selections, and the unsent draft after Qt settles."""
            if (submitted.count() or whispered.count() or field.toPlainText() != draft or not self.selected_peer()
                    or tx.contacts_by_address[self.peer_address] != contact
                    or relay._fingerprint_exports_by_key != exports or tx._key_verification_popover is not None):
                raise AssertionError('Fingerprint printing submitted text or changed contact/export state')
            field.clear()
            self.finish_command()

        self.later(unchanged)

    def print_relay_fingerprints_for_cleanup(self) -> None:
        """Print twice and exercise card removal, a failed unlink, or Relay shutdown."""
        relay = self.window.relay
        tabs  = relay._profile_tabs
        QTest.mouseClick(tabs, Qt.MouseButton.LeftButton,
                         pos=tabs.tabRect(RelayProfileTabBar.FINGERPRINTS_INDEX).center())

        key,    = relay._fingerprint_exports_by_key
        card    = relay._fingerprint_cards_by_key[key]
        entries = ordered_fingerprint_entries(relay._fingerprint_exports_by_key[key])

        print_button  = next(button for button in card.findChildren(QPushButton) if button.text() == 'Print')
        delete_button = card.findChild(QPushButton, 'fingerprintDeleteButton')
        if delete_button is None or not delete_button.isVisible() or not print_button.isVisible():
            raise AssertionError('Relay did not show the fingerprint export controls')

        with patch('PySide6.QtGui.QDesktopServices.openUrl', return_value=True) as opened:
            QTest.mouseClick(print_button, Qt.MouseButton.LeftButton)
            QTest.mouseClick(print_button, Qt.MouseButton.LeftButton)
        if opened.call_count != 2:
            raise AssertionError('Relay did not hand both prints to the PDF viewer')
        urls = [call.args[0] for call in opened.call_args_list]
        if any(not isinstance(url, QUrl) or not url.isLocalFile() for url in urls):
            raise AssertionError('Relay handed the PDF viewer a nonlocal URL')
        first, second = [Path(url.toLocalFile()) for url in urls]
        publish(self.file(self.side, 'relay_prints'), {'first': str(first), 'second': str(second)})
        if first == second:
            raise AssertionError('Printing again replaced the first PDF')
        for path in (first, second):
            inspect_fingerprint_pdf(path, entries)

        if self.expected_method == 'shutdown':
            self.finish_command()
            return

        if self.expected_method == 'retry':
            unlink = Path.unlink

            def refuse_first_print(pdf_path: Path, *, missing_ok: bool = False) -> None:
                """Fail one PDF unlink during card removal and allow other files to be removed."""
                if pdf_path == first:
                    raise PermissionError('Test: fingerprint PDF is temporarily busy')
                unlink(pdf_path, missing_ok=missing_ok)

            with patch.object(Path, 'unlink', new=refuse_first_print):
                QTest.mouseClick(delete_button, Qt.MouseButton.LeftButton)
            inspect_fingerprint_pdf(first, entries)
            if 'Fingerprint PDF cleanup failed:' not in relay._log.toPlainText():
                raise AssertionError('Relay did not report the failed PDF cleanup')
        else:
            QTest.mouseClick(delete_button, Qt.MouseButton.LeftButton)
            if first.exists():
                raise AssertionError('Deleting the fingerprint export left its first PDF on disk')

        if card.isVisible() or second.exists():
            raise AssertionError('Deleting the fingerprint export left its card or second PDF behind')
        self.finish_command()

    def relay_fingerprints_match(self) -> bool:
        """Require the actual Relay export to contain the displayed values."""
        exports = self.window.relay._fingerprint_exports_by_key.values()
        if len(exports) <= self.relay_exports_before:
            return False
        return any(format_fingerprint(Fingerprint(export.user_fingerprint))
                   == self.exported_user_fingerprint
                   and format_fingerprint(Fingerprint(export.contact_fingerprint))
                   == self.exported_contact_fingerprint
                   for export in exports)

    def finish_fingerprint_export(self) -> None:
        """Close verification through the printed-fingerprint reminder."""
        tx = self.window.transmitter._conversation_page
        popover = tx._key_verification_popover
        if popover is None or not popover.prompt_verification_of_printed_fps:
            raise AssertionError('Export did not request off-band verification')

        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        reminder = popover._printed_fingerprint_reminder_popover

        if reminder is None or not reminder.isVisible():
            raise AssertionError('Printed-fingerprint reminder did not open')
        buttons = [button for button in reminder.findChildren(QPushButton) if button.text() == 'Already done!']

        if len(buttons) != 1:
            raise AssertionError('Reminder confirmation button was missing')

        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        self.finish_command()
