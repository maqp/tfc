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

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from src.backend.receiver import process_output
from src.common.crypto.algorithms.csprng import csprng
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyUser, MessageKeyUser
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import KexStatus, KexType, KeyLength
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.backend_and_state.window_state import WindowList
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.statics import PSK_IMPORT_PENDING_PLACEHOLDER
from tests.end_to_end.common.e2e_settings import PSK_WRITE_PAUSE_TIMEOUT_SECONDS
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record


@contextmanager
def observe_pending_psk_messages(received: Path) -> Iterator[None]:
    """Report when the Receiver processes an incoming datagram without its PSK."""
    handle_message: Callable[..., None] = process_output.handle_queued_message_datagram

    def receive(*args: object, **kwargs: object) -> None:
        """Observe the Receiver's missing-key error and let its output loop resume."""
        try:
            handle_message(*args, **kwargs)
        except SoftError as error:
            if error.message.startswith('Error: Unable to decrypt message from '):
                received.touch()
            raise

    with patch.object(process_output, 'handle_queued_message_datagram', receive):
        yield


# noinspection PyProtectedMember
def check_psk_export_collisions(dialog: PSKKeyExchangeDialog, destination: Path) -> None:
    """Try the real export with an occupied filename and preserve each existing entry."""
    contents = b'Existing removable-media contents'
    target   = destination.with_name('keep.txt')
    target.write_bytes(contents)

    for symlink in (False, True):
        if symlink:
            destination.symlink_to(target)
        else:
            destination.write_bytes(contents)
        try:
            QTest.mouseClick(dialog._generate_psk_button, Qt.MouseButton.LeftButton)
            if ('PSK file already exists' not in dialog._setup_status.text()
                    or dialog._psk_display is not None or not dialog._generate_psk_button.isEnabled()):
                raise AssertionError(f'Export did not reject the occupied filename: {dialog._setup_status.text()}')
            if (destination.is_symlink() != symlink or destination.read_bytes() != contents
                    or target.read_bytes() != contents):
                raise AssertionError('PSK export changed an existing file or symlink target')
            if symlink and destination.readlink() != target:
                raise AssertionError('PSK export changed the existing symlink')
        finally:
            destination.unlink(missing_ok=True)


@contextmanager
def interrupt_psk_import(request : Path,
                         reached : Path,
                         release : Path,
                         ) -> Iterator[None]:
    """Inject a storage failure or a replacement in the real Receiver output worker."""
    handle_import = process_output.handle_gui_contact_psk_updates

    def fail_write() -> None:
        """Let the test inspect the installation while its actual key write is stalled."""
        publish(reached, {'phase': 'saving'})
        deadline = time.monotonic() + PSK_WRITE_PAUSE_TIMEOUT_SECONDS
        while not release.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        raise OSError('Test interruption while saving the contact PSK')

    def handle_interrupted_import(queues      : RxQueue,
                                  key_store   : KeyStore,
                                  window_list : WindowList,
                                  ) -> None:
        """Apply the fault only when the selected file has submitted a real import."""
        if not request.exists() or queues.receiver_contact_psk_updates.qsize() == 0:
            handle_import(queues, key_store, window_list)
            return

        interruption = read_record(request)
        if interruption is None:
            raise AssertionError('Missing PSK interruption request')
        request.unlink()
        contact = OnionPublicKeyContact.from_onion_address(interruption['contact'])
        profile = OnionPublicKeyProfile.from_onion_address(interruption['profile'])
        phase   = interruption['phase']
        if phase == 'save-failure':
            with patch.object(key_store, 'store_keys', fail_write):
                handle_import(queues, key_store, window_list)
        elif phase == 'replaced-keys':
            # Model arrival of a replacement while the old import was decrypting.
            old = next(keys for keys in key_store.get_keysets_for_profile(profile)
                       if keys.onion_pub_key_contact == contact)
            key_store.add_keyset(contact, HeaderKeyUser(csprng(KeyLength.SYMMETRIC_KEY)),
                                 MessageKeyUser(csprng(KeyLength.SYMMETRIC_KEY)), old.rx_hk, old.rx_mk, profile)
            handle_import(queues, key_store, window_list)
        else:
            raise AssertionError(f'Unknown PSK interruption: {phase}')

        if key_store.has_rx_mk(contact, profile):
            raise AssertionError('The Receiver worker kept incoming keys after a rejected PSK import')

    with patch.object(process_output, 'handle_gui_contact_psk_updates', handle_interrupted_import):
        yield


# noinspection PyProtectedMember
def check_psk_delivery_type(window  : LocalTestMainWindow,
                            address : str,
                            method  : str,
                            *,
                            pending : bool,
                            ) -> None:
    """Check the stored medium, Receiver keys and composer for a PSK exchange."""
    expected = {'file': KexType.PSK_THUMB_DRIVE, 'paper': KexType.PSK_PRINTOUT, 'hybrid': KexType.HYBRID}[method]

    tx = window.transmitter._conversation_page
    rx = window.receiver._conversation_page
    rx_backend = rx._backend
    if rx_backend is None:
        raise AssertionError('Checking PSK delivery type requires the Receiver backend')

    for backend in (tx.backend, rx_backend):
        if backend is None:
            raise AssertionError('Checking PSK delivery type requires both endpoint backends')
        contact = backend.contact_list.get_contact_by_address_or_nick(address)
        saved   = ContactList(backend.master_key, backend.settings)
        stored  = saved.get_contact_by_address_or_nick(address, contact.profile_pub_key)
        if contact.kex_type != expected or stored.kex_type != expected:
            raise AssertionError(f'{backend.settings.program_id}: expected delivery type {expected.name}, '
                                 f'live={contact.kex_type.name}, stored={stored.kex_type.name}')
        if pending and contact.kex_status != KexStatus.PSK_NO_RX_PSK:
            raise AssertionError('A contact awaiting PSK import was marked complete')
    entries = [entry for entry in rx._conversation_state.conversations_by_uid.values()
               if entry.kind == 'contact' and entry.identifier == address]
    if len(entries) != 1 or entries[0].kex_type != expected:
        raise AssertionError('Receiver showed the wrong delivery type for the selected contact')
    if pending:
        if entries[0].psk_available:
            raise AssertionError('Receiver claimed to have a contact PSK before import')

        contact = rx_backend.contact_list.get_contact_by_address_or_nick(address)
        key_set = next(keys for keys in rx_backend.key_store.get_keysets_for_profile(contact.profile_pub_key)
                       if keys.onion_pub_key_contact == contact.onion_pub_key)
        if not (key_set.rx_hk.is_zero_key and key_set.rx_mk.is_zero_key and key_set.rx_rk is None):
            raise AssertionError('Receiver did not keep zero-key placeholders while waiting for PSK import')

        if (tx.message_input.isEnabled() or tx.file_button.isEnabled()
                or tx.message_input.placeholderText() != PSK_IMPORT_PENDING_PLACEHOLDER):
            raise AssertionError('A pending PSK allowed message composition or attachment sending')
        if tx.verification_button.text() != 'Start Contact PSK Import':
            raise AssertionError('A pending PSK did not offer its import action')
    else:
        if method != 'hybrid' and not entries[0].psk_available:
            raise AssertionError('Receiver did not report the imported contact PSK as available')
        if not tx.message_input.isEnabled() or not tx.file_button.isEnabled():
            raise AssertionError('A completed exchange did not restore composition and attachment sending')
