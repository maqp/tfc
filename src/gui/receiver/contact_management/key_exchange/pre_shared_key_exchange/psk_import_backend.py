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

from dataclasses import dataclass
from os import fstat
from pathlib import Path
from queue import Empty
from time import monotonic
from typing import Optional as O, TYPE_CHECKING

import argon2.exceptions
import nacl.exceptions

from src.common.crypto.algorithms.argon2 import argon2_kdf, require_psk_memory
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.algorithms.csprng import csprng
from src.common.crypto.argon2_salt import PSKArgon2Salt
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, MessageKeyContact, PSKEncryptionKey
from src.common.crypto.password import Password
from src.common.crypto.psk_printable import decode_printable_psk
from src.common.crypto.pt_ct import PSKCT
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import (
    Argon2Literals, CompoundFieldLength, DomainSeparator, FieldLength, KeyLength,
    PSK_MEMORY_COSTS_BY_INDEX,
)
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes
from src.gui.receiver.contact_management.contact_backend import ReceiverContactBackend
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_models import ReceiverPSKImportDisplay

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.entities.contact import Contact
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_keys import KeyStore


INVALID_PSK_PASSWORD_OR_FILE = 'Invalid PSK password or file.'

PSK_IMPORT_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True, slots=True)
class _EncryptedContactPSK:
    """Validated KDF parameters and ciphertext loaded from one contact PSK file."""
    salt        : PSKArgon2Salt
    time_cost   : IntArgon2TimeCost
    memory_cost : IntArgon2MemoryCost
    parallelism : IntArgon2Parallelism
    ciphertext  : PSKCT


class ReceiverContactPSKImportBackend(ReceiverContactBackend):
    """PSK file decryption and worker update queueing."""
    queues                 : 'RxQueue'
    contact_list           : 'ContactList'
    key_store              : 'KeyStore'
    _imported_contact_psks : set[WindowUID]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def import_contact_psk(self,
                           contact_uid : str,
                           file_path   : str,
                           password    : str,
                           ) -> ReceiverPSKImportDisplay:
        """Decrypt and queue a contact PSK selected through the Receiver GUI."""
        contact                 = self._contact_for_psk_import(contact_uid)
        expected_psk_identifier = self.key_store.get_psk_identifier(contact.onion_pub_key, contact.profile_pub_key)

        rx_hk, rx_mk = self._load_contact_psk_file(file_path, password, contact.profile_pub_key)
        return self._store_contact_psk(contact_uid, contact, rx_hk, rx_mk, file_path, expected_psk_identifier)

    def import_printed_contact_psk(self,
                                   contact_uid : str,
                                   encoded_psk : str,
                                   password    : str,
                                   ) -> ReceiverPSKImportDisplay:
        """Decrypt and queue a printed contact PSK entered through the Receiver GUI."""
        contact = self._contact_for_psk_import(contact_uid)

        expected_psk_identifier = self.key_store.get_psk_identifier(contact.onion_pub_key, contact.profile_pub_key)

        try:
            psk_file = decode_printable_psk(encoded_psk)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc

        rx_hk, rx_mk = self._load_contact_psk_data(psk_file, password, contact.profile_pub_key)
        return self._store_contact_psk(contact_uid, contact, rx_hk, rx_mk, None, expected_psk_identifier)

    def _contact_for_psk_import(self, contact_uid: str) -> 'Contact':
        """Return a current contact that is eligible for Receiver-side PSK import."""
        contact = self._contact_from_uid(contact_uid)
        if not self.contact_list.has_pub_key(contact.onion_pub_key, contact.profile_pub_key):
            raise RuntimeError('Selected contact is no longer available.')

        if not contact.uses_psk():
            raise RuntimeError(f"Contact '{contact.nick.value}' does not use PSK.")

        if not self.key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key):
            raise RuntimeError('Receiver has no keyset for the selected contact.')

        window_uid = WindowUID.for_contact(contact)
        if (self.key_store.has_rx_mk(contact.onion_pub_key, contact.profile_pub_key)
                or window_uid in self._imported_contact_psks):
            raise RuntimeError(f"Contact PSK for '{contact.nick.value}' has already been imported.")

        return contact

    def _store_contact_psk(self,
                           contact_uid             : str,
                           contact                 : 'Contact',
                           rx_hk                   : HeaderKeyContact,
                           rx_mk                   : MessageKeyContact,
                           psk_file_path           : O[str],
                           expected_psk_identifier : bytes,
                           ) -> ReceiverPSKImportDisplay:
        """Require worker storage under the selected outgoing key before publishing the PSK."""
        request_id = csprng(KeyLength.PSK_IMPORT_ID)
        self.queues.receiver_contact_psk_updates.put((contact.profile_pub_key,
                                                      contact.onion_pub_key,
                                                      rx_hk,
                                                      rx_mk,
                                                      psk_file_path,
                                                      expected_psk_identifier,
                                                      request_id))
        self._wait_for_contact_psk_import(request_id)

        self.key_store.add_contact_psk(contact.onion_pub_key, contact.profile_pub_key, rx_hk, rx_mk, store=False)
        self._imported_contact_psks.add(WindowUID.for_contact(contact))

        return ReceiverPSKImportDisplay(uid          = contact_uid,
                                        contact_name = contact.nick.value)

    def _wait_for_contact_psk_import(self, request_id: bytes) -> None:
        """Require persistence acknowledgment for this import within a bounded wait."""
        deadline = monotonic() + PSK_IMPORT_TIMEOUT_SECONDS
        while True:
            timeout = max(0.0, deadline - monotonic())
            try:
                acknowledged_id, stored = self.queues.receiver_contact_psk_ack.get(timeout=timeout)
            except Empty as exc:
                raise RuntimeError('Receiver did not confirm contact PSK import. Retry the import.') from exc

            # An earlier timed-out attempt must not complete this import.
            if acknowledged_id != request_id:
                continue
            if not stored:
                raise RuntimeError('Receiver could not save contact PSK. Retry the import.')
            return

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Decrypt Contact PSK Payloads                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _load_contact_psk_file(file_path       : str,
                               password        : str,
                               profile_pub_key : 'OnionPublicKeyProfile',
                               ) -> tuple[HeaderKeyContact, MessageKeyContact]:
        """Bound the file read before decrypting a Receiver-side contact PSK."""
        psk_path = Path(file_path)
        if not psk_path.is_file():
            raise RuntimeError('Select an existing PSK file.')

        try:
            with psk_path.open('rb') as psk_stream:
                if fstat(psk_stream.fileno()).st_size != CompoundFieldLength.PSK_FILE_SIZE:
                    raise RuntimeError('Invalid PSK file.')

                # Detect growth after the size check without reading an unbounded payload.
                psk_file = psk_stream.read(CompoundFieldLength.PSK_FILE_SIZE + 1)
        except OSError as exc:
            raise RuntimeError(f'Unable to read PSK file: {exc}') from exc

        return ReceiverContactPSKImportBackend._load_contact_psk_data(psk_file, password, profile_pub_key)

    @staticmethod
    def _load_contact_psk_data(psk_file        : bytes,
                               password        : str,
                               profile_pub_key : 'OnionPublicKeyProfile',
                               ) -> tuple[HeaderKeyContact, MessageKeyContact]:
        """Decrypt Receiver-side contact PSK bytes."""
        # Reject malformed payloads before parsing attacker-controlled KDF parameters.
        try:
            validate_bytes(psk_file, is_length=CompoundFieldLength.PSK_FILE_SIZE)
        except ValidationError as exc:
            raise RuntimeError('Invalid PSK file.') from exc

        encrypted_psk = ReceiverContactPSKImportBackend._parse_encrypted_contact_psk(psk_file)
        require_psk_memory(encrypted_psk.memory_cost)
        try:
            protection_key = argon2_kdf(Password(password),
                                        encrypted_psk.salt,
                                        encrypted_psk.time_cost,
                                        encrypted_psk.memory_cost,
                                        encrypted_psk.parallelism,
                                        strict=False)
        except argon2.exceptions.Argon2Error as exc:
            raise RuntimeError('Unable to derive the PSK protection key with the supplied Argon2 costs.') from exc

        kek = PSKEncryptionKey(protection_key)
        # Authenticate the encrypted PSK before constructing typed contact keys.
        try:
            psk_root_key = kek.auth_and_decrypt(encrypted_psk.ciphertext).pt_bytes
        except (nacl.exceptions.CryptoError, ValidationError) as exc:
            raise RuntimeError(INVALID_PSK_PASSWORD_OR_FILE) from exc

        try:
            validate_bytes(psk_root_key, is_length=KeyLength.SYMMETRIC_KEY, not_all_zeros=True)
            # This Receiver profile was the recipient selected by Transmitter.
            recipient_public_key = profile_pub_key.public_bytes_raw

            rx_hk_bytes = blake2b(recipient_public_key, psk_root_key,
                                  person=DomainSeparator.HEADER_KEY,  digest_size=KeyLength.SYMMETRIC_KEY)
            rx_mk_bytes = blake2b(recipient_public_key, psk_root_key,
                                  person=DomainSeparator.MESSAGE_KEY, digest_size=KeyLength.SYMMETRIC_KEY)
            return HeaderKeyContact(rx_hk_bytes), MessageKeyContact(rx_mk_bytes)
        except ValidationError as exc:
            raise RuntimeError('Invalid PSK file.') from exc

    @staticmethod
    def _parse_encrypted_contact_psk(psk_file: bytes) -> _EncryptedContactPSK:
        """Parse and bound the resource costs declared by one encrypted PSK file."""
        header_lengths = [KeyLength.PSK_ARGON2_SALT, FieldLength.PSK_ARGON2_TIME_COST,
                          FieldLength.PSK_ARGON2_MEMORY_INDEX, FieldLength.PSK_ARGON2_LANES]
        salt_bytes, time_bytes, memory_bytes, lanes_bytes, psk_ct_bytes = separate_headers(psk_file, header_lengths)

        memory_index = int.from_bytes(memory_bytes)
        if memory_index >= len(PSK_MEMORY_COSTS_BY_INDEX):
            raise RuntimeError('Invalid PSK file.')

        # The caller validated the full payload length, so all fixed-width fields are complete.
        encrypted_psk = _EncryptedContactPSK(
            salt        = PSKArgon2Salt(salt_bytes),
            time_cost   = IntArgon2TimeCost(int.from_bytes(time_bytes)),
            memory_cost = IntArgon2MemoryCost(PSK_MEMORY_COSTS_BY_INDEX[memory_index]),
            parallelism = IntArgon2Parallelism(int.from_bytes(lanes_bytes)),
            ciphertext  = PSKCT(psk_ct_bytes),
        )

        ReceiverContactPSKImportBackend._validate_psk_argon2_costs(encrypted_psk)
        return encrypted_psk

    @staticmethod
    def _validate_psk_argon2_costs(encrypted_psk: _EncryptedContactPSK) -> None:
        """Reject invalid Argon2 cost combinations and excessive Receiver resource costs."""
        valid_time  = Argon2Literals.ARGON2_MIN_TIME_COST <= encrypted_psk.time_cost <= Argon2Literals.ARGON2_PSK_MAX_TIME_COST
        valid_lanes = 1 <= encrypted_psk.parallelism <= Argon2Literals.ARGON2_PSK_MAX_LANES

        if not (valid_time and valid_lanes):
            raise RuntimeError('Invalid PSK file.')
