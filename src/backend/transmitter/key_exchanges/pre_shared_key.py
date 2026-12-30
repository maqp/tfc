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

from dataclasses import dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Callable, Optional as O, TYPE_CHECKING

import argon2

from src.backend.transmitter.commands.management.contact_backend import resolve_contact_selector
from src.backend.transmitter.commands.profile_contact import serialize_profile_contact_identity, serialize_profile_contact_keyset
from src.backend.transmitter.key_exchanges.hybrid_key_state import PendingMLKEM1024X448Exchange
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.crypto.algorithms.argon2 import argon2_kdf, require_psk_memory
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.algorithms.csprng import csprng
from src.common.crypto.argon2_salt import PSKArgon2Salt
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser, PSKEncryptionKey
from src.common.crypto.password import Password
from src.common.crypto.psk_printable import encode_printable_psk
from src.common.crypto.pt_ct import PSKPT
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, ValidationError
from src.common.queues import TxQueue
from src.common.statics import (Argon2Literals, DomainSeparator, FieldLength, KexMethod, KexStatus, KexType,
                                KeyDBMgmt, KeyLength, PSK_MEMORY_COSTS_BY_INDEX, RxCommand,)
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.common.utils.validators import remove_onion_address_whitespace, validate_nick, validate_onion_addr
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_onion import OnionService
from src.database.db_pending_keys import PendingKeys
from src.database.db_settings import Settings
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact

if TYPE_CHECKING:
    from src.database.db_keys import KeyStore


@dataclass(frozen=True, slots=True)
class PSKContactAddDisplay:
    """Trusted PSK export values presented by the Transmitter GUI."""
    contact_nick    : str
    user_address    : str
    contact_address : str
    file_path       : str
    printable_psk   : str = ''


@dataclass(frozen=True, slots=True)
class PSKExportDirectoryStatus:
    """Write-access result for a user-selected PSK export directory."""
    writable : bool
    error    : str = ''


@dataclass(slots=True)
class PendingPSKExchange:
    """Generated PSK material awaiting export and Receiver confirmation."""
    pub_key_contact   : OnionPublicKeyContact
    nick              : Nick
    tx_hk             : HeaderKeyUser
    tx_mk             : MessageKeyUser
    rx_hk             : HeaderKeyContact
    rx_mk             : MessageKeyContact
    file_path         : str
    profile_pub_key   : OnionPublicKeyProfile
    activated         : bool             = False
    confirmation_code : ConfirmationCode = field(default_factory=ConfirmationCode.generate)

    @property
    def kex_type(self) -> KexType:
        """Return the selected PSK medium from the completed export target."""
        return KexType.PSK_THUMB_DRIVE if self.file_path else KexType.PSK_PRINTOUT


class PreSharedKeyBackend:
    """Manage PSK creation, export, and confirmation on Transmitter."""
    settings      : Settings
    queues        : TxQueue
    contact_list  : ContactList
    group_list    : GroupList
    pending_keys  : PendingKeys
    onion_service : OnionService

    synchronized_key_store: Callable[[], 'KeyStore']

    _pending_mlkem1024x448     : O[PendingMLKEM1024X448Exchange]
    _pending_psk               : O[PendingPSKExchange]
    _receiver_psk_import_codes : dict[WindowUID, tuple[bytes, ConfirmationCode]]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        PSK Generation and Export                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def generate_psk_password() -> Password:
        """Generate a strong passphrase for password-protected PSK export."""
        return Password.generate()

    @staticmethod
    def check_psk_export_directory(directory_path: str) -> PSKExportDirectoryStatus:
        """Check that a PSK destination can create, write, and remove a file."""
        directory = Path(directory_path)
        if not directory.is_dir():
            return PSKExportDirectoryStatus(False, 'Selected destination is not a directory.')

        test_path: O[Path] = None
        try:
            with NamedTemporaryFile(prefix='.tfc-write-test-', dir=directory, delete=False) as test_file:
                test_path = Path(test_file.name)
                test_file.write(b'\0')
                test_file.flush()
        except OSError:
            if test_path is not None:
                try:
                    test_path.unlink()
                except OSError:
                    pass
            return PSKExportDirectoryStatus(False, 'Selected destination is not writable.')

        if test_path is None:
            return PSKExportDirectoryStatus(False, 'Selected destination is not writable.')

        try:
            test_path.unlink()
        except OSError:
            return PSKExportDirectoryStatus(False, 'Selected destination is not writable.')

        return PSKExportDirectoryStatus(True)

    def _begin_psk_contact_add(self,
                               address   : str,
                               nick      : str,
                               password  : str,
                               directory : O[str],
                               ) -> PSKContactAddDisplay:
        """Generate password-protected PSK material for deliberate manual delivery.

        A pre-shared key gives the two endpoints secret key material that did not
        traverse the network. Its security does not depend on a public-key
        hardness assumption, so a confidential transfer also provides protection
        against store-now-decrypt-later attacks by quantum computers. TFC now has
        MLKEM1024-X448 for post-quantum network key exchange; PSK therefore serves
        as an independent trust path and defense in depth when the users can
        transfer removable media in person. It is less convenient and requires
        careful physical handling. The password alone is not the shared key and
        cannot replace delivery of the encrypted PSK payload.

        TFC generates a fresh PSK root key and derives the outgoing header and
        message keys from it. An Argon2id key derived from the supplied password
        and a fresh 16-byte salt protects the root key. The salt and Argon2
        parameters let the contact derive the same protection key during import.

        A removable drive used for file delivery should be a never-before-used
        device from sealed packaging. Reusing media can expose Source Computer to
        malware already present on the device; such malware could copy secrets or
        attempt to exfiltrate them over the serial interface. Printable export is
        intended for an equivalently controlled physical transfer path.

        Generation and export do not replace an existing contact keyset. The GUI
        activates the pending exchange only after successful export, and TFC does
        not persist the new contact keys until Receiver confirms that it accepted
        the same profile-bound contact identity.
        """
        raise_if_traffic_masking(self.settings)

        address_text = remove_onion_address_whitespace(address)
        validate_onion_addr(address_text, self.onion_service.onion_addr_user)

        pub_key_contact = OnionPublicKeyContact.from_onion_address(address_text)
        profile_pub_key = self.onion_service.profiles.active_profile_pub_key

        if (not self.contact_list.has_onion_pub_key(pub_key_contact, profile_pub_key)
                and len(self.contact_list.get_contacts_for_profile(profile_pub_key))
                >= self.settings.max_number_of_contacts):
            raise RuntimeError(f'TFC settings only allow {self.settings.max_number_of_contacts} addresses.')

        contact_nick_str = nick.strip() or address_text[:FieldLength.ONION_ADDRESS_TRUNC]
        validate_nick(contact_nick_str,
                      self.contact_list,
                      self.group_list,
                      pub_key_contact,
                      self.onion_service.profiles.active_profile_pub_key)
        contact_nick = Nick(contact_nick_str)

        store_dir = Path(directory) if directory is not None else None
        if store_dir is not None and not store_dir.is_dir():
            raise RuntimeError('Select a writable directory for the PSK file.')

        time_cost   = self.settings.psk_time_cost
        memory_cost = self.settings.psk_memory_cost
        parallelism = self.settings.psk_parallelism
        if memory_cost < Argon2Literals.ARGON2_MIN_MEMORY_COST * parallelism:
            raise RuntimeError('PSK memory cost must be at least 8 KiB per lane. '
                               'Increase memory cost or reduce parallelism in Settings.')

        require_psk_memory(memory_cost)
        salt = PSKArgon2Salt()
        try:
            protection_key = argon2_kdf(Password(password), salt, time_cost, memory_cost, parallelism, strict=False)
        except argon2.exceptions.Argon2Error as error:
            raise RuntimeError('Unable to derive the PSK protection key with the configured Argon2 costs.') from error

        psk_root_key         = csprng(KeyLength.SYMMETRIC_KEY)
        recipient_public_key = pub_key_contact.public_bytes_raw

        tx_hk_bytes = blake2b(recipient_public_key, psk_root_key, person=DomainSeparator.HEADER_KEY,  digest_size=KeyLength.SYMMETRIC_KEY)
        tx_mk_bytes = blake2b(recipient_public_key, psk_root_key, person=DomainSeparator.MESSAGE_KEY, digest_size=KeyLength.SYMMETRIC_KEY)

        tx_hk = HeaderKeyUser(tx_hk_bytes)
        tx_mk = MessageKeyUser(tx_mk_bytes)
        rx_hk = HeaderKeyContact.generate_zero_key()
        rx_mk = MessageKeyContact.generate_zero_key()

        kek                = PSKEncryptionKey(protection_key)
        encrypted_root_key = kek.encrypt_and_sign(PSKPT(psk_root_key))
        psk_file_data      = self._serialize_psk_file(salt, time_cost, memory_cost, parallelism, encrypted_root_key.ct_bytes)

        file_path = ''
        if store_dir is not None:
            file_path = self._store_psk_file(store_dir, psk_file_data, pub_key_contact)

        # Retain the outgoing keys and receive placeholders until Receiver confirms delivery.
        self._pending_psk = PendingPSKExchange(
            pub_key_contact = pub_key_contact,
            nick            = contact_nick,
            tx_hk           = tx_hk,
            tx_mk           = tx_mk,
            rx_hk           = rx_hk,
            rx_mk           = rx_mk,
            file_path       = file_path,
            profile_pub_key = self.onion_service.profiles.active_profile_pub_key)

        return PSKContactAddDisplay(
            contact_nick    = contact_nick.value,
            user_address    = str(self.onion_service.onion_addr_user),
            contact_address = address_text,
            file_path       = file_path,
            printable_psk   = encode_printable_psk(psk_file_data))

    def _store_psk_file(self,
                        store_dir       : Path,
                        psk_file_data   : bytes,
                        pub_key_contact : OnionPublicKeyContact,
                        ) -> str:
        """Create a new PSK export exclusively and sync it to the selected medium."""
        file_name = f'{self.onion_service.short_addr_user}.psk - Give to {pub_key_contact.short_address}'
        file_path = store_dir / file_name

        try:
            # Exclusive creation refuses existing files and final-name symlinks atomically.
            with open(file_path, 'xb') as psk_file:
                psk_file.write(psk_file_data)
                psk_file.flush()
                os.fsync(psk_file.fileno())
        except FileExistsError as error:
            raise RuntimeError('Error: PSK file already exists. '
                               'Select another directory or remove the existing file.') from error
        except PermissionError as error:
            raise RuntimeError('Error: Did not have permission to write to the directory.') from error

        return str(file_path)

    @staticmethod
    def _serialize_psk_file(salt         : PSKArgon2Salt,
                            time_cost    : IntArgon2TimeCost,
                            memory_cost  : IntArgon2MemoryCost,
                            parallelism  : IntArgon2Parallelism,
                            psk_ct_bytes : bytes,
                            ) -> bytes:
        """Serialize the salt, KDF parameters and encrypted PSK root key."""
        try:
            memory_index = PSK_MEMORY_COSTS_BY_INDEX.index(memory_cost)
        except ValueError as exc:
            raise ValueError('PSK Argon2 memory cost is not a supported preset.') from exc
        if not 1 <= parallelism <= Argon2Literals.ARGON2_PSK_MAX_LANES:
            raise ValueError('PSK Argon2 lane count is out of range.')

        time_bytes   = time_cost.to_bytes(FieldLength.PSK_ARGON2_TIME_COST)
        memory_bytes = memory_index.to_bytes(FieldLength.PSK_ARGON2_MEMORY_INDEX)
        lanes_bytes  = parallelism.to_bytes(FieldLength.PSK_ARGON2_LANES)
        return salt.salt_bytes + time_bytes + memory_bytes + lanes_bytes + psk_ct_bytes

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     PSK Activation and Confirmation                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def activate_pending_psk_contact_add(self) -> None:
        """Activate exported material and deliver its profile-bound keyset to Receiver."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_psk()
        if pending.activated:
            return

        try:
            existing = self.contact_list.get_contact_by_pub_key(pending.pub_key_contact, pending.profile_pub_key)
        except KeyError:
            existing = None

        # Reset Receiver first when replacing an already imported PSK keyset.
        if (existing is not None
                and existing.uses_psk()
                and existing.kex_status != KexStatus.PSK_NO_RX_PSK):
            queue_command(self.settings, self.queues,
                SerializedCommand(RxCommand.KEY_EX_PSK_RESET,
                                  serialize_profile_contact_identity(existing.profile_pub_key, existing.onion_pub_key)))

        # Remove possible pending public key exchange.
        self.pending_keys.remove(pending.pub_key_contact.onion_address, pending.profile_pub_key)
        pending_hybrid = self._pending_mlkem1024x448
        if pending_hybrid is not None and pending_hybrid.pub_key_contact == pending.pub_key_contact:
            self._pending_mlkem1024x448 = None

        queue_relay_datagram(self.queues, DatagramRelayAddContact(pending.pub_key_contact, pending.profile_pub_key))
        self._queue_pending_psk_contact_data()
        pending.activated = True

    def cancel_pending_psk_contact_add(self, address: str) -> None:
        """Discard unactivated PSK material for the matching contact address."""
        pending = self._pending_psk
        if pending is None or pending.activated:
            return
        try:
            address_text = remove_onion_address_whitespace(address)
        except ValidationError:
            return

        if address_text == pending.pub_key_contact.onion_address:
            self._pending_psk = None

    def resend_psk_contact_data(self) -> None:
        """Resend activated PSK contact data without regenerating key material."""
        raise_if_traffic_masking(self.settings)
        if not self._require_pending_psk().activated:
            raise RuntimeError('Export the PSK key material before sending contact data.')
        self._queue_pending_psk_contact_data()

    def complete_psk_contact_add(self, purp_code_hex: str) -> bool:
        """Persist PSK contact state only after Receiver confirms delivery."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_psk()
        if not pending.activated:
            raise RuntimeError('Export the PSK key material before completing the key exchange.')
        purp_code = ConfirmationCode.from_hex(purp_code_hex)
        if purp_code != pending.confirmation_code:
            return False

        self.contact_list.add_contact(pending.pub_key_contact,
                                      pending.nick,
                                      FingerprintUser.generate_zero_fp(),
                                      FingerprintContact.generate_zero_fp(),
                                      KexStatus.PSK_NO_RX_PSK,
                                      self.settings.log_messages_by_default,
                                      self.settings.accept_files_by_default,
                                      self.settings.show_notifications_by_default,
                                      pending.profile_pub_key,
                                      pending.kex_type)

        self.queues.key_store_mgmt.put((KeyDBMgmt.INSERT_ROW,
                                        pending.pub_key_contact,
                                        pending.tx_hk,
                                        pending.tx_mk,
                                        pending.rx_hk,
                                        pending.rx_mk,
                                        pending.profile_pub_key))
        window_uid = WindowUID.for_profile_contact(pending.profile_pub_key, pending.pub_key_contact)
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.KEY_EX_CONFIRM, window_uid.raw_bytes))
        self._pending_psk = None

        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    PSK Import Command and Confirmation                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def queue_receiver_psk_import(self, address: str) -> str:
        """Send Receiver a profile-bound request to begin its local PSK import."""
        raise_if_traffic_masking(self.settings)
        contact = resolve_contact_selector(self.contact_list, address,
                                           self.onion_service.profiles.active_profile_pub_key)
        if not contact.uses_psk():
            raise RuntimeError(f'Error: The current key was exchanged with {KexMethod.MLKEM1024_X448}.')

        key_store = self.synchronized_key_store()
        if not key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key):
            raise RuntimeError('Waiting for PSK key installation. Retry the import command.')
        identifier = key_store.get_psk_identifier(contact.onion_pub_key, contact.profile_pub_key)
        window_uid = WindowUID.for_contact(contact)
        pending    = self._receiver_psk_import_codes.get(window_uid)
        if pending is not None and pending[0] == identifier:
            c_code = pending[1]
        else:
            c_code = ConfirmationCode.generate()

        payload = (serialize_profile_contact_identity(contact.profile_pub_key, contact.onion_pub_key)
                   + identifier
                   + c_code.raw_bytes)

        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.KEY_EX_PSK_RX, payload))
        self._receiver_psk_import_codes[window_uid] = (identifier, c_code)
        return f'PSK import command sent to Receiver for {contact.nick.value}.'

    def confirm_receiver_psk_import(self, address: str, purp_code_hex: str) -> O[Contact]:
        """Record the confirmation code displayed by Receiver after its local import.

        Receiver displays the latest request's code only after import and only
        for the matching outgoing root key. Retries retain the pending code
        and can recover confirmation after Receiver restarts.
        """
        raise_if_traffic_masking(self.settings)
        contact = resolve_contact_selector(self.contact_list, address,
                                           self.onion_service.profiles.active_profile_pub_key)
        if not contact.uses_psk():
            raise RuntimeError(f'Error: The current key was exchanged with {KexMethod.MLKEM1024_X448}.')
        if (self._pending_psk is not None and self._pending_psk.activated
                and self._pending_psk.pub_key_contact == contact.onion_pub_key
                and self._pending_psk.profile_pub_key == contact.profile_pub_key):
            return None

        window_uid = WindowUID.for_contact(contact)
        pending    = self._receiver_psk_import_codes.get(window_uid)
        if pending is None:
            return None

        identifier, c_code = pending
        purp_code          = ConfirmationCode.from_hex(purp_code_hex)
        if purp_code != c_code:
            return None

        key_store = self.synchronized_key_store()
        if (not key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key)
                or key_store.get_psk_identifier(contact.onion_pub_key, contact.profile_pub_key) != identifier):
            return None

        contact.kex_status = KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM
        self.contact_list.store_contacts()

        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.KEY_EX_CONFIRM, window_uid.raw_bytes))
        del self._receiver_psk_import_codes[window_uid]

        return contact

    def _queue_pending_psk_contact_data(self) -> None:
        """Queue the outgoing PSK keys and receive placeholders under the local key."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_psk()
        serialized_fields = serialize_profile_contact_keyset(
            pending.profile_pub_key,
            pending.pub_key_contact,
            pending.tx_hk,
            pending.tx_mk,
            pending.rx_hk,
            pending.rx_mk,
            pending.nick,
            kex_type=pending.kex_type)

        queue_command(self.settings, self.queues,
                      SerializedCommand(RxCommand.KEY_EX_PSK_TX, serialized_fields + pending.confirmation_code.raw_bytes))

    def _require_pending_psk(self) -> PendingPSKExchange:
        """Return active PSK state or reject an out-of-sequence operation."""
        if self._pending_psk is None:
            raise RuntimeError('PSK key exchange has not been started.')
        return self._pending_psk
