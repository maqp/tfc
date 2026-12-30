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

from typing import cast, Optional as O

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.backend.transmitter.commands.management.manage_profiles import profile_snapshot_command
from src.backend.transmitter.commands.profile_contact import serialize_pending_profile_contact, serialize_profile_contact_keyset
from src.backend.transmitter.key_exchanges.fingerprint_display import FingerprintDisplay, format_fingerprint
from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.backend.transmitter.key_exchanges.hybrid_key_state import PendingHybridKeyStore, PendingMLKEM1024X448Exchange
from src.backend.transmitter.key_exchanges.key_trust_level import PUB_KEY_AUTH_KEX_STATUSES, PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS, TrustLevel
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.backend.transmitter.sender.public_key_input import PublicKeyInputUpdate
from src.common.crypto.algorithms.x448 import X448
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.hybrid_key_exchange import derive_hybrid_subkeys, HybridPublicKey, user_uses_ml_kem_public_key
from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMCiphertextBytes, MLKEMPrivateKey, MLKEMPublicKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, MessageKeyContact, MLKEMSharedKey
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking
from src.common.queues import TxQueue
from src.common.statics import CryptoVarLength, FieldLength, KexStatus, KexMethod, KexType, KeyDBMgmt, MLKEMKeyMaterialType, PublicKeyEncoding, RxCommand
from src.common.utils.encoding import decode_bound_public_key, encode_bound_public_key
from src.common.utils.strings import split_string
from src.common.utils.validators import remove_onion_address_whitespace, validate_nick, validate_onion_addr
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_onion import OnionService
from src.database.db_pending_keys import PendingKeys
from src.database.db_settings import Settings
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey


class HybridKeyExchangeBackend:
    """Manage MLKEM1024-X448 contact setup on Transmitter."""
    settings               : Settings
    queues                 : TxQueue
    contact_list           : ContactList
    group_list             : GroupList
    pending_keys           : PendingKeys
    onion_service          : OnionService
    _pending_mlkem1024x448 : O[PendingMLKEM1024X448Exchange]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Hybrid Contact Setup and Recovery                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_mlkem1024x448_contact_add(self,
                                        address                : str,
                                        nick                   : str,
                                        kex_type               : str,
                                        queue_receiver_pending : bool    = True,
                                        is_new_key_exchange    : O[bool] = None,
                                        ) -> MLKEM1024X448PublicKeyDisplay:
        """Create or resume a profile-bound MLKEM1024-X448 contact exchange."""
        raise_if_traffic_masking(self.settings)
        if kex_type != KexMethod.MLKEM1024_X448:
            raise NotImplementedError('The GUI currently supports MLKEM1024-X448 contact setup only.')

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

        # Ensure the contact exists in the database before saving private state for it.
        if not self.contact_list.has_onion_pub_key(pub_key_contact):
            self.contact_list.add_contact(pub_key_contact,
                                          contact_nick,
                                          FingerprintUser(bytes(CryptoVarLength.FINGERPRINT)),
                                          FingerprintContact(bytes(CryptoVarLength.FINGERPRINT)),
                                          KexStatus.PUB_KEY_PENDING,
                                          self.settings.log_messages_by_default,
                                          self.settings.accept_files_by_default,
                                          self.settings.show_notifications_by_default)

        contact     = self.contact_list.get_contact_by_pub_key(pub_key_contact)
        pending_key = self.pending_keys.get(address_text)

        cached_contact_key = self._cached_contact_public_key_from_pending(pending_key)
        cached_encoding    = self._cached_contact_public_key_encoding_from_pending(pending_key)
        cached_is_partial  = self._cached_contact_public_key_is_partial_from_pending(pending_key)

        if is_new_key_exchange is None:
            new_key_exchange = True if pending_key is None else pending_key.is_new_key_exchange
        else:
            new_key_exchange = is_new_key_exchange

        # Prefer in-memory state, then persisted state, before generating fresh private keys.
        x448_private_key_user = contact.cached_x448_private_key

        pending_contact_confirmed = False
        if (self._pending_mlkem1024x448 is not None
                and self._pending_mlkem1024x448.pub_key_contact == pub_key_contact
                and self._pending_mlkem1024x448.contact.profile_pub_key == profile_pub_key):
            x448_private_key_user = self._pending_mlkem1024x448.x448_private_key_user
            hybrid_key_store      = self._pending_mlkem1024x448.hybrid_key_store

            pending_contact_confirmed = (self._pending_mlkem1024x448.pending_contact_confirmed
                                         and not queue_receiver_pending)
        else:
            hybrid_key_store = self._cached_pending_hybrid_key_store(pending_key)
            if hybrid_key_store is not None:
                x448_private_key_user = hybrid_key_store.x448_private_key_user

        # Public-key input is only entered after Receiver confirms pending contact delivery.
        pending_contact_confirmed = pending_contact_confirmed or cached_contact_key != ''

        if x448_private_key_user is None:
            x448_private_key_user = X448PrivKey(X448.generate_private_key())
        contact.cached_x448_private_key = x448_private_key_user
        x448_public_key_user = x448_private_key_user.x448_pub_key

        # Generate ML-KEM state only when no retry-safe state is available.
        if hybrid_key_store is None:
            ml_kem_private_key_user = MLKEMPrivateKey.generate()
            hybrid_key_store = PendingHybridKeyStore(x448_private_key_user,
                                                     x448_public_key_user,
                                                     ml_kem_private_key_user,
                                                     ml_kem_private_key_user.public_key,
                                                     user_uses_ml_kem_public_key(self.onion_service.onion_pub_key_user.public_bytes_raw,
                                                                                 pub_key_contact.public_bytes_raw))

        self._store_pending_hybrid_state(contact,
                                         cached_contact_key,
                                         cached_encoding,
                                         hybrid_key_store,
                                         new_key_exchange)
        queue_relay_datagram(
            self.queues,
            DatagramRelayAddContact(pub_key_contact,
                                    self.onion_service.profiles.active_profile_pub_key,
                                    hybrid_key_store.use_user_pubkey_and_contact_ct))

        self._pending_mlkem1024x448 = PendingMLKEM1024X448Exchange(pub_key_contact           = pub_key_contact,
                                                                   nick                      = contact_nick,
                                                                   contact                   = contact,
                                                                   x448_private_key_user     = x448_private_key_user,
                                                                   x448_public_key_user      = x448_public_key_user,
                                                                   is_new_key_exchange       = new_key_exchange,
                                                                   hybrid_key_store          = hybrid_key_store,
                                                                   pending_contact_confirmed = pending_contact_confirmed)

        self._queue_mlkem1024x448_public_key(silent_wait=True)
        if not pending_contact_confirmed:
            self.resend_pending_contact()

        key = self._format_public_key_exchange_key(x448_public_key_user, hybrid_key_store, str(self.onion_service.onion_addr_user), address_text)

        return MLKEM1024X448PublicKeyDisplay(contact_nick                  = contact_nick.value,
                                             user_address                  = str(self.onion_service.onion_addr_user),
                                             contact_address               = address_text,
                                             key                           = key,
                                             contact_public_key            = cached_contact_key,
                                             contact_public_key_encoding   = cached_encoding,
                                             contact_public_key_is_partial = cached_is_partial,
                                             contact_types_key_first       = hybrid_key_store.use_user_pubkey_and_contact_ct)

    def resend_mlkem1024x448_public_key(self) -> None:
        """Resend the local hybrid public-key material to Relay."""
        raise_if_traffic_masking(self.settings)
        self._queue_mlkem1024x448_public_key()

    def queue_partial_tfc_address(self,
                                  partial_address : str,
                                  profile_id_hex  : O[str] = None) -> None:
        """Queue partial contact-account input for Relay-side comparison feedback."""
        raise_if_traffic_masking(self.settings)
        partial_address_text = remove_onion_address_whitespace(partial_address).lower()[:FieldLength.ONION_ADDRESS]
        profile_pub_key      = (self.onion_service.profiles.active_profile_pub_key
                                if profile_id_hex is None else OnionPublicKeyProfile(
                                    Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile_id_hex))))
        queue_relay_datagram(self.queues,
                             DatagramRelayPartialTFCAddress(
                                 profile_pub_key,
                                 partial_address_text.encode()))

    def queue_partial_mlkem1024x448_public_key(self,
                                               partial_public_key : str,
                                               encoding           : bytes = PublicKeyEncoding.BASE32,
                                               *,
                                               store              : bool  = True,
                                               sync               : bool  = False,
                                               ) -> None:
        """Keep the draft in memory and queue its latest input for Relay feedback."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()

        max_length = (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY
                      if encoding == PublicKeyEncoding.BASE32
                      else CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)
        partial_key_text = partial_public_key[:max_length]

        if store:
            if pending.hybrid_key_store is not None:
                self._store_pending_hybrid_state(pending.contact,
                                                 partial_key_text,
                                                 encoding,
                                                 pending.hybrid_key_store,
                                                 pending.is_new_key_exchange,
                                                 persist=False)
            else:
                self.pending_keys.add_partial_public_key(pending.pub_key_contact.onion_address,
                                                         partial_key_text,
                                                         encoding,
                                                         pending.contact.profile_pub_key,
                                                         persist=False)

        snapshot = DatagramRelayPartialMLKEM1024X448PublicKey(
            pending.contact.profile_pub_key,
            pending.contact.onion_pub_key,
            partial_key_text.encode('ascii'),
            encoding)
        self.queues.relay_packet.put(PublicKeyInputUpdate(snapshot, sync or len(partial_key_text) == max_length))

    def save_mlkem1024x448_public_key_input(self) -> None:
        """Persist the current in-memory draft after typing pauses."""
        self.pending_keys.store_keys()

    def clear_mlkem1024x448_public_key_input(self,
                                             encoding: bytes = PublicKeyEncoding.BASE32,
                                             ) -> None:
        """Clear persisted contact-key input and Relay comparison feedback."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()

        if pending.hybrid_key_store is not None:
            self._store_pending_hybrid_state(pending.contact,
                                             '',
                                             encoding,
                                             pending.hybrid_key_store,
                                             pending.is_new_key_exchange)
        else:
            self.pending_keys.add_partial_public_key(pending.pub_key_contact.onion_address,
                                                     '',
                                                     encoding,
                                                     pending.contact.profile_pub_key)

        queue_relay_datagram(self.queues,
                             DatagramRelayClearPublicKeyInput(pending.contact.profile_pub_key,
                                                              pending.contact.onion_pub_key,
                                                              encoding))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Contact Public-Key Acceptance                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def submit_contact_mlkem1024x448_public_key(self,
                                                public_key : str,
                                                encoding   : bytes = PublicKeyEncoding.BASE32,
                                                ) -> FingerprintDisplay:
        """Accept contact key material, derive session keys, and return fingerprints."""
        raise_if_traffic_masking(self.settings)
        pending_key_material = self._require_pending_mlkem1024x448()
        if not pending_key_material.pending_contact_confirmed:
            raise RuntimeError('Confirm pending contact delivery with Receiver first.')

        if public_key == '':
            self._queue_mlkem1024x448_public_key()
            raise RuntimeError('Public key resent.')

        try:
            contact_public_key_bytes = self._decode_contact_public_key(public_key, encoding)
        except ValueError as error:
            raise RuntimeError(
                'Checksum error - Check Relay Program feedback for incorrect letters.') from error

        # Read the public fields and check whether we expect a public key or ciphertext.
        key_parts = HybridPublicKey.from_bytes(contact_public_key_bytes)

        self._validate_contact_ml_kem_role(pending_key_material, key_parts.ml_kem_type)

        x448_public_key_contact = key_parts.x448_public_key

        hybrid_key_store = pending_key_material.hybrid_key_store
        if hybrid_key_store is None:
            raise RuntimeError('MLKEM1024-X448 key exchange has not been started.')

        # Derive both shared keys. ML-KEM processing also saves and queues the response.
        shared_key_ml_kem = self._process_contact_ml_kem_key_material(pending_key_material,
                                                                    key_parts.ml_kem_type,
                                                                    key_parts.ml_kem_value)

        shared_key_x448 = X448.shared_key(private_key = pending_key_material.x448_private_key_user.x448_private_key,
                                          public_key  = x448_public_key_contact.x448_public_key)

        # Encapsulation may have replaced our ML-KEM public key with response ciphertext.
        local_ml_kem_material = hybrid_key_store.ml_kem_key_material_user

        user_public_key = HybridPublicKey(x448_public_key = hybrid_key_store.x448_public_key_user,
                                          ml_kem_type     = MLKEMKeyMaterialType(local_ml_kem_material[:1]),
                                          ml_kem_value    = local_ml_kem_material[1:])

        hybrid_subkeys = derive_hybrid_subkeys(shared_key_x448,
                                              shared_key_ml_kem,
                                              user_public_key.serialize(),
                                              contact_public_key_bytes)

        # Save exchange progress before making the derived keys available for confirmation.
        self._store_pending_hybrid_state(pending_key_material.contact,
                                         public_key,
                                         encoding,
                                         hybrid_key_store,
                                         pending_key_material.is_new_key_exchange)

        pending_key_material.tx_hk = hybrid_subkeys.tx_header_key
        pending_key_material.tx_mk = hybrid_subkeys.tx_message_key
        pending_key_material.rx_hk = hybrid_subkeys.rx_header_key
        pending_key_material.rx_mk = hybrid_subkeys.rx_message_key
        pending_key_material.tx_fp = hybrid_subkeys.tx_fingerprint
        pending_key_material.rx_fp = hybrid_subkeys.rx_fingerprint

        # Require delivery of the newly accepted keys before confirmation.
        pending_key_material.confirmation_code = None

        return FingerprintDisplay(user    = format_fingerprint(hybrid_subkeys.tx_fingerprint),
                                  contact = format_fingerprint(hybrid_subkeys.rx_fingerprint))

    def _process_contact_ml_kem_key_material(self,
                                             pending        : PendingMLKEM1024X448Exchange,
                                             material_type  : MLKEMKeyMaterialType,
                                             material_value : bytes,
                                             ) -> MLKEMSharedKey:
        """Derive the ML-KEM secret and save the response for retries.

        Keep saving and sending the response here so derive_hybrid_subkeys only
        calculates keys and fingerprints.
        If the contact sent a public key, encapsulate a secret and send back the
        ciphertext. If the user submits that key again, reuse the same ciphertext
        and secret. If the contact sent ciphertext, decapsulate it with our
        private key.

        These are the ML-KEM operations specified in FIPS 203 sections 7.2
        and 7.3. TFC adds saving and resending the response:
        https://csrc.nist.gov/pubs/fips/203/final
        """
        hybrid_key_store = pending.hybrid_key_store
        if hybrid_key_store is None:
            raise RuntimeError('MLKEM1024-X448 key exchange has not been started.')

        if material_type == MLKEMKeyMaterialType.PUBLIC_KEY:
            if hybrid_key_store.ml_kem_key_material_user[:1] == MLKEMKeyMaterialType.CIPHERTEXT:
                shared_secret = hybrid_key_store.ml_kem_shared_secret
                if shared_secret is None:
                    raise RuntimeError('Stored response ciphertext is missing its ML-KEM shared secret.')
                self._queue_mlkem1024x448_public_key()
                return shared_secret

            ml_kem_public_key = MLKEMPublicKey.from_public_bytes(material_value)
            shared_secret, ciphertext = ml_kem_public_key.encapsulate()
            hybrid_key_store.set_response_ciphertext(shared_secret, ciphertext)
            self._queue_mlkem1024x448_public_key()
            return shared_secret

        ciphertext    = MLKEMCiphertextBytes(material_value)
        shared_secret = hybrid_key_store.ml_kem_private_key_user.decapsulate(ciphertext)
        hybrid_key_store.set_decapsulated_shared_secret(shared_secret)
        return shared_secret

    def validate_contact_mlkem1024x448_public_key(self,
                                                  public_key : str,
                                                  encoding   : bytes = PublicKeyEncoding.BASE32,
                                                  ) -> None:
        """Validate contact key text without deriving or persisting session keys."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()

        if public_key == '':
            return

        try:
            public_key_bytes = self._decode_contact_public_key(public_key, encoding)
        except ValueError as error:
            raise RuntimeError(
                'Checksum error - Check Relay Program feedback for incorrect letters.') from error

        key_parts = HybridPublicKey.from_bytes(public_key_bytes)
        self._validate_contact_ml_kem_role(pending, key_parts.ml_kem_type)

    def export_contact_fingerprints_to_relay(self, address: str) -> None:
        """Export authenticated contact fingerprints without nickname metadata."""
        raise_if_traffic_masking(self.settings)
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        if contact.kex_status not in PUB_KEY_AUTH_KEX_STATUSES:
            raise RuntimeError('No fingerprints for this contact.')

        queue_relay_datagram(self.queues,
                             DatagramRelayExportFingerprints(contact.tx_fingerprint,
                                                             contact.rx_fingerprint))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Receiver Delivery and Confirmation                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def pending_contact_confirmation_required(self) -> bool:
        """Return whether Receiver must confirm the pending contact before key entry."""
        return not self._require_pending_mlkem1024x448().pending_contact_confirmed

    def resend_pending_contact(self) -> None:
        """Send the profile directory and pending contact with its delivery code."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()
        if pending.pending_contact_confirmed:
            raise RuntimeError('Pending contact delivery has already been confirmed.')
        self._queue_pending_contact_to_receiver(pending.pub_key_contact, pending.nick)

    def confirm_pending_contact(self, code_text: str) -> bool:
        """Confirm Receiver created this pending contact before accepting public keys."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()
        if pending.pending_contact_code is None:
            raise RuntimeError('Pending contact has not been sent to Receiver.')
        if ConfirmationCode.from_hex(code_text) != pending.pending_contact_code:
            return False

        window_uid = WindowUID.for_contact(pending.contact)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.KEY_EX_CONFIRM, window_uid.raw_bytes))
        pending.pending_contact_confirmed = True
        return True

    def queue_mlkem1024x448_contact_data(self, trust_level: TrustLevel) -> str:
        """Queue derived contact data and return Receiver's expected confirmation code."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()
        if not pending.pending_contact_confirmed:
            raise RuntimeError('Confirm pending contact delivery with Receiver first.')
        if any(value is None for value in (pending.tx_hk, pending.tx_mk, pending.rx_hk, pending.rx_mk,
                                           pending.tx_fp, pending.rx_fp)):
            raise RuntimeError('Contact public key has not been accepted.')
        if trust_level not in PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS:
            raise RuntimeError(f'Trust level {int(trust_level)} is not valid for MLKEM1024-X448 key exchange.')

        pending.kex_status = PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS[trust_level]
        code = self._queue_pending_mlkem1024x448_contact_data()

        return code.hr_code

    def resend_mlkem1024x448_contact_data(self) -> None:
        """Resend derived contact data to Receiver without changing trust state."""
        raise_if_traffic_masking(self.settings)
        self._queue_pending_mlkem1024x448_contact_data()

    def complete_mlkem1024x448_contact_add(self, purp_code_hex: str) -> bool:
        """Commit derived keys only when the delivered confirmation code matches."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()
        if pending.confirmation_code is None:
            raise RuntimeError('Contact data has not been sent to Receiver.')
        purp_code = ConfirmationCode.from_hex(purp_code_hex)
        if purp_code != pending.confirmation_code:
            return False

        tx_hk = pending.tx_hk
        tx_mk = pending.tx_mk
        rx_hk = pending.rx_hk
        rx_mk = pending.rx_mk
        tx_fp = pending.tx_fp
        rx_fp = pending.rx_fp

        if ( tx_hk is None
          or tx_mk is None
          or rx_hk is None
          or rx_mk is None
          or tx_fp is None
          or rx_fp is None):
            raise RuntimeError('Contact public key has not been accepted.')

        profile_pub_key = cast(O[OnionPublicKeyProfile], pending.contact.profile_pub_key)
        if profile_pub_key is None:
            raise RuntimeError('Pending contact has no profile ownership.')

        pending.contact.cached_x448_private_key = None
        pending.contact.tx_fingerprint          = tx_fp
        pending.contact.rx_fingerprint          = rx_fp
        pending.contact.kex_status              = pending.kex_status
        pending.contact.kex_type                = KexType.HYBRID
        self.contact_list.store_contacts()

        # Receiver keys are randomized placeholders because Transmitter stores only its outgoing direction.
        self.queues.key_store_mgmt.put((KeyDBMgmt.INSERT_ROW,
                                        pending.pub_key_contact,
                                        tx_hk,
                                        tx_mk,
                                        HeaderKeyContact(),
                                        MessageKeyContact(),
                                        profile_pub_key))

        self.pending_keys.remove(pending.pub_key_contact.onion_address, profile_pub_key)
        queue_relay_datagram(self.queues, DatagramRelayDeletePublicKey(pending.pub_key_contact, profile_pub_key=profile_pub_key))

        window_uid = WindowUID.for_contact(pending.contact)
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.KEY_EX_CONFIRM, window_uid.raw_bytes))
        self._pending_mlkem1024x448 = None

        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                   Key Material Delivery and Persistence                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _queue_mlkem1024x448_public_key(self, *, silent_wait: bool = False) -> None:
        """Queue role-correct local public-key material to Relay."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()
        if pending.hybrid_key_store is None:
            raise RuntimeError('MLKEM1024-X448 key exchange has not been started.')

        material_type = MLKEMKeyMaterialType(pending.hybrid_key_store.ml_kem_key_material_user[:1])
        if (not pending.hybrid_key_store.use_user_pubkey_and_contact_ct
                and material_type == MLKEMKeyMaterialType.PUBLIC_KEY):
            if not pending.is_new_key_exchange:
                queue_relay_datagram(
                    self.queues,
                    DatagramHybridPublicKey(pending.pub_key_contact,
                                            pending.hybrid_key_store.x448_public_key_user,
                                            pending.hybrid_key_store.ml_kem_key_material_user,
                                            pending.is_new_key_exchange,
                                            profile_pub_key=pending.contact.profile_pub_key))
                return
            if silent_wait:
                return
            raise RuntimeError('Wait for contact request public key before sending response public key.')

        queue_relay_datagram(
            self.queues,
            DatagramHybridPublicKey(pending.pub_key_contact,
                                    pending.hybrid_key_store.x448_public_key_user,
                                    pending.hybrid_key_store.ml_kem_key_material_user,
                                    pending.is_new_key_exchange,
                                    profile_pub_key=pending.contact.profile_pub_key))

    def _queue_pending_contact_to_receiver(self,
                                           pub_key_contact : OnionPublicKeyContact,
                                           nick            : Nick,
                                           ) -> None:
        """Queue a profile-bound pending contact to Receiver."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()
        code    = pending.pending_contact_code
        if code is None:
            code = ConfirmationCode.generate()
            pending.pending_contact_code = code

        profile_pub_key   = pending.contact.profile_pub_key
        serialized_fields = serialize_pending_profile_contact(
            profile_pub_key, pub_key_contact, nick)
        # Repeat the directory so a lost profile command can be recovered at this step.
        queue_command(self.settings, self.queues, profile_snapshot_command(self.onion_service.profiles))
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.ADD_PENDING_CONTACT,
                                        serialized_fields + code.raw_bytes))

    def _queue_pending_mlkem1024x448_contact_data(self) -> ConfirmationCode:
        """Queue accepted keys with the same confirmation code on every retry."""
        raise_if_traffic_masking(self.settings)
        pending = self._require_pending_mlkem1024x448()

        tx_hk = pending.tx_hk
        tx_mk = pending.tx_mk
        rx_hk = pending.rx_hk
        rx_mk = pending.rx_mk

        if tx_hk is None or tx_mk is None or rx_hk is None or rx_mk is None:
            raise RuntimeError('Contact public key has not been accepted.')

        profile_pub_key = cast(O[OnionPublicKeyProfile], pending.contact.profile_pub_key)
        if profile_pub_key is None:
            raise RuntimeError('Pending contact has no profile ownership.')

        serialized_fields = serialize_profile_contact_keyset(profile_pub_key,
                                                             pending.pub_key_contact,
                                                             tx_hk, tx_mk, rx_hk, rx_mk, pending.nick)

        code = pending.confirmation_code
        if code is None:
            code = ConfirmationCode.generate()
        queue_command(self.settings,
                      self.queues,
                      SerializedCommand(RxCommand.KEY_EX_ECDHE, serialized_fields + code.raw_bytes))
        pending.confirmation_code = code
        return code

    def _store_pending_hybrid_state(self,
                                    contact             : Contact,
                                    public_key_text     : str,
                                    encoding            : bytes,
                                    hybrid_key_store    : PendingHybridKeyStore,
                                    is_new_key_exchange : bool,
                                    *,
                                    persist             : bool = True,
                                    ) -> None:
        """Persist private hybrid material under its contact's captured profile."""
        ml_kem_shared_secret = hybrid_key_store.ml_kem_shared_secret
        shared_secret        = b'' if ml_kem_shared_secret is None else ml_kem_shared_secret.raw_bytes

        self.pending_keys.add_local_hybrid_key_state(
            contact.onion_address,
            public_key_text,
            encoding,
            hybrid_key_store.x448_private_key_user.x448_private_key.private_bytes_raw(),
            hybrid_key_store.ml_kem_private_key_user.private_bytes,
            hybrid_key_store.ml_kem_key_material_user,
            hybrid_key_store.use_user_pubkey_and_contact_ct,
            shared_secret,
            is_new_key_exchange,
            profile_pub_key = contact.profile_pub_key,
            persist         = persist)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Contact Material Validation and KEM Role                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _require_pending_mlkem1024x448(self) -> PendingMLKEM1024X448Exchange:
        """Return active hybrid state or reject an out-of-sequence operation."""
        if self._pending_mlkem1024x448 is None:
            raise RuntimeError('MLKEM1024-X448 key exchange has not been started.')
        profile_pub_key = cast(O[OnionPublicKeyProfile], self._pending_mlkem1024x448.contact.profile_pub_key)
        if profile_pub_key is not None and profile_pub_key != self.onion_service.profiles.active_profile_pub_key:
            raise RuntimeError('Select the profile that owns this key exchange before continuing.')
        return self._pending_mlkem1024x448

    def validate_mlkem1024x448_exchange(self,
                                       contact_address : str,
                                       user_address    : str,
                                       ) -> None:
        """Reject a key-entry view that no longer owns the active exchange."""
        pending = self._require_pending_mlkem1024x448()
        if (pending.pub_key_contact.onion_address != contact_address
                or pending.contact.profile_pub_key.onion_address != user_address):
            raise RuntimeError('This key-entry view no longer belongs to the active key exchange.')

    def _decode_contact_public_key(self, public_key: str, encoding: bytes) -> bytes:
        """Decode the contact's key and check that it is for these two addresses.

        Input validation and key exchange both call this function so they use
        the same address and checksum checks.
        """
        pending         = self._require_pending_mlkem1024x448()
        profile_pub_key = cast(O[OnionPublicKeyProfile], pending.contact.profile_pub_key)

        if profile_pub_key is None:
            raise ValueError('Pending contact has no profile ownership.')

        return decode_bound_public_key(public_key,
                                       encoding,
                                       pending.pub_key_contact.onion_address,
                                       profile_pub_key.onion_address)

    @staticmethod
    def _validate_contact_ml_kem_role(pending       : PendingMLKEM1024X448Exchange,
                                      material_type : MLKEMKeyMaterialType,
                                      ) -> None:
        """Check whether the contact should send a public key or ciphertext.

        Input validation and key exchange both use this check to reject the
        wrong type before encapsulation or decapsulation. TFC defines the type
        byte and decides who sends the public key; these are not ML-KEM rules.
        """
        hybrid_key_store = pending.hybrid_key_store
        if hybrid_key_store is None:
            raise RuntimeError('MLKEM1024-X448 key exchange has not been started.')

        expected_type = (MLKEMKeyMaterialType.CIPHERTEXT
                         if hybrid_key_store.use_user_pubkey_and_contact_ct
                         else MLKEMKeyMaterialType.PUBLIC_KEY)
        if material_type == expected_type:
            return
        if expected_type == MLKEMKeyMaterialType.CIPHERTEXT:
            raise RuntimeError('Wait for contact response public key before typing this key.')
        raise RuntimeError('Use the contact request public key, not the response public key.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    Interrupted Exchange Reconstruction                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _cached_pending_hybrid_key_store(pending_key: O[PendingKey]) -> O[PendingHybridKeyStore]:
        """Reconstruct validated private hybrid state from a pending database row."""
        if pending_key is None or pending_key.record_state is not PendingKeyState.LOCAL_EXCHANGE:
            return None

        x448_private_key     = X448PrivKey.from_private_bytes(pending_key.x448_private_key)
        x448_public_key      = x448_private_key.x448_pub_key
        ml_kem_private_key   = MLKEMPrivateKey.from_private_bytes(pending_key.ml_kem_private_key)
        ml_kem_public_key    = ml_kem_private_key.public_key
        ml_kem_shared_secret = (None if pending_key.ml_kem_shared_secret == b''
                                else MLKEMSharedKey(pending_key.ml_kem_shared_secret))

        if pending_key.local_ml_kem_key_material[:1] == MLKEMKeyMaterialType.PUBLIC_KEY:
            MLKEMPublicKey.from_public_bytes(pending_key.local_ml_kem_key_material[1:])
            if pending_key.local_ml_kem_key_material[1:] != ml_kem_public_key.public_bytes:
                raise RuntimeError('Stored pending ML-KEM public key does not match the stored private key.')

        return PendingHybridKeyStore(x448_private_key,
                                     x448_public_key,
                                     ml_kem_private_key,
                                     ml_kem_public_key,
                                     pending_key.use_user_pubkey_and_contact_ct,
                                     pending_key.local_ml_kem_key_material,
                                     ml_kem_shared_secret)

    @staticmethod
    def _cached_contact_public_key_from_pending(pending_key: O[PendingKey]) -> str:
        """Read reusable contact public-key text from one pending database row."""
        if pending_key is None:
            return ''
        if pending_key.record_state is PendingKeyState.LOCAL_EXCHANGE:
            return pending_key.public_key_input
        return ''

    @staticmethod
    def _cached_contact_public_key_encoding_from_pending(pending_key: O[PendingKey]) -> bytes:
        """Use the saved manual-key encoding if present, or the default."""
        if pending_key is None or pending_key.record_state is not PendingKeyState.LOCAL_EXCHANGE:
            return PublicKeyEncoding.BASE32
        return pending_key.encoding

    @staticmethod
    def _cached_contact_public_key_is_partial_from_pending(pending_key: O[PendingKey]) -> bool:
        """Return whether a pending row contains resumable manual hybrid input."""
        return pending_key is not None and pending_key.record_state is PendingKeyState.LOCAL_EXCHANGE

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Manual Public-Key Formatting                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _format_public_key_exchange_key(self,
                                        x448_public_key       : X448PubKey,
                                        hybrid_key_store      : O[PendingHybridKeyStore],
                                        key_owner_address     : str,
                                        key_recipient_address : str,
                                        ) -> str:
        """Encode local public-key material with both endpoint address identities."""
        if hybrid_key_store is None:
            public_key_bytes = x448_public_key.x448_public_key.public_bytes_raw()
        else:
            ml_kem_material = hybrid_key_store.ml_kem_key_material_user
            public_key      = HybridPublicKey(x448_public_key = x448_public_key,
                                              ml_kem_type     = MLKEMKeyMaterialType(ml_kem_material[:1]),
                                              ml_kem_value    = ml_kem_material[1:])

            public_key_bytes = public_key.serialize()

        b58key = encode_bound_public_key(public_key_bytes,
                                         PublicKeyEncoding.BASE58,
                                         key_owner_address,
                                         key_recipient_address)
        if self.settings.local_testing_mode or self.settings.qubes:
            return b58key
        return ' '.join(split_string(b58key, item_len=7))
