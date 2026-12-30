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

from typing import Callable, Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.commands.management.contact_backend import resolve_contact_selector
from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.backend.transmitter.key_exchanges.hybrid_key_state import PendingMLKEM1024X448Exchange
from src.backend.transmitter.key_exchanges.key_trust_level import (
    PSK_TRUST_LEVEL_TO_KEX_STATUS,
    PUB_KEY_AUTH_KEX_STATUSES,
    PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
    TrustLevel,
)
from src.backend.transmitter.key_exchanges.pre_shared_key import PendingPSKExchange
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.entities.contact import Contact
from src.common.exceptions import raise_if_traffic_masking
from src.common.queues import TxQueue
from src.common.statics import CryptoVarLength, KexStatus, KexMethod, KeyDBMgmt
from src.database.db_contacts import ContactList
from src.database.db_pending_keys import PendingKeys
from src.database.db_settings import Settings

if TYPE_CHECKING:
    from src.database.db_onion import OnionService


class ContactSelectionWindow(Protocol):
    """Selected-contact state synchronized after a key-state transition."""

    contact: O[Contact]


BeginHybridExchange = Callable[..., MLKEM1024X448PublicKeyDisplay]


class ContactKeyManagementBackend:
    """Own replacement exchanges and authentication state for existing contacts."""
    settings      : Settings
    queues        : TxQueue
    contact_list  : ContactList
    pending_keys  : PendingKeys
    window        : ContactSelectionWindow
    onion_service : 'OnionService'

    _pending_mlkem1024x448 : O[PendingMLKEM1024X448Exchange]
    _pending_psk           : O[PendingPSKExchange]

    begin_mlkem1024x448_contact_add: BeginHybridExchange

    def start_new_mlkem1024x448_key_exchange(self,
                                             address: str,
                                             ) -> MLKEM1024X448PublicKeyDisplay:
        """Discard an established keyset and begin a replacement hybrid exchange."""
        raise_if_traffic_masking(self.settings)
        contact = resolve_contact_selector(self.contact_list,
                                           address,
                                           self.onion_service.profiles.active_profile_pub_key)


        contact.cached_x448_private_key = None
        contact.tx_fingerprint          = FingerprintUser(bytes(CryptoVarLength.FINGERPRINT))
        contact.rx_fingerprint          = FingerprintContact(bytes(CryptoVarLength.FINGERPRINT))

        contact.kex_status = KexStatus.PUB_KEY_PENDING
        self.contact_list.store_contacts()
        self.pending_keys.remove(contact.onion_address, contact.profile_pub_key)

        self.queues.key_store_mgmt.put((KeyDBMgmt.DELETE_ROW,
                                        contact.onion_pub_key,
                                        contact.profile_pub_key))

        pub_key_contact = contact.onion_pub_key

        if self._pending_mlkem1024x448 is not None and self._pending_mlkem1024x448.pub_key_contact == pub_key_contact: self._pending_mlkem1024x448 = None
        if self._pending_psk           is not None and self._pending_psk.pub_key_contact           == pub_key_contact: self._pending_psk           = None
        if self.window.contact         is not None and self.window.contact.onion_pub_key           == pub_key_contact: self.window.contact         = contact

        return self.begin_mlkem1024x448_contact_add(
            contact.onion_address,
            contact.nick.value,
            KexMethod.MLKEM1024_X448,
            is_new_key_exchange=False)

    def start_new_psk_key_exchange(self, address: str) -> ContactDisplay:
        """Validate a replacement PSK flow without changing the established keyset."""
        raise_if_traffic_masking(self.settings)
        contact = resolve_contact_selector(self.contact_list, address,
                                           self.onion_service.profiles.active_profile_pub_key)
        return contact_display_from_contact(contact)

    def set_contact_trust_level(self,
                                address     : str,
                                trust_level : TrustLevel,
                                ) -> ContactDisplay:
        """Persist the authentication level valid for a contact's key type."""
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        if contact.uses_psk():
            status_by_level = PSK_TRUST_LEVEL_TO_KEX_STATUS
        else:
            if contact.kex_status not in PUB_KEY_AUTH_KEX_STATUSES:
                raise RuntimeError('Complete key exchange before changing trust level.')
            status_by_level = PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS

        if trust_level not in status_by_level:
            raise RuntimeError(f'Trust level {int(trust_level)} is not valid for this key exchange.')

        contact.kex_status = status_by_level[trust_level]
        self.contact_list.store_contacts()

        if (self.window.contact is not None
                and self.window.contact.onion_pub_key == contact.onion_pub_key):
            self.window.contact = contact

        return contact_display_from_contact(contact)
