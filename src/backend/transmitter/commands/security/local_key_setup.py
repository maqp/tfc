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

from dataclasses import dataclass, field
from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.commands.management.manage_profiles import profile_snapshot_command
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import raise_if_traffic_masking
from src.common.statics import RxCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_onion import OnionService
    from src.database.db_settings import Settings


@dataclass(frozen=True, slots=True)
class LocalKeyProtectionKeyDisplay:
    """Human-readable Local Key Protection Key returned to the trusted GUI."""
    local_key_protection_key: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class PendingLocalKeyExchange:
    """Bind Receiver confirmation and repeat delivery to the staged local keyset."""
    confirmation_code : ConfirmationCode
    datagram          : DatagramReceiverLocalKey


class LocalKeySetupBackend:
    """Own secure local-key generation, delivery, confirmation, and cancellation."""

    settings      : 'Settings'
    queues        : 'TxQueue'
    local_key_db  : 'LocalKeyDB'
    onion_service : 'OnionService'

    _pending_local_key_exchange        : O[PendingLocalKeyExchange]
    _used_local_key_confirmation_codes : set[bytes]

    @property
    def has_pending_local_key(self) -> bool:
        """Return True when a staged local key is awaiting Receiver confirmation."""
        return self._pending_local_key_exchange is not None

    def begin_local_key_exchange(self) -> LocalKeyProtectionKeyDisplay:
        """Generate, stage, and queue a fresh local key for Receiver.

        The local key encrypts commands and data sent from the Source
        Computer to the user's Destination Computer. The keyset is sent
        to the Destination Computer in a packet encrypted with an
        ephemeral Local Key Protection Key (LKPK).

        The user manually types the checksummed Base10-encoded
        LKPK into Receiver. This prevents local-key
        disclosure in the following scenarios:

            1. An adversary intercepts the ciphertext on a compromised
               Networked Computer but cannot observe the visual transfer.

            2. An adversary observes the visual transfer but does not
               intercept the ciphertext on the Networked Computer.

            3. The ciphertext travels directly from Source to Destination,
               bypassing a compromised Networked Computer, while an
               adversary observes the visual transfer.

        After decrypting the keyset, Receiver displays the hexadecimal
        confirmation code generated here. Transmitter validates that
        code in `complete_local_key_exchange` before promoting the
        staged keyset and sending `LOCAL_KEY_RDY` to Receiver. Codes are
        never reused during this Transmitter session, including after
        cancellation, so an earlier displayed code cannot confirm a replacement.
        """
        # Key delivery reveals endpoint activity and cannot run under traffic masking.
        raise_if_traffic_masking(self.settings)

        # Reserve an unused one-byte code before changing the pending keyset.
        if len(self._used_local_key_confirmation_codes) == 256:
            raise RuntimeError('All 256 local-key confirmation codes have been used in this session.')

        confirmation_code = ConfirmationCode.generate()
        while confirmation_code.raw_bytes in self._used_local_key_confirmation_codes:
            confirmation_code = ConfirmationCode.generate()
        self._used_local_key_confirmation_codes.add(confirmation_code.raw_bytes)

        # Retain the reserved code even if generation or delivery fails or is canceled.
        local_key_protection_key = LocalKeyProtectionKey()

        # Stage a fresh local keyset and wrap its encrypted export for Relay delivery.
        # Revoke the old candidate before a failure could leave different keys staged.
        self._pending_local_key_exchange = None
        encrypted_keyset = self.local_key_db.new_local_key(local_key_protection_key, confirmation_code)
        datagram = DatagramReceiverLocalKey(encrypted_keyset)

        # Publish the datagram before exposing its LKPK or accepting confirmation.
        queue_relay_datagram(self.queues, datagram)
        self._pending_local_key_exchange = PendingLocalKeyExchange(confirmation_code, datagram)

        return self._format_local_key_protection_key(local_key_protection_key)

    def replace_local_key(self) -> LocalKeyProtectionKeyDisplay:
        """Replace the pending exchange with a newly generated local key."""
        self._require_pending_exchange()
        return self.begin_local_key_exchange()

    def resend_local_key(self) -> None:
        """Repeat the current ciphertext without changing keys, LKPK, or confirmation."""
        raise_if_traffic_masking(self.settings)
        pending_exchange = self._require_pending_exchange()
        queue_relay_datagram(self.queues, pending_exchange.datagram)

    def validate_local_key_confirmation_code(self, confirmation_code_hex: str) -> bool:
        """Return whether Receiver confirmed the currently staged local keyset."""
        pending_exchange = self._require_pending_exchange()
        purported_code   = ConfirmationCode.from_hex(confirmation_code_hex)

        return purported_code == pending_exchange.confirmation_code

    def complete_local_key_exchange(self, confirmation_code_hex: str) -> bool:
        """Promote the confirmed keyset and synchronize dependent processes."""
        # Recheck masking at the commit boundary before changing active key state.
        raise_if_traffic_masking(self.settings)
        if not self.validate_local_key_confirmation_code(confirmation_code_hex):
            return False

        # Promote the staged keyset and update Sender before Receiver starts using it.
        first_local_key = not self.local_key_db.has_keyset
        self.local_key_db.mark_local_key_as_delivered()
        self.local_key_db.export_local_keyset_to_sender_process(self.queues)

        # Initialize Receiver's profile directory only on the first local-key setup.
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.LOCAL_KEY_RDY))
        if first_local_key:
            queue_command(self.settings, self.queues, profile_snapshot_command(self.onion_service.profiles))

        # Retire confirmation state only after every dependent update is queued.
        self._pending_local_key_exchange = None

        return True

    def cancel_local_key_exchange(self) -> None:
        """Discard staged key material and revoke its confirmation code."""
        self.local_key_db.discard_pending_local_key()
        self._pending_local_key_exchange = None

    def _require_pending_exchange(self) -> PendingLocalKeyExchange:
        """Return the staged exchange or fail before touching active key state."""
        if self._pending_local_key_exchange is None:
            raise RuntimeError('Local key exchange has not been started.')

        return self._pending_local_key_exchange

    @staticmethod
    def _format_local_key_protection_key(local_key_protection_key: LocalKeyProtectionKey) -> LocalKeyProtectionKeyDisplay:
        """Format the LKPK for deliberate visual transfer to Receiver."""
        return LocalKeyProtectionKeyDisplay(local_key_protection_key=local_key_protection_key.to_base10())
