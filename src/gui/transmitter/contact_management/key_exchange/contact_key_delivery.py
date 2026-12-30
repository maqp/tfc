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

from datetime import datetime

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend


class ContactKeyDelivery:
    """Deliver encrypted contact data and validate Receiver confirmations."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, backend: TransmitterBackend) -> None:
        """Bind contact-data delivery to one Transmitter backend."""
        self._backend = backend

    def queue_mlkem1024x448_contact_data(self, trust_level: TrustLevel) -> str:
        """Queue accepted MLKEM1024-X448 contact data to Receiver."""
        return self._backend.queue_mlkem1024x448_contact_data(trust_level)

    def resend_mlkem1024x448_contact_data(self) -> None:
        """Resend pending MLKEM1024-X448 contact data to Receiver."""
        self._backend.resend_mlkem1024x448_contact_data()

    def resend_psk_contact_data(self) -> None:
        """Resend pending PSK contact data to Receiver."""
        self._backend.resend_psk_contact_data()

    def complete_mlkem1024x448_contact_add(self, code: str) -> bool:
        """Return whether Receiver confirms pending MLKEM1024-X448 contact data."""
        try:
            return self._backend.complete_mlkem1024x448_contact_add(code)
        except ValueError:
            return False

    def complete_psk_contact_add(self, code: str) -> bool:
        """Return whether Receiver confirms pending PSK contact data."""
        try:
            return self._backend.complete_psk_contact_add(code)
        except ValueError:
            return False

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Delivery feedback                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def contact_data_sent_status() -> str:
        """Return timestamped contact-data delivery status."""
        timestamp = datetime.now().strftime('%H:%M:%S')
        return f'{timestamp} - Contact data sent to Receiver'
