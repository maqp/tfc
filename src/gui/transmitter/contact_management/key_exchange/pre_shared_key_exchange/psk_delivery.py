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

from typing import Optional as O

from src.backend.transmitter.key_exchanges.pre_shared_key import PSKContactAddDisplay, PSKExportDirectoryStatus
from src.common.crypto.password import Password
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.contact_key_delivery import ContactKeyDelivery


class PSKContactKeyDelivery(ContactKeyDelivery):
    """PSK contact-data resend and Receiver confirmation step."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, backend: TransmitterBackend) -> None:
        """Create the PSK contact-key delivery flow."""
        super().__init__(backend)

    def begin_contact_add(self,
                          address   : str,
                          nick      : str,
                          password  : str,
                          directory : O[str],
                          ) -> PSKContactAddDisplay:
        """Generate and export encrypted PSK material."""
        return self._backend.begin_psk_contact_add(address, nick, password, directory)

    def generate_password(self) -> Password:
        """Generate a strong passphrase through the Transmitter backend."""
        return self._backend.generate_psk_password()

    def check_export_directory(self, directory_path: str) -> PSKExportDirectoryStatus:
        """Check PSK destination write access through the Transmitter backend."""
        return self._backend.check_psk_export_directory(directory_path)

    def activate_contact_add(self) -> None:
        """Send successfully exported PSK material to Receiver."""
        self._backend.activate_pending_psk_contact_add()

    def cancel_contact_add(self, address: str) -> None:
        """Discard an uncommitted PSK exchange."""
        self._backend.cancel_pending_psk_contact_add(address)
