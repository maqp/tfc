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
from typing import Optional as O, Self

from src.common.crypto.fingerprint import Fingerprint
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, RelayCommand
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayExportFingerprints(DatagramRelayCommand):
    """Command that exports fingerprint comparison material to Relay Program."""

    def __init__(self,
                 user_fingerprint    : Fingerprint | bytes,
                 contact_fingerprint : Fingerprint | bytes,
                 timestamp           : O[datetime] = None,
                 ) -> None:
        """Create a new fingerprint export datagram."""
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Fingerprint export command had an invalid timestamp.')

        self.__user_fingerprint    = self._fingerprint_bytes(user_fingerprint)
        self.__contact_fingerprint = self._fingerprint_bytes(contact_fingerprint)
        self._timestamp            = timestamp

    @property
    def user_fingerprint(self) -> bytes:
        """Return the user's fingerprint bytes."""
        return self.__user_fingerprint

    @property
    def contact_fingerprint(self) -> bytes:
        """Return the contact's fingerprint bytes."""
        return self.__contact_fingerprint

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.EXPORT_FINGERPRINTS
                + self.__user_fingerprint
                + self.__contact_fingerprint)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse exactly two address-free fingerprints from the Relay command payload."""
        validate_bytes(datagram_bytes, label='fingerprint_export', is_length=2 * CryptoVarLength.FINGERPRINT)
        user_fingerprint, contact_fingerprint = separate_header(datagram_bytes, CryptoVarLength.FINGERPRINT)

        return cls(user_fingerprint, contact_fingerprint, timestamp)

    @staticmethod
    def _fingerprint_bytes(fingerprint: Fingerprint | bytes) -> bytes:
        """Validate Fingerprint object and return its serialized bytes."""
        if not isinstance(fingerprint, Fingerprint):
            fingerprint = Fingerprint(fingerprint)
        return fingerprint.to_bytes()
