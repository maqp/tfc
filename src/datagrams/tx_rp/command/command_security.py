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

from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayCommandClearCiphertextCache(DatagramRelayCommand):

    def __init__(self) -> None:
        """Create new DatagramRelayCommandClearCiphertextCache object."""

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.CLEAR_CIPHERTEXT_CACHE


class DatagramRelayCommandClearPacketHistory(DatagramRelayCommand):
    def __init__(self) -> None:
        """Create a Relay packet-history clear command."""

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the unencrypted Relay command datagram."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.CLEAR_PACKET_HISTORY


class DatagramRelayCommandScreenReset(DatagramRelayCommand):

    def __init__(self) -> None:
        """Create new DatagramRelayCommandScreenReset object."""

    def to_txp_rep_bytes(self) -> bytes:
        """Serializes the datagram for transport from Transmitter Program to Relay Program."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.RESET_SCREEN


class DatagramRelayCommandExitTFC(DatagramRelayCommand):

    def __init__(self) -> None:
        """Create new DatagramRelayCommandExitTFC object."""

    def to_txp_rep_bytes(self) -> bytes:
        """Serializes the datagram for transport from Transmitter Program to Relay Program."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.EXIT_TFC


class DatagramRelayCommandWipeSystem(DatagramRelayCommand):

    def __init__(self) -> None:
        """Create new DatagramRelayCommandWipeSystem object."""

    def to_txp_rep_bytes(self) -> bytes:
        """Serializes the datagram for transport from Transmitter Program to Relay Program."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.WIPE_SYSTEM
