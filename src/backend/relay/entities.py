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
from datetime import datetime
from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.statics import DatagramHeader, PublicKeyEncoding, QueueSignal

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.entities.group_id import GroupID
    from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
    from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
    from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit


@dataclass(slots=True)
class RelaySetupState:
    """Keep the unlogged Relay key and receipt of the current setup snapshot in memory."""
    buffer_key        : O['BufferKey'] = None
    snapshot_received : bool           = False


@dataclass(frozen=True, slots=True)
class RelayLogEvent:
    """Relay log line shown in the GUI."""
    timestamp : datetime
    message   : str


@dataclass(frozen=True, slots=True)
class RelayProfile:
    """Account address, confirmation code, and online status for a local Relay profile."""
    address           : str
    confirmation_code : str
    online            : bool


@dataclass(frozen=True, slots=True)
class RelayCircuitHop:
    """Relay-safe presentation data for one hop in a local Tor circuit."""
    fingerprint : str
    nickname    : str
    address     : str
    country_code: str = ''


@dataclass(frozen=True, slots=True)
class RelayOnionCircuit:
    """One locally observable Tor route used for Onion Service traffic."""
    onion_address : str
    circuit_id    : str
    purpose       : str
    hops          : tuple[RelayCircuitHop, ...]
    created_at    : O[datetime] = None


@dataclass(frozen=True, slots=True)
class RelayContactCircuits:
    """Live local circuit pair for one profile/contact relationship."""
    profile_address : str
    contact_address : str
    outgoing        : O[RelayOnionCircuit] = None
    incoming        : O[RelayOnionCircuit] = None


@dataclass(frozen=True, slots=True)
class RelayContactRequest:
    """Contact request shown in the GUI."""
    timestamp       : datetime
    address         : str
    source_address  : str = ''
    profile_address : str = ''


@dataclass(frozen=True, slots=True)
class RelayMigrationRequest:
    """Validated address migration notice attributed to its receiving profile."""
    timestamp         : datetime
    existing_address  : str
    new_address       : str
    profile_address   : str
    confirmation_code : O[ConfirmationCode] = None


@dataclass(frozen=True, slots=True)
class RelayMigrationResponse:
    """Carry a reply's receiving profile and original migration source for local request matching."""
    timestamp         : datetime
    contact_address   : str
    new_address       : str
    profile_address   : str
    confirmation_code : O[ConfirmationCodeMigration] = None
    source_address    : str = ''


@dataclass(frozen=True, slots=True)
class RelayProfileContactRequest:
    """Contact request attributed to the local Onion Service that received it."""
    user_address    : str
    contact_address : str


@dataclass(frozen=True, slots=True)
class RelayPartialTFCAddress:
    """Partial TFC address input shown as Relay GUI feedback."""
    timestamp       : datetime
    partial_address : str
    profile_address : str = ''


@dataclass(frozen=True, slots=True)
class RelayPublicKey:
    """Public key shown in the GUI."""
    timestamp       : datetime
    address         : str
    public_key      : str
    instruction     : str = ''
    profile_address : str = ''


@dataclass(frozen=True, slots=True)
class RelayDeletedPublicKey:
    """Public key deletion shown in the GUI."""
    timestamp       : datetime
    address         : str
    profile_address : str = ''


@dataclass(frozen=True, slots=True)
class RelayPartialPublicKey:
    """Partial public-key input shown as Relay GUI feedback."""
    timestamp       : datetime
    address         : str
    partial_key     : str
    encoding        : bytes = PublicKeyEncoding.BASE58
    profile_address : str   = ''


@dataclass(frozen=True, slots=True)
class RelayPublicKeyInput:
    """Carry a manual-key snapshot or edit with its existing wire packet number."""
    datagram      : 'DatagramRelayPartialMLKEM1024X448PublicKey | DatagramRelayPublicKeyEdit | DatagramRelayClearPublicKeyInput'
    packet_number : int


@dataclass(frozen=True, slots=True)
class RelayFingerprintExport:
    """Fingerprints exported to Relay GUI for printing."""
    timestamp           : datetime
    user_fingerprint    : bytes
    contact_fingerprint : bytes


@dataclass(frozen=True, slots=True)
class RelayGroupEvent:
    """One Relay-visible group structure announcement."""
    timestamp       : datetime
    header          : DatagramHeader
    group_id        : str
    actor           : str
    members         : tuple[str, ...]
    profile_address : str = ''


@dataclass(frozen=True, slots=True)
class RelayGroupDeletion:
    """Identify a group tab for local deletion and acknowledge its removal."""
    profile_pub_key : OnionPublicKeyProfile
    group_id        : 'GroupID'


@dataclass(frozen=True, slots=True)
class RelayGroupSnapshotBegin:
    """Start of an authoritative Source-to-Relay group setup snapshot."""
    timestamp        : datetime
    profile_pub_keys : tuple[OnionPublicKeyProfile, ...]


@dataclass(frozen=True, slots=True)
class RelayGroupSnapshotComplete:
    """End of an authoritative Source-to-Relay group setup snapshot."""
    timestamp : datetime


@dataclass(frozen=True, slots=True)
class RelayGroupRefreshEvent:
    """One completed group-member-list refresh attempt."""
    timestamp       : datetime
    group_id        : str
    address         : str
    profile_address : str = ''


@dataclass(frozen=True, slots=True)
class RelayContactUpdate:
    """One Relay contact-list update used by the group graph."""
    command         : QueueSignal
    address         : str
    profile_address : str = ''
