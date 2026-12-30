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

import unittest

from dataclasses import FrozenInstanceError
from datetime import datetime

from src.backend.relay.entities import (
    RelayCircuitHop,
    RelayContactCircuits,
    RelayContactRequest,
    RelayContactUpdate,
    RelayDeletedPublicKey,
    RelayFingerprintExport,
    RelayGroupEvent,
    RelayGroupRefreshEvent,
    RelayGroupSnapshotBegin,
    RelayGroupSnapshotComplete,
    RelayLogEvent,
    RelayOnionCircuit,
    RelayPartialPublicKey,
    RelayPartialTFCAddress,
    RelayProfile,
    RelayProfileContactRequest,
    RelayPublicKey,
)
from src.common.statics import DatagramHeader, PublicKeyEncoding, QueueSignal
from tests.factories import nick_to_profile_pub_key


NOW = datetime(2026, 1, 2, 3, 4, 5)


class TestRelayEntities(unittest.TestCase):
    """Test immutable Relay-safe projections and their constructor defaults."""

    def test_basic_profile_and_contact_projections_preserve_exact_fields(self) -> None:
        """Keep log, profile, and contact-request values in constructor order."""
        self.assertEqual(RelayLogEvent(NOW, 'message'),
                         RelayLogEvent(NOW, 'message'))
        self.assertEqual(RelayProfile('address', 'code', True).confirmation_code,     'code')
        self.assertEqual(RelayContactRequest(NOW, 'Alice').source_address,            '')
        self.assertEqual(RelayContactRequest(NOW, 'Alice').profile_address,           '')
        self.assertEqual(RelayProfileContactRequest('Work', 'Alice').contact_address, 'Alice')

    def test_circuit_projections_retain_optional_route_structure(self) -> None:
        """Represent individual hops, routes, and profile/contact circuit pairs."""
        hop      = RelayCircuitHop('fingerprint', 'node', '127.0.0.1')
        route    = RelayOnionCircuit('Alice', '7', 'HS_CLIENT_REND', (hop,))
        circuits = RelayContactCircuits('Work', 'Alice', outgoing=route)

        self.assertEqual(hop.country_code, '')
        self.assertIsNone(route.created_at)
        self.assertIs(circuits.outgoing, route)
        self.assertIsNone(circuits.incoming)

    def test_key_and_address_feedback_defaults_preserve_unscoped_shapes(self) -> None:
        """Use empty scope/instruction fields and Base58 partial-key encoding by default."""
        partial_address = RelayPartialTFCAddress(NOW, 'partial')
        public_key      = RelayPublicKey(        NOW, 'Alice', 'key')
        deleted_key     = RelayDeletedPublicKey( NOW, 'Alice')
        partial_key     = RelayPartialPublicKey( NOW, 'Alice', 'partial-key')
        fingerprints    = RelayFingerprintExport(NOW, b'user', b'contact')

        self.assertEqual(partial_address.profile_address, '')
        self.assertEqual(public_key.instruction,           '')
        self.assertEqual(public_key.profile_address,       '')
        self.assertEqual(deleted_key.profile_address,      '')
        self.assertEqual(partial_key.encoding,             PublicKeyEncoding.BASE58)
        self.assertEqual(partial_key.profile_address,      '')
        self.assertEqual(fingerprints.contact_fingerprint, b'contact')

    def test_group_and_contact_update_projections_preserve_typed_fields(self) -> None:
        """Retain enum identities, member order, and optional profile scope."""
        profile = nick_to_profile_pub_key('Work')
        event = RelayGroupEvent(NOW,
                                DatagramHeader.GROUP_JOIN,
                                'group',
                                'Alice',
                                ('Alice', 'Bob'))
        begin    = RelayGroupSnapshotBegin(NOW, (profile,))
        complete = RelayGroupSnapshotComplete(NOW)
        refresh  = RelayGroupRefreshEvent(NOW, 'group', 'Alice')
        update   = RelayContactUpdate(QueueSignal.RP_ADD_CONTACT_HEADER, 'Alice')

        self.assertIs(event.header, DatagramHeader.GROUP_JOIN)
        self.assertEqual(event.members, ('Alice', 'Bob'))
        self.assertEqual(event.profile_address, '')
        self.assertEqual(begin.profile_pub_keys, (profile,))
        self.assertEqual(complete.timestamp, NOW)
        self.assertEqual(refresh.profile_address, '')
        self.assertIs(update.command, QueueSignal.RP_ADD_CONTACT_HEADER)
        self.assertEqual(update.profile_address, '')

    def test_entities_are_frozen_and_slotted(self) -> None:
        """Prevent accidental mutation and ad-hoc fields in GUI-facing state."""
        event = RelayLogEvent(NOW, 'message')

        with self.assertRaises(FrozenInstanceError):
            setattr(event, 'message', 'changed')
        with self.assertRaises((AttributeError, TypeError)):
            setattr(event, 'extra', 'value')
