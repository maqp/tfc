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

from datetime import datetime
from queue import Queue
from types import SimpleNamespace
from typing import cast

import pytest

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader
from src.datagrams.rp_rx.online_status_profile import (
    DatagramProfileOnlineStatus,
    PROFILE_STATUS_MAX_GENERATION,
    PROFILE_STATUS_PROFILE_ID_LENGTH,
)
from src.gui.receiver.backend_and_state.event_drain import ReceiverEventDrain

_checks = unittest.TestCase()


def _profile_id(index: int = 1) -> OnionPublicKeyProfile:
    return OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(bytes([0xe0 + index]) * 32))


def test_profile_status_round_trip() -> None:
    timestamp = datetime.now()
    datagram = DatagramProfileOnlineStatus(_profile_id(), True, generation=7, timestamp=timestamp, reason_code=2)
    serialized = datagram.to_rep_rxp_bytes()
    payload = serialized[1 + 8:]

    restored = DatagramProfileOnlineStatus.from_rep_rxp_bytes(timestamp, payload)

    _checks.assertTrue(serialized.startswith(bytes(DatagramHeader.PROFILE_STATUS)))
    _checks.assertEqual(restored.profile_pub_key, datagram.profile_pub_key)
    _checks.assertIs(restored.is_online, True)
    _checks.assertEqual(restored.generation, 7)
    _checks.assertEqual(restored.reason_code, 2)


@pytest.mark.parametrize('payload', [b'', b'\x01' * 41, b'\x01' * 43])
def test_profile_status_rejects_wrong_length(payload: bytes) -> None:
    with pytest.raises(ValidationError):
        DatagramProfileOnlineStatus.from_rep_rxp_bytes(datetime.now(), payload)


def test_profile_status_rejects_non_boolean_byte() -> None:
    datagram = DatagramProfileOnlineStatus(_profile_id(), True, 1, timestamp=datetime.now())
    payload = bytearray(datagram.to_rep_rxp_bytes()[1 + 8:])
    payload[PROFILE_STATUS_PROFILE_ID_LENGTH] = 2

    with pytest.raises(ValidationError, match='online byte'):
        DatagramProfileOnlineStatus.from_rep_rxp_bytes(datetime.now(), bytes(payload))


@pytest.mark.parametrize(('field', 'value', 'message'), [
    ('profile_pub_key', b'not-a-profile-id', 'invalid OnionPublicKeyProfile'),
    ('is_online', 1, 'must be boolean'),
    ('generation', True, 'encoded integer field'),
    ('generation', -1, 'encoded integer field'),
    ('generation', PROFILE_STATUS_MAX_GENERATION + 1, 'encoded integer field'),
    ('reason_code', True, 'fit one byte'),
    ('reason_code', -1, 'fit one byte'),
    ('reason_code', 256, 'fit one byte'),
    ('timestamp', None, 'invalid timestamp'),
])
def test_profile_status_rejects_invalid_constructor_fields(field: str,
                                                           value: object,
                                                           message: str,
                                                           ) -> None:
    fields: dict[str, object] = {
        'profile_pub_key': _profile_id(),
        'is_online': True,
        'generation': 1,
        'timestamp': datetime.now(),
        'reason_code': 0,
        field: value,
    }

    with pytest.raises(ValidationError, match=message):
        DatagramProfileOnlineStatus(**fields)  # type: ignore[arg-type]


def test_profile_status_rejects_invalid_profile_identity() -> None:
    datagram = DatagramProfileOnlineStatus(_profile_id(), True, 1, timestamp=datetime.now())
    payload = bytearray(datagram.to_rep_rxp_bytes()[1 + 8:])
    payload[:PROFILE_STATUS_PROFILE_ID_LENGTH] = bytes(PROFILE_STATUS_PROFILE_ID_LENGTH)

    with pytest.raises(ValidationError):
        DatagramProfileOnlineStatus.from_rep_rxp_bytes(datetime.now(), bytes(payload))


def test_profile_status_rejects_unsupported_direction() -> None:
    datagram = DatagramProfileOnlineStatus(_profile_id(), True, 1, timestamp=datetime.now())

    with pytest.raises(NotImplementedError):
        datagram.to_txp_rep_bytes()
    with pytest.raises(NotImplementedError):
        DatagramProfileOnlineStatus.from_txp_rep_bytes(datetime.now(), b'')


def test_event_drain_applies_current_and_ignores_stale_or_unknown() -> None:
    known = _profile_id()
    unknown = _profile_id(2)
    queues = SimpleNamespace(datagram_profile_online_statuses=Queue())

    class Profiles:
        """Minimal observed-status policy used by the event drain."""

        @staticmethod
        def apply_observed_status(profile_pub_key: OnionPublicKeyProfile,
                                  _online: bool,
                                  generation: int,
                                  ) -> bool:
            """Accept current known-profile observations."""
            if profile_pub_key == unknown:
                raise KeyError(profile_pub_key)
            return generation >= 5

    backend = cast(ReceiverEventDrain, cast(object, SimpleNamespace(queues=queues, profiles=Profiles())))
    queues.datagram_profile_online_statuses.put(DatagramProfileOnlineStatus(known, True, 4, timestamp=datetime.now()))
    queues.datagram_profile_online_statuses.put(DatagramProfileOnlineStatus(unknown, True, 5, timestamp=datetime.now()))
    queues.datagram_profile_online_statuses.put(DatagramProfileOnlineStatus(known, False, 5, reason_code=3,
                                                                            timestamp=datetime.now()))

    events = ReceiverEventDrain.drain_profile_status_events(backend)

    _checks.assertEqual(len(events), 1)
    _checks.assertEqual(events[0].address, known.onion_address)
    _checks.assertIs(events[0].is_online, False)
    _checks.assertEqual(events[0].generation, 5)
    _checks.assertEqual(events[0].reason_code, 3)
