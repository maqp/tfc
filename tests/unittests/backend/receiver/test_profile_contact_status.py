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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.backend.relay.client.show_contact_status import show_contact_status
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.window_uid import WindowUID
from src.common.queues import RelayQueue
from src.common.statics import Delay
from src.common.types_custom import BoolIsOnline, FloatCheckDelay
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.gui.receiver.backend_and_state.event_drain import ReceiverEventDrain

_checks = unittest.TestCase()


PROFILE = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x91' * 32))
CONTACT = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(OnionServicePrivateKey(b'\x92' * 32).onion_pub_key.public_bytes_raw))


def _payload(datagram: DatagramContactOnlineStatus) -> bytes:
    return datagram.to_rep_rxp_bytes()[1 + 8:]


def test_profiled_contact_status_round_trip_targets_composite_window_uid() -> None:
    timestamp = datetime.now()
    datagram = DatagramContactOnlineStatus(CONTACT, BoolIsOnline(True), timestamp, PROFILE)

    restored = DatagramContactOnlineStatus.from_rep_rxp_bytes(timestamp, _payload(datagram))

    _checks.assertEqual(restored.profile_pub_key, PROFILE)
    _checks.assertIs(restored.is_online, True)
    _checks.assertEqual(restored.uid, str(WindowUID.for_profile_contact(PROFILE, CONTACT)))


def test_relay_online_transition_reaches_receiver_with_profile_scope() -> None:
    relay_queue: Queue[DatagramContactOnlineStatus] = Queue()
    relay_queues = cast(RelayQueue,
                        cast(object, SimpleNamespace(from_cli_to_rxp_contact_online_statuses=relay_queue,
                                                     relay_gui_log_messages=Queue())))

    is_online, _delay = show_contact_status(CONTACT,
                                            True,
                                            FloatCheckDelay(1.0),
                                            BoolIsOnline(False),
                                            relay_queues,
                                            PROFILE)
    datagram = relay_queue.get(timeout=1)
    _checks.assertEqual(is_online, BoolIsOnline(True))
    _checks.assertEqual(datagram.profile_pub_key, PROFILE)

    receiver_queues = SimpleNamespace(datagram_contact_online_statuses=Queue())
    receiver_queues.datagram_contact_online_statuses.put(datagram)
    backend = cast(ReceiverEventDrain, cast(object, SimpleNamespace(queues=receiver_queues)))
    events = ReceiverEventDrain.drain_contact_status_events(backend)

    _checks.assertEqual(len(events), 1)
    _checks.assertEqual(events[0].uid, str(WindowUID.for_profile_contact(PROFILE, CONTACT)))
    _checks.assertIs(events[0].is_online, True)


def test_relay_waits_for_authenticated_url_token_and_requires_it_after_reconnect() -> None:
    status_queue: Queue[DatagramContactOnlineStatus] = Queue()
    relay_queues = cast(RelayQueue,
                        cast(object, SimpleNamespace(from_cli_to_rxp_contact_online_statuses=status_queue,
                                                     relay_gui_log_messages=Queue())))

    is_online, check_delay = show_contact_status(CONTACT,
                                                 False,
                                                 FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY.value),
                                                 BoolIsOnline(False),
                                                 relay_queues,
                                                 PROFILE)
    _checks.assertEqual(is_online, BoolIsOnline(False))
    _checks.assertTrue(status_queue.empty())

    is_online, check_delay = show_contact_status(CONTACT,
                                                 True,
                                                 check_delay,
                                                 is_online,
                                                 relay_queues,
                                                 PROFILE)
    _checks.assertEqual(is_online, BoolIsOnline(True))
    _checks.assertIs(status_queue.get(timeout=1).is_online, True)

    is_online, check_delay = show_contact_status(CONTACT,
                                                 False,
                                                 FloatCheckDelay(Delay.CLIENT_OFFLINE_THRESHOLD.value),
                                                 is_online,
                                                 relay_queues,
                                                 PROFILE)
    _checks.assertEqual(is_online, BoolIsOnline(False))
    _checks.assertIs(status_queue.get(timeout=1).is_online, False)

    is_online, _check_delay = show_contact_status(CONTACT,
                                                  False,
                                                  check_delay,
                                                  is_online,
                                                  relay_queues,
                                                  PROFILE)
    _checks.assertEqual(is_online, BoolIsOnline(False))
    _checks.assertTrue(status_queue.empty())

    is_online, _check_delay = show_contact_status(CONTACT,
                                                  True,
                                                  check_delay,
                                                  is_online,
                                                  relay_queues,
                                                  PROFILE)
    _checks.assertEqual(is_online, BoolIsOnline(True))
    _checks.assertIs(status_queue.get(timeout=1).is_online, True)
