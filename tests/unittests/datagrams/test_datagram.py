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
from typing import Optional as O
from unittest.mock import patch

from src.common.exceptions import CriticalError
from src.common.statics import Origin
from src.datagrams.datagram import Datagram, DatagramContact, DatagramUser
from tests.unittests.datagrams.helpers import TIMESTAMP


class TimestampedDatagram(Datagram):
    """Provide a concrete timestamp holder for base-class tests."""

    def __init__(self, timestamp: O[datetime]) -> None:
        """Store the timestamp expected by the base property."""
        self._timestamp = timestamp


class TimestampedUserDatagram(DatagramUser):
    """Provide a concrete user-origin datagram for origin tests."""

    def __init__(self) -> None:
        """Store the shared fixed timestamp."""
        self._timestamp = TIMESTAMP


class TimestampedContactDatagram(DatagramContact):
    """Provide a concrete contact-origin datagram for origin tests."""

    def __init__(self) -> None:
        """Store the shared fixed timestamp."""
        self._timestamp = TIMESTAMP


class TestDatagram(unittest.TestCase):
    """Test common timestamp, origin, and abstract transport behavior."""

    def test_timestamp_property_returns_the_stored_value(self) -> None:
        """Expose the timestamp carried by a concrete datagram."""
        self.assertIs(TimestampedDatagram(TIMESTAMP).ts, TIMESTAMP)

    def test_missing_timestamp_raises_critical_error(self) -> None:
        """Fail closed when code requests a timestamp that is not present."""
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, '^Datagram timestamp is missing\\.$'):
                _ = TimestampedDatagram(None).ts

    def test_base_transport_methods_require_a_concrete_wire_format(self) -> None:
        """Leave every transport direction to concrete datagram classes."""
        datagram = TimestampedDatagram(TIMESTAMP)

        operations = ((datagram.to_txp_rep_bytes,               ()),
                      (TimestampedDatagram.from_txp_rep_bytes,  (TIMESTAMP, b'data')),
                      (datagram.to_rep_rxp_bytes,               ()),
                      (TimestampedDatagram.from_rep_rxp_bytes,  (TIMESTAMP, b'data')),
                      (TimestampedUserDatagram().to_server_b85, ()),
                      (TimestampedUserDatagram.from_server_b85, (TIMESTAMP, b'data')))

        for operation, arguments in operations:
            with self.subTest(operation=operation.__name__):
                with self.assertRaises(NotImplementedError):
                    operation(*arguments)

    def test_shared_contact_properties_require_a_concrete_implementation(self) -> None:
        """Leave contact-role storage to each concrete shared datagram."""
        datagram = TimestampedUserDatagram()

        for property_name in ('pub_key_contact', 'sender'):
            with self.subTest(property_name=property_name):
                with self.assertRaises(NotImplementedError):
                    getattr(datagram, property_name)

    def test_user_and_contact_datagrams_expose_distinct_origins(self) -> None:
        """Identify the local user and remote contact sides of shared traffic."""
        user    = TimestampedUserDatagram()
        contact = TimestampedContactDatagram()

        self.assertIs(user.origin_header,    Origin.USER)
        self.assertIs(contact.origin_header, Origin.CONTACT)
        self.assertTrue(user.is_from_user)
        self.assertFalse(contact.is_from_user)
