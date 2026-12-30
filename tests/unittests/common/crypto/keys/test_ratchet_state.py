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

from typing import Any

from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.exceptions import ValidationError
from src.common.statics import EncodingLiteral, FieldLength, HashRatchet
from tests.utils import TFCTestCase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

ENCODED_LENGTH = FieldLength.ENCODED_INTEGER
MAX_VALUE_ERROR = ("Expected the value for 'ratchet state' to be at most "
                   f'{int(EncodingLiteral.MAX_INT)} but was {int(EncodingLiteral.MAX_INT) + 1}.')


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


class DerivedRatchetState(RatchetState):
    """Concrete subtype used to verify covariant state advancement."""


class TestRatchetStateConstruction(TFCTestCase):
    """Test construction defaults, boundaries, and recoverable validation errors."""

    def test_default_and_boundary_values_are_preserved(self) -> None:
        """Accept every representable ratchet-state boundary and the protocol default."""
        default_state = RatchetState()

        self.assertEqual(default_state.value, HashRatchet.INITIAL_RATCHET_VALUE)

        for value in (int(HashRatchet.INITIAL_RATCHET_VALUE), 1, int(EncodingLiteral.MAX_INT)):
            with self.subTest(value=value):
                state = RatchetState(value)

                self.assertEqual(state.value, value)
                self.assertIs(type(state.value), int)

    def test_invalid_values_raise_soft_errors_with_the_validation_reason(self) -> None:
        """Translate invalid types and out-of-range values into user-recoverable errors."""
        invalid_cases = (
            (None, "Expected <class 'int'>, but type of 'ratchet state' was <class 'NoneType'>"),
            ('1',  "Expected <class 'int'>, but type of 'ratchet state' was <class 'str'>"),
            (1.5,  "Expected <class 'int'>, but type of 'ratchet state' was <class 'float'>"),
            (b'1', "Expected <class 'int'>, but type of 'ratchet state' was <class 'bytes'>"),
            (HashRatchet.INITIAL_RATCHET_VALUE - 1,
             "Expected a positive value for 'ratchet state', but value was '-1'"),
            (EncodingLiteral.MAX_INT + 1, MAX_VALUE_ERROR),
        )

        for invalid_value, expected_error in invalid_cases:
            with self.subTest(invalid_value=invalid_value):
                self.assert_se(expected_error, RatchetState, unchecked(invalid_value))


class TestRatchetStateSerialization(TFCTestCase):
    """Test the fixed-width network representation and its validation boundary."""

    def test_serialization_round_trips_big_endian_values(self) -> None:
        """Encode and recover representative values using the eight-byte network format."""
        values = (HashRatchet.INITIAL_RATCHET_VALUE,
                  1,
                  0x0123456789ABCDEF,
                  EncodingLiteral.MAX_INT)

        for value in values:
            with self.subTest(value=value):
                expected = int(value).to_bytes(ENCODED_LENGTH)
                state    = RatchetState(value)

                serialized = state.serialize()
                recovered  = RatchetState.from_bytes(serialized)

                self.assertIs(type(serialized), bytes)
                self.assertIs(type(recovered), RatchetState)
                self.assertEqual(len(serialized), ENCODED_LENGTH)
                self.assertEqual(serialized, expected)
                self.assertEqual(recovered.value, value)

    def test_from_bytes_rejects_invalid_types_and_lengths(self) -> None:
        """Reject malformed state fields before attempting integer decoding."""
        invalid_fields = (None,
                          '12345678',
                          bytearray(ENCODED_LENGTH),
                          b'',
                          bytes(ENCODED_LENGTH - 1),
                          bytes(ENCODED_LENGTH + 1))

        for invalid_field in invalid_fields:
            with self.subTest(invalid_field=invalid_field):
                with self.assertRaises(ValidationError):
                    RatchetState.from_bytes(unchecked(invalid_field))


class TestRatchetStateAdvancement(TFCTestCase):
    """Test monotonic, immutable state advancement and overflow handling."""

    def test_increment_returns_the_same_concrete_type_without_mutating_source(self) -> None:
        """Create a fresh state of the same concrete type."""
        for state_type in (RatchetState, DerivedRatchetState):
            with self.subTest(state_type=state_type.__name__):
                state = state_type(41)

                incremented = state.increment()

                self.assertIs(type(incremented), state_type)
                self.assertIsNot(incremented, state)
                self.assertEqual(state.value, 41)
                self.assertEqual(incremented.value, 42)

    def test_increment_rejects_overflow_without_mutating_source(self) -> None:
        """Fail recoverably rather than wrapping the maximum encoded counter to zero."""
        state = RatchetState(EncodingLiteral.MAX_INT)

        self.assert_se(MAX_VALUE_ERROR, state.increment)
        self.assertEqual(state.value, EncodingLiteral.MAX_INT)
