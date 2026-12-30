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

import base64
import random

from collections.abc import Sequence
from typing import Optional as O, Protocol

from src.common.statics import CompoundFieldLength, DatagramHeader, FieldLength


# Python's RFC 1924 Base85 alphabet contains no line separators. Keeping the
# tail in this alphabet makes it one final record for requests.iter_lines().
RESPONSE_PADDING_ALPHABET    = b'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~'
MESSAGE_RESPONSE_RECORD_SIZE = (FieldLength.DATAGRAM_HEADER
                                + len(base64.b85encode(
                                    bytes(CompoundFieldLength.MESSAGE_DATAGRAM_PAYLOAD)))
                                + 1)  # Newline terminating every normal response record.

RESPONSE_PADDING_MEAN   = (MESSAGE_RESPONSE_RECORD_SIZE - 1) / 2
RESPONSE_PADDING_STDDEV = (MESSAGE_RESPONSE_RECORD_SIZE - 1) / 6


class PaddingRandom(Protocol):
    """Small injectable surface used by the response-padding sampler."""

    def normalvariate(self, mu: float, sigma: float) -> float:
        """Return one normally distributed sample."""
        ...

    def choice(self, seq: Sequence[int]) -> int:
        """Return one item from the supplied padding alphabet."""
        ...


def sample_response_padding_size(rng: O[PaddingRandom] = None) -> int:
    """Return a bounded, normal-distributed tail length in wire bytes."""
    generator: PaddingRandom = rng if rng is not None else random.SystemRandom()
    sampled = round(generator.normalvariate(RESPONSE_PADDING_MEAN, RESPONSE_PADDING_STDDEV))
    return max(0, min(MESSAGE_RESPONSE_RECORD_SIZE - 1, sampled))


def create_response_padding_packet(rng: O[PaddingRandom] = None) -> bytes:
    """Create an optional exact-length, newline-safe trailing padding record."""
    generator: PaddingRandom = rng if rng is not None else random.SystemRandom()
    packet_size = sample_response_padding_size(generator)
    if packet_size == 0:
        return b''

    payload = bytes(generator.choice(RESPONSE_PADDING_ALPHABET)
                    for _ in range(packet_size - FieldLength.DATAGRAM_HEADER))
    return DatagramHeader.RESPONSE_PADDING + payload


def is_response_padding_packet(packet: bytes) -> bool:
    """Validate a trailing padding record without interpreting it as a datagram."""
    return (0 < len(packet) < MESSAGE_RESPONSE_RECORD_SIZE
            and packet.startswith(DatagramHeader.RESPONSE_PADDING)
            and all(byte in RESPONSE_PADDING_ALPHABET
                    for byte in packet[FieldLength.DATAGRAM_HEADER:]))
