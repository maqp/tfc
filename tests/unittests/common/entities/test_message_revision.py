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
from datetime import datetime, timedelta, timezone

from src.common.entities.message_revision import MessageRevision


class TestMessageRevision(unittest.TestCase):
    """Test preservation and immutability of message revision values."""

    def test_revision_preserves_timestamp_and_exact_content(self) -> None:
        """Retain timestamp precision, timezone, Unicode, and whitespace verbatim."""
        timestamp = datetime(2026, 1, 2, 3, 4, 5, 123456, timezone.utc)
        content   = '  Hyvää päivää!\n\t '
        revision  = MessageRevision(timestamp, content)

        self.assertEqual(revision.timestamp, timestamp)
        self.assertEqual(revision.content, content)

    def test_revision_equality_uses_both_timestamp_and_content(self) -> None:
        """Distinguish revisions that change the timestamp or text."""
        timestamp = datetime(2026, 1, 2)
        revision  = MessageRevision(timestamp, 'original')
        equal     = MessageRevision(timestamp, 'original')

        self.assertEqual(revision, equal)
        self.assertEqual(hash(revision), hash(equal))
        self.assertNotEqual(revision, MessageRevision(timestamp + timedelta(seconds=1), 'original'))
        self.assertNotEqual(revision, MessageRevision(timestamp, 'edited'))

    def test_revision_fields_cannot_be_replaced(self) -> None:
        """Keep accepted history immutable after a revision is created."""
        timestamp = datetime(2026, 1, 2)
        revision  = MessageRevision(timestamp, 'original')

        with self.assertRaises(FrozenInstanceError):
            # noinspection PyDataclass
            revision.content = 'edited'  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            # noinspection PyDataclass
            revision.timestamp = timestamp + timedelta(seconds=1)  # type: ignore[misc]

        self.assertEqual(revision, MessageRevision(timestamp, 'original'))


if __name__ == '__main__':
    unittest.main()
