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

from multiprocessing import Queue
from queue import Empty, Queue as ThreadQueue
from typing import cast
from unittest.mock import Mock

from src.backend.transmitter.sender.public_key_input import PublicKeyInputSender, PublicKeyInputUpdate
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.statics import PublicKeyEncoding
from src.common.types_compound import RelayPacketQueueData
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')


def draft(text     : bytes,
          *,
          profile  : OnionPublicKeyProfile = PROFILE,
          contact  : OnionPublicKeyContact = CONTACT,
          encoding : PublicKeyEncoding     = PublicKeyEncoding.BASE58,
          sync     : bool                  = False,
          ) -> PublicKeyInputUpdate:
    """Create one immutable queued draft for a profile-owned contact."""
    return PublicKeyInputUpdate(DatagramRelayPartialMLKEM1024X448PublicKey(profile, contact, text, encoding), sync)


class TestPublicKeyInputSender(unittest.TestCase):
    """Verify draft batching, compact edits, and transmission baselines."""

    def setUp(self) -> None:
        """Create an empty sender with a deterministic in-process queue."""
        self.sender = PublicKeyInputSender()
        self.queue  = cast('Queue[RelayPacketQueueData]', cast(object, ThreadQueue()))

    def test_identity_uses_complete_public_keys(self) -> None:
        """Retain full identities locally even though edits use short prefixes."""
        self.assertEqual(draft(b'abc').identity, (PROFILE.public_bytes_raw, CONTACT.public_bytes_raw))

    def test_empty_queue_and_plain_command(self) -> None:
        """Return no work for an empty queue and preserve commands unchanged."""
        self.assertIsNone(self.sender.take(self.queue))
        command = DatagramRelayClearPublicKeyInput(PROFILE, CONTACT)
        self.queue.put(command)
        self.assertIs(self.sender.take(self.queue), command)
        self.assertIsNone(self.sender.take(self.queue))

    def test_consecutive_updates_collapse_to_latest_draft(self) -> None:
        """Batch queued typing for the same identity and encoding."""
        updates = [draft(text) for text in (b'a', b'ab', b'abc')]
        for update in updates:
            self.queue.put(update)
        self.assertIs(self.sender.take(self.queue), updates[-1])
        self.assertIsNone(self.sender.take(self.queue))
        self.assertEqual(self.sender.last_sent, {})

    def test_batch_stops_at_command_sync_identity_or_encoding_boundary(self) -> None:
        """Preserve FIFO order across every boundary that prevents combining edits."""
        boundaries = (DatagramRelayClearPublicKeyInput(PROFILE, CONTACT),
                      draft(b'ab', sync=True),
                      draft(b'ab', profile=nick_to_profile_pub_key('Home')),
                      draft(b'ab', contact=nick_to_contact_pub_key('Bob')),
                      draft(b'ab', encoding=PublicKeyEncoding.BASE32))
        for boundary in boundaries:
            with self.subTest(boundary=boundary):
                sender = PublicKeyInputSender()
                initial, following = draft(b'a'), draft(b'abc')
                for item in (initial, boundary, following):
                    self.queue.put(item)
                self.assertIs(sender.take(self.queue), initial)
                self.assertEqual(list(sender.pending), [boundary])
                self.assertIs(sender.take(self.queue), boundary)
                self.assertIs(sender.take(self.queue), following)
                self.assertIsNone(sender.take(self.queue))

    def test_explicit_sync_does_not_drain_following_update(self) -> None:
        """Transmit a requested synchronization before later typing."""
        sync, following = draft(b'a', sync=True), draft(b'ab')
        self.queue.put(sync)
        self.queue.put(following)
        self.assertIs(self.sender.take(self.queue), sync)
        self.assertEqual(self.queue.qsize(), 1)
        self.assertIs(self.sender.take(self.queue), following)

    def test_queue_exhaustion_during_drain_preserves_current_update(self) -> None:
        """Tolerate another consumer emptying a queue after its size was read."""
        update = draft(b'abc')
        queue = Mock()
        queue.get_nowait.side_effect = [update, Empty]
        queue.qsize.return_value = 1
        self.assertIs(self.sender.take(queue), update)
        self.assertEqual(queue.get_nowait.call_count, 2)

    def test_drain_is_bounded_by_initial_queue_size(self) -> None:
        """Leave arrivals during a drain for the next send opportunity."""
        initial, latest = draft(b'a'), draft(b'ab')
        queue = Mock()
        queue.get_nowait.side_effect = [initial, latest, draft(b'abc')]
        queue.qsize.return_value = 1
        self.assertIs(self.sender.take(queue), latest)
        self.assertEqual(queue.get_nowait.call_count, 2)

    def test_first_sync_and_encoding_change_send_complete_snapshot(self) -> None:
        """Establish a full baseline before using compact edits."""
        initial = draft(b'abc')
        self.assertIs(self.sender.prepare(initial), initial.snapshot)
        self.assertEqual(self.sender.last_sent, {})
        self.sender.complete(initial)
        for update in (draft(b'abc', sync=True), draft(b'abc', encoding=PublicKeyEncoding.BASE32)):
            with self.subTest(update=update):
                self.assertIs(self.sender.prepare(update), update.snapshot)
        self.assertIs(self.sender.last_sent[initial.identity], initial.snapshot)

    def test_unchanged_or_space_padded_input_requires_no_edit(self) -> None:
        """Treat the same visible positions as unchanged, including empty input."""
        for before, after in ((b'abc', b'abc'), (b'', b''), (b'abc', b'abc ')):
            with self.subTest(before=before, after=after):
                self.sender.complete(draft(before))
                self.assertIsNone(self.sender.prepare(draft(after)))

    def test_edit_contains_smallest_contiguous_changed_range(self) -> None:
        """Replace changed positions and erase deleted suffixes with spaces."""
        cases = ((b'abcde', b'abXde', 2, b'X'),
                 (b'abcde', b'XbcdY', 0, b'XbcdY'),
                 (b'abc', b'abcde', 3, b'de'),
                 (b'abcde', b'abc', 3, b'  '),
                 (b'abc', b'', 0, b'   '),
                 (b'', b'abc', 0, b'abc'))
        for before, after, offset, text in cases:
            with self.subTest(before=before, after=after):
                initial = draft(before)
                self.sender.complete(initial)
                edit = self.sender.prepare(draft(after))
                self.assertIsInstance(edit, DatagramRelayPublicKeyEdit)
                assert isinstance(edit, DatagramRelayPublicKeyEdit)
                self.assertEqual((edit.offset, edit.text), (offset, text))
                self.assertEqual(edit.profile_prefix, PROFILE.public_bytes_raw[:16])
                self.assertEqual(edit.contact_prefix, CONTACT.public_bytes_raw[:16])
                self.assertIs(edit.encoding, PublicKeyEncoding.BASE58)
                self.assertIs(self.sender.last_sent[initial.identity], initial.snapshot)

    def test_clear_and_delete_forget_only_the_target_draft(self) -> None:
        """Reset completed input without losing another conversation's baseline."""
        for command in (DatagramRelayClearPublicKeyInput(PROFILE, CONTACT),
                        DatagramRelayDeletePublicKey(CONTACT, PROFILE)):
            with self.subTest(command=command):
                initial = draft(b'abc')
                other   = draft(b'xyz', contact=nick_to_contact_pub_key('Bob'))
                self.sender.complete(initial)
                self.sender.complete(other)
                self.sender.forget(initial.snapshot)
                self.assertIs(self.sender.last_sent[initial.identity], initial.snapshot)
                self.sender.forget(command)
                self.sender.forget(command)
                self.assertNotIn(initial.identity, self.sender.last_sent)
                self.assertIs(self.sender.last_sent[other.identity], other.snapshot)
                self.assertIs(self.sender.prepare(initial), initial.snapshot)


if __name__ == '__main__':
    unittest.main()
