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

from collections import deque
from dataclasses import dataclass
from queue import Empty
from typing import Optional as O, TYPE_CHECKING

from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit

if TYPE_CHECKING:
    from multiprocessing import Queue

    from src.common.types_compound import RelayPacketQueueData


@dataclass(frozen=True, slots=True)
class PublicKeyInputUpdate:
    """Carry the latest complete draft to the sender without doing serial I/O."""

    snapshot : DatagramRelayPartialMLKEM1024X448PublicKey
    sync     : bool

    @property
    def identity(self) -> tuple[bytes, bytes]:
        """Return the complete profile/contact identity used for local batching."""
        return self.snapshot.profile_pub_key.public_bytes_raw, self.snapshot.onion_pub_key_contact.public_bytes_raw


class PublicKeyInputSender:
    """Batch consecutive draft updates without crossing commands or explicit syncs."""

    def __init__(self) -> None:
        """Start with no transmitted input and no deferred queue boundary."""
        self.pending   : deque['RelayPacketQueueData']                                         = deque()
        self.last_sent : dict[tuple[bytes, bytes], DatagramRelayPartialMLKEM1024X448PublicKey] = {}

    def take(self, queue: 'Queue[RelayPacketQueueData]') -> 'O[RelayPacketQueueData]':
        """Take one queued item, combining consecutive edits for the same input."""
        try:
            item = self.pending.popleft() if self.pending else queue.get_nowait()
        except Empty:
            return None

        if not isinstance(item, PublicKeyInputUpdate) or item.sync:
            return item

        # Bound each drain to the updates already queued so typing cannot starve output.
        for _ in range(queue.qsize()):
            try:
                following = queue.get_nowait()
            except Empty:
                break
            if (isinstance(following, PublicKeyInputUpdate)
                    and not following.sync
                    and following.identity == item.identity
                    and following.snapshot.encoding == item.snapshot.encoding):
                item = following
            else:
                self.pending.append(following)
                break
        return item

    def prepare(self,
                update: PublicKeyInputUpdate,
                ) -> O[DatagramRelayPartialMLKEM1024X448PublicKey | DatagramRelayPublicKeyEdit]:
        """Build a snapshot or the smallest contiguous changed range."""
        current  = update.snapshot
        previous = self.last_sent.get(update.identity)
        if update.sync or previous is None or previous.encoding != current.encoding:
            return current

        length   = max(len(previous.partial_key), len(current.partial_key))
        old_text = previous.partial_key.ljust(length)
        new_text = current.partial_key.ljust(length)
        start    = 0
        while start < length and old_text[start] == new_text[start]:
            start += 1
        if start == length:
            return None

        end = length
        while end > start and old_text[end - 1] == new_text[end - 1]:
            end -= 1
        return DatagramRelayPublicKeyEdit(update.identity[0][:16],
                                          update.identity[1][:16],
                                          current.encoding,
                                          start,
                                          new_text[start:end])

    def complete(self, update: PublicKeyInputUpdate) -> None:
        """Advance only to the immutable snapshot whose transmission completed."""
        self.last_sent[update.identity] = update.snapshot

    def forget(self, datagram: object) -> None:
        """Forget input after a clear or completed key exchange."""
        if isinstance(datagram, (DatagramRelayClearPublicKeyInput, DatagramRelayDeletePublicKey)):
            contact = (datagram.contact_pub_key if isinstance(datagram, DatagramRelayClearPublicKeyInput)
                       else datagram.onion_pub_key_contact)

            identity = datagram.profile_pub_key.public_bytes_raw, contact.public_bytes_raw
            self.last_sent.pop(identity, None)
