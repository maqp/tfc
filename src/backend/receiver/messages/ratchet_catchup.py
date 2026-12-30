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

import time

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from queue import Empty
from typing import Optional as O, TYPE_CHECKING
from uuid import uuid4

from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyContact
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ignored

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.queues import RxQueue
    from src.database.db_settings import Settings
    from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage

    MessageDatagram = DatagramIncomingMessage | DatagramOutgoingMessage


BENCHMARK_ITERATIONS   = 100_000
NANOSECONDS_PER_SECOND = 10 ** 9


@dataclass(frozen=True, slots=True)
class RatchetCatchupRequest:
    """Ask the Receiver user to authorize work for one authenticated header."""
    request_id : bytes
    window_uid : bytes
    nick       : str
    offset     : int
    seconds    : int
    from_user  : bool


@dataclass(frozen=True, slots=True)
class RatchetCatchupProgress:
    """Report a percentage or close the popover when processing ends."""
    request_id : bytes
    percent    : O[int]


class RatchetCatchup:
    """Hold one deferred datagram and authorize only its confirmed ratchet jump."""

    def __init__(self, queues: 'RxQueue', settings: 'Settings') -> None:
        """Create the Receiver output process's catch-up state."""
        self.queues   = queues
        self.settings = settings

        self._pending      : O[tuple[RatchetCatchupRequest, 'MessageDatagram']]                     = None
        self._approved     : O[tuple[RatchetCatchupRequest, 'MessageDatagram', Callable[[], None]]] = None
        self._benchmark_ns : O[int]                                                                 = None

    def authorize(self,
                  datagram : 'MessageDatagram',
                  contact  : 'Contact',
                  offset   : int,
                  ) -> O[Callable[[int], None]]:
        """Allow bounded work or defer the packet for a user decision."""
        if self._approved is not None:
            request, approved_datagram, process_command = self._approved
            if datagram is approved_datagram and offset <= request.offset:
                return self._start_progress(request.request_id, offset, process_command)
            raise SoftError('Ratchet state changed while awaiting confirmation.', output=False)

        if offset <= self.settings.hash_ratchet_max_limit:
            return None

        if self._pending is None:
            self._request_confirmation(datagram, contact, offset)
        raise SoftError('Excessive hash ratchet offset requires confirmation.', output=False)

    def _request_confirmation(self,
                              datagram : 'MessageDatagram',
                              contact  : 'Contact',
                              offset   : int
                              ) -> None:
        """Estimate the work and publish a prompt for the deferred datagram."""
        benchmark_ns = self._benchmark_ns
        if benchmark_ns is None:
            benchmark_ns       = RatchetKeyContact.benchmark_catchup(BENCHMARK_ITERATIONS)
            self._benchmark_ns = benchmark_ns

        denominator = BENCHMARK_ITERATIONS * NANOSECONDS_PER_SECOND
        seconds     = (benchmark_ns * offset + denominator - 1) // denominator

        request = RatchetCatchupRequest(request_id = uuid4().bytes,
                                        window_uid = WindowUID.for_contact(contact).raw_bytes,
                                        nick       = contact.nick.value,
                                        offset     = offset,
                                        seconds    = seconds,
                                        from_user  = datagram.is_from_user)
        self._pending = request, datagram
        self.queues.receiver_ratchet_events.put(request)

    def discard_pending(self) -> None:
        """Drop a deferred datagram when Receiver clears its packet caches."""
        if self._pending is not None:
            request, _    = self._pending
            self._pending = None
            self.queues.receiver_ratchet_events.put(RatchetCatchupProgress(request.request_id, None))

    @contextmanager
    def approved_datagram(self, process_command: Callable[[], None]) -> Iterator[O['MessageDatagram']]:
        """Take the deferred packet if approved and close its popover on exit."""
        if self._pending is None:
            yield None
            return

        request, datagram = self._pending
        accepted          = self._take_decision(request.request_id)
        if accepted is None:
            yield None
            return

        self._pending = None
        try:
            if accepted:
                self._approved = request, datagram, process_command
            yield datagram if accepted else None
        finally:
            self._approved = None
            self.queues.receiver_ratchet_events.put(RatchetCatchupProgress(request.request_id, None))

    def _take_decision(self, request_id: bytes) -> O[bool]:
        """Read decisions for this request, ignoring obsolete ones."""
        decision = None
        while True:
            try:
                reply_id, accepted = self.queues.receiver_ratchet_decisions.get_nowait()
            except Empty:
                return decision
            if reply_id == request_id:
                decision = accepted

    def _start_progress(self,
                        request_id      : bytes,
                        offset          : int,
                        process_command : Callable[[], None],
                        ) -> Callable[[int], None]:
        """Create a progress callback that checks for cancellation between batches."""
        percent = 0

        def report(completed: int) -> None:
            """Stop before decryption if cancelled or higher-priority work arrives."""
            nonlocal percent
            if self._take_decision(request_id) is False or self._should_yield(process_command):
                raise SoftError('Hash ratchet catch-up cancelled.', output=False)

            updated_percent = completed * 100 // max(1, offset)
            if updated_percent > percent:
                percent = updated_percent
                self.queues.receiver_ratchet_events.put(RatchetCatchupProgress(request_id, percent))

        report(0)
        return report

    def _should_yield(self, process_command: Callable[[], None]) -> bool:
        """Give Receiver commands, rekeying, and automatic locking priority."""
        if self.queues.receiver_output_mgmt.qsize() or self.queues.receiver_cache_clear.qsize():
            return True

        if self.queues.datagram_commands.qsize():
            # Cover commands and unauthenticated packets leave user activity
            # unchanged. Authenticated commands may have changed the ratchet.
            last_activity = self.settings.last_user_activity
            with ignored(SoftError):
                process_command()
            if self.settings.last_user_activity != last_activity:
                return True

        timeout = self.settings.auto_lock_timeout
        return bool(timeout and time.monotonic() - self.settings.last_user_activity >= timeout)
