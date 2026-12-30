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

import statistics
import time

from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from threading import Lock
from unittest.mock import patch

from src.common.gateway.serial_receive import decode_and_validate_serial_copy
from src.common.statics import DatagramHeader, FieldLength
from src.common.utils.io_replay import split_numbered_packet
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from src.gui.local_testing.local_testing import LocalTestMainWindow
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney
from tests.end_to_end.common.statics import User


STATIC_DELAY             = 0.2
RANDOM_DELAY             = 0.1
MESSAGE_SLOTS_PER_SAMPLE = 4


# noinspection PyProtectedMember
class MaskedGroupJourney(PreparedUsersJourney):
    """Observe the running Source-to-Relay diode while driving the regular GUI."""

    window: LocalTestMainWindow

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 working     : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Retain wire samples and the queue depth at the disable request."""
        super().__init__(side, shared, working, deadline, router_port)
        self.wire_capture = ExitStack()
        self.wire_lock    = Lock()

        self.frames     : list[tuple[float, bytes]] = []
        self.idle_sizes : dict[bytes, int]           = {}

        self.drain_start    = 0
        self.queued_at_stop = 0

    def run_command(self, command: dict[str, str]) -> None:
        """Run the wire checks alongside the standard group and file actions."""
        action  = command['action']
        actions = {
            'capture_masked_wire': self.capture_masked_wire,
            'sample_masked_wire': self.sample_masked_wire,
            'queue_masked_group_file': self.queue_masked_group_file,
            'stop_group_masking': self.stop_group_masking,
            'queue_normal_message': self.queue_normal_message,
            'check_masked_drain': self.check_masked_drain,
        }
        if action not in actions:
            super().run_command(command)
            return

        self.stage              = action
        self.last_command       = command['id']
        self.pending_id         = command['id']
        self.expected_file_name = command.get('file_name', '')
        self.expected_method    = command.get('method', '')
        self.expected_text      = command.get('text', '')
        actions[action]()

    def capture_masked_wire(self) -> None:
        """Observe actual simulator frames and forward them through the original bridge."""
        panel   = next(panel for panel in self.window._diode_panels if panel._key == 'source_to_relay')
        bridge  = panel._bridges['/dev/ttyUSB0']
        prepare = bridge._prepare_packet

        def record(packet: bytes) -> tuple[str, bytes, bool]:
            """Timestamp frames at the bridge before it relays them."""
            result = prepare(packet)
            with self.wire_lock:
                self.frames.append((time.monotonic(), result[1]))
            return result

        self.wire_capture.enter_context(patch.object(bridge, '_prepare_packet', new=record))
        self.finish_command()

    def sample_masked_wire(self) -> None:
        """Check alternating frames, group destinations, lengths, and pacing over two cycles."""
        with self.wire_lock:
            start = len(self.frames)
        end           = start + MESSAGE_SLOTS_PER_SAMPLE * 2
        idle          = self.expected_method == 'idle'
        queued_before = self.queued_file_fragments()
        if idle != (queued_before == 0):
            raise AssertionError(f'Unexpected backlog for {self.expected_method} sample: {queued_before}')

        def check_sample() -> None:
            """Compare each sample with the configured timing and idle frame lengths."""
            with self.wire_lock:
                sample = self.frames[start:end]
            command, message = DatagramHeader.COMMAND, DatagramHeader.MESSAGE
            headers: list[bytes] = []
            sizes: dict[bytes, set[int]] = {}
            recipients: list[str] = []
            for _, frame in sample:
                header, recipient = self.decode_frame(frame)
                headers.append(header)
                sizes.setdefault(header, set()).add(len(frame))
                if recipient:
                    recipients.append(recipient)

            if headers not in ([command, message] * MESSAGE_SLOTS_PER_SAMPLE,
                               [message, command] * MESSAGE_SLOTS_PER_SAMPLE):
                raise AssertionError(f'Masking did not alternate command and message frames: {headers!r}')
            members = {self.address_for(User.Bob), self.address_for(User.Chuck)}
            if set(recipients) != members or recipients[:2] != recipients[2:]:
                raise AssertionError('The masked wire did not cycle through the two group members')
            if any(len(lengths) != 1 for lengths in sizes.values()):
                raise AssertionError(f'Masking emitted inconsistent frame lengths: {sizes!r}')
            lengths_by_header = {header: next(iter(lengths)) for header, lengths in sizes.items()}
            if idle:
                self.idle_sizes = lengths_by_header
            elif lengths_by_header != self.idle_sizes:
                raise AssertionError('The queued attachment changed the idle frame lengths')

            timestamps = [timestamp for timestamp, _ in sample]
            intervals  = [second - first for first, second in zip(timestamps, timestamps[1:])]
            # A cycle also pays queue selection time. Use the median to tolerate a late bridge wakeup.
            median = statistics.median(intervals)
            if not STATIC_DELAY * 0.75 <= median <= STATIC_DELAY + RANDOM_DELAY + 0.25:
                raise AssertionError(f'Masked wire pacing is outside the configured range: {intervals!r}')
            queued_after = self.queued_file_fragments()
            if not idle and not 0 < queued_after < queued_before:
                raise AssertionError(f'Expected file fragments to move during the active sample '
                                     f'with a backlog remaining: {queued_before} -> {queued_after}')
            self.finish_command()

        self.wait('two complete masked group cycles on the diode',
                  lambda: len(self.frames) >= end, check_sample)

    def decode_frame(self, frame: bytes) -> tuple[bytes, str]:
        """Read the public header and routed contact from a real error-corrected frame."""
        relay = self.window.relay.backend
        if relay is None:
            raise AssertionError('Wire decoding requires the running Relay')
        decoded = decode_and_validate_serial_copy(relay.gateway, frame)
        if decoded is None:
            raise AssertionError('The simulator emitted an invalid serial frame')
        _, payload = split_numbered_packet(decoded)
        header     = payload[:FieldLength.DATAGRAM_HEADER]
        if header != DatagramHeader.MESSAGE:
            return header, ''
        datagram = DatagramOutgoingMessage.from_txp_rep_bytes(datetime.now(), payload[FieldLength.DATAGRAM_HEADER:])
        return header, datagram.pub_key_contact.onion_address

    def queue_masked_group_file(self) -> None:
        """Submit the prepared multi-packet attachment through the normal picker."""
        self.expected_target = 'group'
        path = Path.cwd() / self.expected_file_name
        self.open_attachment_picker(lambda: self.choose_file(path))

    def queued_file_fragments(self) -> int:
        """Count unclaimed file fragments in the live sender's masking queue."""
        backend = self.window.transmitter.backend
        if backend is None:
            raise AssertionError('File queue inspection requires the running Transmitter')
        return backend.queues.tm_file_packet.qsize()

    def stop_group_masking(self) -> None:
        """Disable masking from the UI while there are still unsent file fragments."""
        with self.wire_lock:
            self.drain_start    = len(self.frames)
            self.queued_at_stop = self.queued_file_fragments()
        if self.queued_at_stop < 2:
            raise AssertionError('The disable request needs a backlog of masked file fragments')
        self.expected_enabled = False
        self.set_traffic_masking()

    def queue_normal_message(self) -> None:
        """Queue the direct message while masked file fragments are still pending."""
        self.other        = User.David
        self.peer_address = self.address_for(self.other)
        self.click_recipient(self.peer_address)
        if not self.queued_file_fragments():
            raise AssertionError('The normal message must compete with a live masking backlog')
        self.send_marked_message()

    def check_masked_drain(self) -> None:
        """Require each queued fragment's wire slot before the first normal message to David."""
        with self.wire_lock:
            tail = self.frames[self.drain_start:]
        david = self.address_for(User.David)
        group_frames = {self.address_for(User.Bob): 0, self.address_for(User.Chuck): 0}
        for _, frame in tail:
            header, recipient = self.decode_frame(frame)
            if recipient == david:
                break
            if recipient in group_frames:
                if len(frame) != self.idle_sizes[header]:
                    raise AssertionError('A draining group frame changed size')
                group_frames[recipient] += 1
        else:
            raise AssertionError('The normal message to David did not cross the simulated diode')

        if min(group_frames.values()) < self.queued_at_stop:
            raise AssertionError(f'Normal traffic overtook the masked backlog: {group_frames!r} '
                                 f'with {self.queued_at_stop} fragments queued at disable')
        self.wire_capture.close()
        self.finish_command()
