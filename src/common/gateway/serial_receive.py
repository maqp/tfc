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

import secrets
import time

from collections import Counter, deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from queue import Empty
from typing import Optional as O, TYPE_CHECKING

from src.common.gateway.reed_solomon import ReedSolomonError, RSCodec
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.statics import DatagramHeader, Delay, FieldLength

if TYPE_CHECKING:
    import serial
    from multiprocessing import Queue, sharedctypes
    from src.common.gateway.gateway import Gateway


@dataclass(frozen=True, slots=True)
class SerialPacketCopy:
    """Carry wire bytes, their interface, and the observed receive interval.

    The reader records time.monotonic_ns() at the first observed bytes and again
    when it recognizes the complete frame after the idle timeout. The interval
    includes that timeout, not just wire transmission time. Group copies by
    their start times; completion marks when each frame became ready. Compare
    times only on the same receiving computer, independent of queue delivery.
    """
    interface               : SerialInterfaceSettings
    packet                  : bytes
    receive_started_at_ns   : int
    receive_completed_at_ns : int


@dataclass(frozen=True, slots=True)
class SerialPacketDelivery:
    """Retain validated bytes and the receive-start anchor of a delivery.

    Keep the original anchor when ignoring redundant copies so successive
    arrivals cannot extend suppression into a later deliberate resend.
    replay_until_ns is the exclusive end of the expected replay burst, based on
    the original set's duration and count; bootstrap packets use one grouping
    window. Reader timestamps determine suppression even if queue delivery lags.
    Carry this record across internal queues only after integrity validation;
    dispatchers use its type to distinguish decoded packets from raw frames.
    """
    packet                : bytes
    receive_started_at_ns : int
    replay_until_ns       : int


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Per-Bit Majority Voting                          │
# └───────────────────────────────────────────────────────────────────────────┘

def set_bit(byte_value: int, bit_index: int) -> int:
    """Set the indexed bit to one while preserving every other bit."""
    mask = 1 << bit_index
    return byte_value | mask


def majority_vote_bit(bits: Sequence[int]) -> int:
    """Choose the majority of non-empty zero/one votes, randomizing a tie."""
    one_votes  = bits.count(1)
    zero_votes = bits.count(0)
    if one_votes == zero_votes:
        return secrets.randbits(1)
    return int(one_votes > zero_votes)


def read_bit(byte_value: int, bit_index: int) -> int:
    """Return the indexed bit as zero or one, counting from the right at zero."""
    mask = 1 << bit_index
    return int(bool(byte_value & mask))


def majority_vote_byte(byte_copies: Sequence[int]) -> int:
    """Build one byte by voting on each bit of non-empty corresponding copies."""
    voted_byte = 0
    for bit_index in range(8):
        bits      = [read_bit(value, bit_index) for value in byte_copies]
        voted_bit = majority_vote_bit(bits)
        if voted_bit == 1:
            voted_byte = set_bit(voted_byte, bit_index)
    return voted_byte


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Packet Length Voting                           │
# └───────────────────────────────────────────────────────────────────────────┘

def select_common_length_packets(packets: Sequence[bytes]) -> list[bytes]:
    """Keep copies of the most popular length, randomly choosing among ties."""
    if not packets:
        raise ValueError('At least one packet copy is required for voting.')

    length_counts = Counter(len(packet) for packet in packets)
    most_votes    = max(length_counts.values())

    winning_lengths = [length for length, count in length_counts.items() if count == most_votes]

    if len(winning_lengths) == 1:
        selected_length = winning_lengths[0]
    else:
        selected_length = secrets.choice(winning_lengths)
    return [packet for packet in packets if len(packet) == selected_length]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Packet Majority Voting                          │
# └───────────────────────────────────────────────────────────────────────────┘

def majority_vote_packet_bytes(packets: Sequence[bytes]) -> bytes:
    """Select the most common copy length, then vote on each aligned bit.

    The caller must establish common transmission identity and comparable RS
    framing. Randomize ties in length popularity and in individual bit votes.
    """
    matching_packets = select_common_length_packets(packets)

    candidate = bytearray()
    for byte_index in range(len(matching_packets[0])):
        byte_copies = [packet[byte_index] for packet in matching_packets]
        voted_byte  = majority_vote_byte(byte_copies)
        candidate.append(voted_byte)
    return bytes(candidate)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Serial Reception                             │
# └───────────────────────────────────────────────────────────────────────────┘

def remember_serial_delivery(deliveries: deque[SerialPacketDelivery], delivery: SerialPacketDelivery) -> None:
    """Remember this validated transmission immediately before returning it.

    The caller owns a deque with an explicit positive maxlen, reused across
    receive calls. Append only accepted deliveries, never redundant copies.
    Evict the oldest delivery when full; copies delayed beyond that retained
    history can be delivered again. Store decoded bytes, including any packet
    number, and reader receive-start time rather than queue or delivery time.
    """
    if deliveries.maxlen is None or deliveries.maxlen == 0:
        raise ValueError('Serial delivery history must have a positive maximum length.')
    deliveries.append(delivery)


def serial_packet_was_delivered(deliveries            : Sequence[SerialPacketDelivery],
                                packet                : bytes,
                                *,
                                receive_started_at_ns : int,
                                grouping_window_ns    : int,
                                ) -> bool:
    """Check for identical validated bytes within a retained replay window.

    Compare reader receive-start times in either order because queue arrivals
    need not follow timestamp order. Use the original grouping window for earlier
    arrivals and the delivery's fixed replay deadline for later ones. Unnumbered
    bootstrap packets retain breadth-only suppression. Never refresh an existing
    anchor or deadline when a redundant copy matches; do not use wall-clock age.
    """
    if grouping_window_ns <= 0:
        raise ValueError('The serial grouping window must be positive.')

    for delivery in deliveries:
        if delivery.packet != packet:
            continue
        window_start_ns = delivery.receive_started_at_ns - grouping_window_ns
        if window_start_ns < receive_started_at_ns < delivery.replay_until_ns:
            return True
    return False


def decode_and_validate_serial_copy(gateway : 'Gateway',
                                    packet  : bytes,
                                    ) -> O[bytes]:
    """Decode individual or voted wire bytes using the shared session RS setting.

    Preserve the packet number, if present. RS success retains the existing
    acceptance rule; errors beyond its correction limit can be undetected.
    Qubes Base85 framing belongs to the separate Qubes receive path.
    """
    parity_bytes = 2 * gateway.settings.session_serial_error_correction
    if len(packet) <= parity_bytes:
        return None
    codec = RSCodec(parity_bytes)
    try:
        decoded_packet, _ = codec.decode(packet)
    except ReedSolomonError:
        return None
    return bytes(decoded_packet)


def read_serial_copy(serial_interface : 'serial.Serial',
                     settings         : SerialInterfaceSettings,
                     *,
                     receive_timeout  : float,
                     ) -> SerialPacketCopy:
    """Read packet from serial interface, retaining receive timestamps.

    Read 0..N bytes from the serial interface and add them to a bytearray
    buffer. Once read_buffer has data, return the frame when the interface
    has returned no further data for longer than receive_timeout seconds.

    Supply a port opened with timeout=0, as in Gateway.establish_serial, and
    use gateway.settings.rx_receive_timeout. The transmitter's
    tx_inter_packet_delay intentionally leaves twice that idle interval.
    Keep the polling and timeout behavior of Gateway.read_serial; nanosecond
    clock readings also supply the first-byte and frame-completion metadata.

    The caller owns the outer reconnect and interrupt-handling loop. Leave
    transport failures to it without returning a partial failed frame.
    """
    receive_timeout_ns = int(receive_timeout * 1_000_000_000)

    read_buffer = bytearray()

    receive_started_at_ns     = 0
    last_bytes_received_at_ns = 0

    while True:
        read = serial_interface.read_all()
        if read:
            observed_at_ns = time.monotonic_ns()
            if not read_buffer:
                receive_started_at_ns = observed_at_ns
            last_bytes_received_at_ns = observed_at_ns
            read_buffer.extend(read)
        else:
            if read_buffer:
                observed_at_ns = time.monotonic_ns()
                delta_ns       = observed_at_ns - last_bytes_received_at_ns
                if delta_ns > receive_timeout_ns:
                    return SerialPacketCopy(interface               = settings,
                                            packet                  = bytes(read_buffer),
                                            receive_started_at_ns   = receive_started_at_ns,
                                            receive_completed_at_ns = observed_at_ns)
            else:
                time.sleep(0.0001)


def group_serial_copies(copies             : Sequence[SerialPacketCopy],
                        *,
                        grouping_window_ns : int,
                        ) -> list[list[SerialPacketCopy]]:
    """Group completed copies by receive-start time within an explicit window.

    Sort copies by start time without changing the caller's sequence. Anchor
    each group on its earliest start; a copy at or beyond the window's end
    starts the next group. Later arrivals never extend an existing window.
    Preserve every record and both timestamps, including incomplete groups.

    These are timing candidates, not established transmission identities.
    The collector must settle missing/late copies and groups containing more
    than one frame from an interface before allowing them into a vote.
    """
    if grouping_window_ns <= 0:
        raise ValueError('The serial grouping window must be positive.')

    groups: list[list[SerialPacketCopy]] = []

    group_end_ns: O[int] = None
    for copy in sorted(copies, key=lambda record: record.receive_started_at_ns):
        if group_end_ns is None or copy.receive_started_at_ns >= group_end_ns:
            groups.append([copy])
            group_end_ns = copy.receive_started_at_ns + grouping_window_ns
        else:
            groups[-1].append(copy)
    return groups


def collect_serial_copies(copies_queue       : 'Queue[SerialPacketCopy]',
                          pending_copies     : list[SerialPacketCopy],
                          health             : 'SerialReceiveHealth',
                          *,
                          grouping_window_ns : int,
                          ) -> list[SerialPacketCopy]:
    """Collect the earliest timing candidate, retaining later copies for reuse.

    The caller owns the reader queue and a pending list reused across calls.
    Wait for the first completed copy when none is pending, then allow one
    grouping window for more records to reach the queue. Use a fixed deadline
    so continuing traffic cannot extend this wait indefinitely. Missing readers
    do not prevent returning a partial group. Empty ends a queue wait.
    Other transport and queue errors reach the caller as exceptions.

    Group by reader start timestamps, never queue receipt times. Preserve later
    groups in pending_copies and return all records in the earliest candidate.
    Copies arriving after the deadline are collected on a subsequent call;
    delivery bookkeeping must suppress already delivered transmissions.
    This bounded wait is a provisional timing policy for hardware testing,
    not proof that all readers have completed a particular transmission.
    """
    if grouping_window_ns <= 0:
        raise ValueError('The serial grouping window must be positive.')

    if not pending_copies:
        while not pending_copies:
            try:
                pending_copies.append(copies_queue.get(timeout=0.1))
            except Empty:
                health.finish_expired(time.monotonic_ns())

    deadline_ns = time.monotonic_ns() + grouping_window_ns
    while True:
        remaining_ns = deadline_ns - time.monotonic_ns()
        if remaining_ns <= 0:
            break
        try:
            copy = copies_queue.get(timeout=remaining_ns / 1_000_000_000)
        except Empty:
            break
        pending_copies.append(copy)

    groups = group_serial_copies(pending_copies, grouping_window_ns=grouping_window_ns)
    pending_copies.clear()
    for group in groups[1:]:
        pending_copies.extend(group)
    health.observe(groups[0])
    return groups[0]


def serial_packet_number(packet: bytes) -> O[int]:
    """Read a nonzero number from a packet prefix, excluding bootstrap keys."""
    if len(packet) < FieldLength.ENCODED_INTEGER:
        return None
    if packet[:FieldLength.DATAGRAM_HEADER] in (DatagramHeader.LOCAL_KEY, DatagramHeader.RELAY_BUFFER_KEY):
        return None
    number = int.from_bytes(packet[:FieldLength.ENCODED_INTEGER])
    return number if number else None


def serial_set_packet_numbers(copies     : Sequence[SerialPacketCopy],
                              *,
                              correction : int,
                              ) -> set[int]:
    """Read existing packet numbers as unvalidated replay-grouping hints.

    RS is systematic: skip each codeword's parity when reading the prefix,
    including settings where the number spans multiple codewords. Ignore short
    frames, zero counters, and recognizable unnumbered bootstrap keys. Damaged
    numbers can prevent matching; these hints never replace packet integrity
    validation.
    """
    numbers: set[int] = set()
    for copy in copies:
        parity_bytes = 2 * correction
        prefix       = bytearray()
        for offset in range(0, len(copy.packet), 255):
            codeword = copy.packet[offset:offset + 255]
            prefix.extend(codeword[:-parity_bytes])
            if len(prefix) >= FieldLength.ENCODED_INTEGER:
                break
        packet = bytes(prefix)

        number = serial_packet_number(packet)
        if number is not None:
            numbers.add(number)
    return numbers


@dataclass(slots=True)
class SerialReceiveAttempt:
    """Retain lane outcomes for one logical packet's automatic-repeat window.

    Keep only timing, identity hints, and successful lane paths. Failed wire
    bytes belong to reconstruction and are never cached by health monitoring.
    """

    packet_numbers  : set[int]
    started_at_ns   : int
    replay_until_ns : int
    completed_by_ns : int
    interfaces      : tuple[SerialInterfaceSettings, ...]
    successful      : set[str]


def serial_repeat_interval_ns(gateway            : 'Gateway',
                              copies             : Sequence[SerialPacketCopy],
                              *,
                              grouping_window_ns : int,
                              ) -> int:
    """Allow frame time, packet spacing, and a physical writer's timeout margin.

    A healthy lane can complete while another lane consumes its timeout. That
    wait delays every automatic repeat, even on the healthy lane. Local socket
    copies do not use the physical write timeout.
    """
    duration_ns = max(copy.receive_completed_at_ns - copy.receive_started_at_ns for copy in copies)
    interval_ns = duration_ns + 2 * grouping_window_ns
    if not gateway.settings.local_testing_mode:
        interval_ns += int(Delay.SERIAL_WRITE_TIMEOUT_MARGIN * 1_000_000_000)
    return interval_ns


class SerialReceiveHealth:
    """Count lane failures once per observed logical packet, across repeats."""

    def __init__(self,
                 gateway            : 'Gateway',
                 replay_count       : 'sharedctypes.Synchronized[int]',
                 grouping_window_ns : int,
                 ) -> None:
        """Retain the receiver's policy and incomplete logical attempts."""
        self.gateway            = gateway
        self.replay_count       = replay_count
        self.grouping_window_ns = grouping_window_ns

        self.attempts: list[SerialReceiveAttempt] = []

    def finish_expired(self, observed_at_ns: int) -> None:
        """Record completed attempts once, including when traffic becomes idle."""
        # Preserve failure-streak order when adjacent packets differ in length.
        for attempt in sorted(self.attempts, key=lambda record: record.started_at_ns):
            if observed_at_ns < attempt.completed_by_ns:
                break
            self.gateway.record_serial_attempt(attempt.interfaces, attempt.successful, direction='Input')
            self.attempts.remove(attempt)

    def observe(self, copies: Sequence[SerialPacketCopy]) -> None:
        """Combine lane outcomes only within the original automatic-repeat window.

        Another lane's observed transmission provides evidence for a missing
        copy. With no observed traffic at all, reception cannot infer a loss.
        Packet numbers are best-effort hints; unidentifiable frames can only
        supply breadth observations. Never prolong a window after later copies.
        """
        gateway = self.gateway
        started = min(copy.receive_started_at_ns for copy in copies)

        self.finish_expired(started)
        numbers = serial_set_packet_numbers(copies, correction=gateway.settings.session_serial_error_correction)
        attempt = next((attempt for attempt in self.attempts
                        if attempt.started_at_ns - self.grouping_window_ns < started < attempt.replay_until_ns
                        and (bool(numbers & attempt.packet_numbers)
                             or abs(started - attempt.started_at_ns) < self.grouping_window_ns)), None)
        if attempt is None:
            duration = max(copy.receive_completed_at_ns - copy.receive_started_at_ns for copy in copies)
            count    = self.replay_count.value if numbers else 1
            interval = serial_repeat_interval_ns(gateway, copies, grouping_window_ns=self.grouping_window_ns)

            replay_until = started + self.grouping_window_ns + (count - 1) * interval
            interfaces   = (gateway.local_test_input.interfaces[:] if gateway.local_test_input is not None
                            else gateway.settings.serial_interfaces)
            attempt = SerialReceiveAttempt(numbers, started, replay_until,
                                           replay_until + duration + self.grouping_window_ns,
                                           tuple(interfaces), set())
            self.attempts.append(attempt)
        for copy in copies:
            if decode_and_validate_serial_copy(gateway, copy.packet) is not None:
                attempt.successful.add(copy.interface.serial_interface)


def collect_serial_replay_sets(gateway            : 'Gateway',
                               copies_queue       : 'Queue[SerialPacketCopy]',
                               pending_copies     : list[SerialPacketCopy],
                               first_set          : Sequence[SerialPacketCopy],
                               health             : 'SerialReceiveHealth',
                               *,
                               grouping_window_ns : int,
                               ) -> Iterator[Sequence[SerialPacketCopy]]:
    """Yield the first set immediately, then lazily collect matching replay sets.

    Only request another timing group after the caller resumes this iterator.
    Match any shared existing packet-number hint, narrowing the hints after each
    match. Keep every copy in a matched set, including copies with broken headers.
    Retain an unmatched group for the next receive call and stop this attempt.
    Unreadable or inconsistent headers can lose a packet; no extra wire header
    or retransmission request is introduced.

    Bound each first-copy wait by the preceding set's longest receive duration
    plus the inter-packet delay (two grouping windows). Collection then allows
    its usual grouping window. This provisional timing budget needs hardware
    testing; it cannot guarantee recovery of dropped or arbitrarily late repeats.
    The reconstruction caller limits the number of sets consumed.
    """
    if grouping_window_ns <= 0:
        raise ValueError('The serial grouping window must be positive.')

    copies = first_set
    yield copies

    correction     = gateway.settings.session_serial_error_correction
    packet_numbers = serial_set_packet_numbers(copies, correction=correction)
    while packet_numbers:
        if not pending_copies:
            timeout_ns = serial_repeat_interval_ns(gateway, copies, grouping_window_ns=grouping_window_ns)
            try:
                copy = copies_queue.get(timeout=timeout_ns / 1_000_000_000)
            except Empty:
                return
            pending_copies.append(copy)

        copies = collect_serial_copies(copies_queue, pending_copies, health, grouping_window_ns=grouping_window_ns)
        matching_numbers = packet_numbers.intersection(serial_set_packet_numbers(copies, correction=correction))
        if not matching_numbers:
            pending_copies[:0] = copies
            return
        packet_numbers = matching_numbers
        yield copies


def serial_set_was_delivered(gateway            : 'Gateway',
                             copies             : Sequence[SerialPacketCopy],
                             deliveries         : Sequence[SerialPacketDelivery],
                             *,
                             grouping_window_ns : int,
                             ) -> bool:
    """Recognize remaining repeats without waiting for further reconstruction.

    Match existing number hints to an accepted packet inside its fixed replay
    window. Keep a set if any individually valid copy differs from that delivery;
    a corrupt hint must not hide a valid new packet. Otherwise suppress the set,
    including corrupt copies whose headers differ from the matching hint.
    Without a matching hint, leave recovery and reporting to the receive loop.
    """
    packet_numbers = serial_set_packet_numbers(copies, correction=gateway.settings.session_serial_error_correction)
    receive_started_at_ns = min(copy.receive_started_at_ns for copy in copies)

    for delivery in deliveries:
        if serial_packet_number(delivery.packet) not in packet_numbers:
            continue
        window_start_ns = delivery.receive_started_at_ns - grouping_window_ns
        if not window_start_ns < receive_started_at_ns < delivery.replay_until_ns:
            continue
        for copy in copies:
            packet = decode_and_validate_serial_copy(gateway, copy.packet)
            if packet is not None and packet != delivery.packet:
                return False
        return True
    return False


def receive_serial_packet(gateway            : 'Gateway',
                          copies_queue       : 'Queue[SerialPacketCopy]',
                          pending_copies     : list[SerialPacketCopy],
                          deliveries         : deque[SerialPacketDelivery],
                          health             : 'SerialReceiveHealth',
                          *,
                          grouping_window_ns : int,
                          replay_count       : 'sharedctypes.Synchronized[int]',
                          ) -> bytes | SerialPacketDelivery:
    """Return a validated delivery or one raw frame from an unrecoverable group.

    Reuse the caller's queue, pending list, and bounded delivery deque across
    calls. Anchor delivery on the earliest receive start in its collected group;
    individual and voted packets use the same suppression rule. Keep the packet
    number in the delivery's bytes for dispatch. If no individual or voted
    candidate validates, return the first observed wire frame for the existing
    dispatcher corruption reporting path. Never remember a failed group as a
    delivery. Ignore failed late groups whose start falls within a retained
    successful delivery's timing window, under the same timing assumptions as
    collection. Lazily supply matched replay sets to reconstruction, including
    the original set in replay_count. Snapshot the shared Automatic replay count
    after collecting the first set, so changes made while idle apply immediately.
    A count of one keeps reception breadth-only. Suppress matched remaining
    repeats before reconstruction, retaining the original delivery deadline.
    """
    delivery = None
    while delivery is None:
        # Collect copies of one transmission, retaining their undecoded bytes.
        copies = collect_serial_copies(copies_queue,
                                       pending_copies,
                                       health,
                                       grouping_window_ns=grouping_window_ns)
        if not copies:
            continue
        if serial_set_was_delivered(gateway, copies, deliveries, grouping_window_ns=grouping_window_ns):
            continue
        receive_started_at_ns = min(copy.receive_started_at_ns for copy in copies)

        # Request another matching set only after individual recovery and voting fail.
        copy_sets = collect_serial_replay_sets(gateway,
                                               copies_queue,
                                               pending_copies,
                                               copies,
                                               health,
                                               grouping_window_ns=grouping_window_ns)
        delivery = reconstruct_serial_packet(gateway, copy_sets,
                                             replay_count       = replay_count.value,
                                             grouping_window_ns = grouping_window_ns)

        # Report once per failed collection group, retaining an observed wire frame.
        if delivery is None:
            if any(abs(receive_started_at_ns - accepted.receive_started_at_ns) < grouping_window_ns
                   for accepted in deliveries):
                continue
            return copies[0].packet

        # Check identity only after integrity validation; late copies take this path too.
        if serial_packet_was_delivered(deliveries,
                                       delivery.packet,
                                       receive_started_at_ns = delivery.receive_started_at_ns,
                                       grouping_window_ns    = grouping_window_ns):
            delivery = None

    remember_serial_delivery(deliveries, delivery)
    return delivery


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Replay Reconstruction                            │
# └───────────────────────────────────────────────────────────────────────────┘

def decode_and_validate_serial_set(gateway : 'Gateway',
                                   copies  : Sequence[SerialPacketCopy],
                                   ) -> O[bytes]:
    """Try this set's individual wire copies, stopping at the first valid packet.

    Use the shared session Reed-Solomon validator. Return decoded bytes with
    any packet number retained, or None when every individual copy fails.
    Do not collect another set, vote, or change delivery history here.
    """
    for copy in copies:
        packet = decode_and_validate_serial_copy(gateway, copy.packet)
        if packet is not None:
            return packet
    return None


def majority_vote_serial_sets(copy_sets: Sequence[Sequence[SerialPacketCopy]]) -> O[bytes]:
    """Construct a wire candidate from all retained sets of one logical packet.

    Give each received copy one vote across every set, including earlier failed
    sets. Repeated interfaces across different sets are legitimate depth samples;
    repeated interfaces within one set remain ambiguous. Require at least three
    received copies; two disagreeing copies provide no majority. Reuse the
    packet-length and per-bit voting rules, including random ties, returning
    None when no candidate can be formed. Leave decoding and integrity
    validation to the orchestrator.
    """
    packets: list[bytes] = []
    for copies in copy_sets:
        interface_paths = [copy.interface.serial_interface for copy in copies]
        if len(set(interface_paths)) != len(interface_paths):
            return None
        packets.extend(copy.packet for copy in copies)

    if len(packets) < 3:
        return None
    return majority_vote_packet_bytes(packets)


def reconstruct_serial_packet(gateway            : 'Gateway',
                              copy_sets          : Iterator[Sequence[SerialPacketCopy]],
                              *,
                              replay_count       : int,
                              grouping_window_ns : int,
                              ) -> O[SerialPacketDelivery]:
    """Reconstruct one packet, requesting another set only after recovery fails.

    The caller supplies ordered sets matched to the same logical packet.
    Each set represents one transmission across the parallel diodes. Include
    the original transmission in replay_count: three permits at most three sets.
    The iterator must collect lazily; never prefetch future sets here.

    Try each new set's individual copies first, then vote across every copy
    retained so far and decode/validate the candidate. Stop at the first valid
    result. Preserve the first observed set's receive-start anchor in the result.
    Bound suppression by that set's duration plus two grouping windows per
    expected repeat. Later observations never extend this provisional hardware
    timing budget. Unnumbered bootstrap packets use one grouping window only.
    Empty sets contribute no samples. Exhausting the iterator or replay limit
    without recovery returns None. The caller owns duplicate suppression,
    delivery history, corruption reporting, and unconsumed later sets.
    """
    if replay_count < 1:
        raise ValueError('The replay count must include at least the original transmission.')
    if grouping_window_ns <= 0:
        raise ValueError('The serial grouping window must be positive.')

    received_sets: list[Sequence[SerialPacketCopy]] = []

    packet = None
    for _ in range(replay_count):
        copies = next(copy_sets, None)
        if copies is None:
            break
        if not copies:
            continue
        received_sets.append(tuple(copies))

        # Recover from this set alone before considering a cumulative vote.
        packet = decode_and_validate_serial_set(gateway, copies)
        if packet is not None:
            break

        candidate = majority_vote_serial_sets(received_sets)
        if candidate is None:
            continue
        packet = decode_and_validate_serial_copy(gateway, candidate)
        if packet is not None:
            break

    if packet is None:
        return None

    receive_started_at_ns = min(copy.receive_started_at_ns for copy in received_sets[0])
    replay_until_ns       = receive_started_at_ns + grouping_window_ns

    if serial_packet_number(packet) is not None:
        interval_ns = serial_repeat_interval_ns(gateway, received_sets[0], grouping_window_ns=grouping_window_ns)
        replay_until_ns += (replay_count - 1) * interval_ns

    return SerialPacketDelivery(packet, receive_started_at_ns, replay_until_ns)
