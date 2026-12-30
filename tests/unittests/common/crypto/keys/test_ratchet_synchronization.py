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

from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyContact, RatchetKeyLocal, RatchetKeyUser
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.crypto.pt_ct import (
    CommandAssemblyPacketCT,
    CommandAssemblyPacketPT,
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketUserPT,
)
from src.common.statics import KeyLength
from src.common.utils.encoding import bytes_to_int


class TestRatchetSynchronization(unittest.TestCase):
    """Exercise real encryption and decryption across successive ratchet states."""

    def test_sender_and_receiver_stay_in_sync_after_consecutive_and_dropped_packets(self) -> None:
        """Authenticate each delivered packet and leave both sides ready for the next one."""
        roles = ((RatchetKeyUser, RatchetKeyContact, MessageAssemblyPacketUserPT, MessageAssemblyPacketContactCT),
                 (RatchetKeyLocal, RatchetKeyLocal, CommandAssemblyPacketPT, CommandAssemblyPacketCT))

        for sender_type, receiver_type, plaintext_type, ciphertext_type in roles:
            for dropped_packets in (0, 2):
                with self.subTest(sender=sender_type.__name__, dropped_packets=dropped_packets):
                    sender = sender_type(b'a' * KeyLength.SYMMETRIC_KEY, RatchetState(7))
                    receiver = receiver_type(b'a' * KeyLength.SYMMETRIC_KEY, RatchetState(7))

                    for index, expected in enumerate((b'one', b'two', b'three')):
                        if index == 1:
                            for _ in range(dropped_packets):
                                sender = sender.next_key()

                        ciphertext = sender.encrypt_and_sign(plaintext_type(expected))
                        sent_state = bytes_to_int(sender.ratchet_plaintext.pt_bytes)
                        sender = sender.next_key()
                        offset = sent_state - receiver.ratchet_state.value
                        plaintext, receiver = receiver.catch_up_and_decrypt(ciphertext_type(ciphertext.ct_bytes), offset)

                        self.assertEqual(plaintext.pt_bytes, expected)
                        self.assertEqual(receiver.ratchet_state.value, sender.ratchet_state.value)
                        self.assertEqual(receiver.raw_bytes, sender.raw_bytes)
