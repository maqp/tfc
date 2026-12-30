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

from collections.abc import Callable
from time import perf_counter_ns
from typing import Generic, Optional as O, Self, TYPE_CHECKING

from src.common.crypto.algorithms.aead import auth_and_decrypt, encrypt_and_sign
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_symmetric import CT, PT, TypedSymmetricKey
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.crypto.pt_ct import (
    CommandAssemblyPacketCT,
    CommandAssemblyPacketPT,
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketContactPT,
    MessageAssemblyPacketUserCT,
    MessageAssemblyPacketUserPT,
    MessageHeaderUserPT,
    PassthroughFileCT,
    PassthroughFilePT,
)
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import DatagramHeader, EncodingLiteral, HashRatchet, KeyLength
from src.common.utils.validators import validate_int

if TYPE_CHECKING:
    from src.common.crypto.pt_ct import Ciphertext


class RatchetKey(TypedSymmetricKey[PT, CT], Generic[PT, CT]):
    """RatchetKey represents a forward secret symmetric key.

    Forward secrecy ensures adversaries, who collect traffic from e.g. the
    Internet backbone, or the compromised Networked Computer of the user,
    are unable to decrypt that the traffic even if they gain access to the
    current encryption keys.

    This is because the messaging system replaces the encryption keys as
    often as possible with ones that do not decrypt older messages.

    In TFC the forward secrecy providing mechansim is a BLAKE2b based hash
    ratchet, also known as the SCIMP Ratchet.[1] Hash ratchets are widely
    used, usually as part of double-ratchet protocols, such as the one in
    Signal.[2]

    Hash ratchet works by running the most recently used message key through
    the BLAKE2b cryptographic hash function. Cryptographic hash functions
    have a property called `preimage resistance`, that makes obtaining the
    previous key from current key computationally infeasible, even with a
    supercomputer or quantum computer.

    To ensure the hash ratchet does not fall into a short cycle of keys, the
    hash ratchet counter (harac for short), that is a non-repeating value,
    is used as an additional input when deriving the next key.

    [1] https://netzpolitik.org/wp-upload/SCIMP-paper.pdf (pp. 17-18)
    [2] https://signal.org/blog/advanced-ratcheting/
    """

    def __init__(self,
                 key_bytes     : bytes,
                 ratchet_state : RatchetState,
                 ) -> None:
        """Create a new RatchetKey object."""
        super().__init__(key_bytes)
        self.__ratchet_state = ratchet_state

    @staticmethod
    def _derive_next_key(key_bytes: bytes, ratchet_state: RatchetState) -> bytes:
        """Derive the next key in the hash ratchet."""
        return blake2b(key_bytes + ratchet_state.serialize(), digest_size=KeyLength.SYMMETRIC_KEY)

    def next_key(self) -> Self:
        """Return the next RatchetKey object."""
        next_ratchet_state = self.__ratchet_state.increment()
        next_key_bytes     = self._derive_next_key(self.raw_bytes, self.__ratchet_state)
        return self.__class__(next_key_bytes, next_ratchet_state)

    @classmethod
    def benchmark_catchup(cls, iterations: int) -> int:
        """Measure ratchet derivation in nanoseconds using a dummy key."""
        key_bytes = bytes(KeyLength.SYMMETRIC_KEY)
        started   = perf_counter_ns()
        for counter in range(iterations):
            key_bytes = cls._derive_next_key(key_bytes, RatchetState(counter))
        return perf_counter_ns() - started

    def __catch_up(self,
                   offset     : int,
                   max_offset : int,
                   progress   : O[Callable[[int], None]],
                   ) -> tuple[bytes, int]:
        """Catch up with the state of Transmitter Program's ratchet.

        Data diodes do not have an ACK signal to let the sending side know data was
        received correctly, ans so, they are not reliable data transmission gateways.

        Thus, when a packet is dropped, unless TFC's retransmission mechanisms are
        used, the packet may be lost for good. In such situations, the Transmitter
        Program will use the next key for the next packet, and Receiver Program will
        encounter a packet with hash ratchet state value that's ahead of what it is
        expecting.

        In these situations, the ratchet state must simply advance past the expected
        key, making the lost packet undecryptable in the future to catch up with the
        sender's hash ratchet state. This is what this method does.
        """
        try:
            validate_int(offset, label='offset', min_value=0, max_value=max_offset)
        except ValidationError:
            # Output is disabled to not litter Receiver Program with false positives when autoreplaying older packets.
            raise SoftError('Message key had invalid offset.', output=False)

        purp_key_bytes     = self.raw_bytes
        cur_ratchet_state  = self.__ratchet_state.value
        purp_ratchet_state = cur_ratchet_state + offset

        if purp_ratchet_state >= EncodingLiteral.MAX_INT:
            RatchetState.validate_value(purp_ratchet_state + 1)

        for batch_start in range(cur_ratchet_state, purp_ratchet_state, HashRatchet.CATCHUP_POLL_INTERVAL):
            batch_end = min(batch_start + HashRatchet.CATCHUP_POLL_INTERVAL, purp_ratchet_state)
            for harac_value in range(batch_start, batch_end):
                purp_key_bytes = self._derive_next_key(purp_key_bytes, RatchetState(harac_value))
            if progress is not None:
                progress(batch_end - cur_ratchet_state)

        return purp_key_bytes, purp_ratchet_state

    def catch_up_and_decrypt(self,
                             nonce_ct_tag : CT,
                             offset       : int                      = 0,
                             *,
                             max_offset   : int                      = HashRatchet.MAX_CATCHUP_OFFSET,
                             progress     : O[Callable[[int], None]] = None,
                             ) -> tuple[PT, Self]:
        """Auth and decrypt forward secret packet and return the next usable ratchet key."""
        plaintext, next_ratchet_key = self._decrypt_at_offset(nonce_ct_tag, offset, max_offset=max_offset, progress=progress)
        return self.PLAINTEXT_TYPE(plaintext), next_ratchet_key

    def _decrypt_at_offset(self,
                           ciphertext : 'Ciphertext',
                           offset     : int,
                           *,
                           ad         : bytes                    = b'',
                           max_offset : int                      = HashRatchet.MAX_CATCHUP_OFFSET,
                           progress   : O[Callable[[int], None]] = None,
                           ) -> tuple[bytes, Self]:
        """Decrypt at the requested ratchet position before deriving the next key."""
        purp_key_bytes, purp_ratchet_state = self.__catch_up(offset, max_offset, progress)
        plaintext = auth_and_decrypt(nonce_ct_tag = ciphertext.ct_bytes,
                                     key          = purp_key_bytes,
                                     ad           = ad)

        # If decryption succeeds, we know the purported ratchet state is the new current one.
        cur_ratchet_state  = RatchetState(purp_ratchet_state)
        next_key_bytes     = self._derive_next_key(purp_key_bytes, cur_ratchet_state)
        next_ratchet_state = cur_ratchet_state.increment()
        next_ratchet_key   = self.__class__(next_key_bytes, next_ratchet_state)

        return plaintext, next_ratchet_key

    @property
    def ratchet_state(self) -> RatchetState:
        """Get the ratchet state."""
        return self.__ratchet_state

    @property
    def ratchet_plaintext(self) -> MessageHeaderUserPT:
        """Get the ratchet plaintext for header encryption."""
        return MessageHeaderUserPT(self.__ratchet_state.serialize())


class RatchetKeyUser(RatchetKey[MessageAssemblyPacketUserPT, MessageAssemblyPacketUserCT]):
    """The forward secret ratchet key that encrypts/decrypts messages/files sent to contact."""
    PLAINTEXT_TYPE  = MessageAssemblyPacketUserPT
    CIPHERTEXT_TYPE = MessageAssemblyPacketUserCT


class RatchetKeyContact(RatchetKey[MessageAssemblyPacketContactPT, MessageAssemblyPacketContactCT]):
    """The forward secret ratchet key that decrypts messages/files from contact."""
    PLAINTEXT_TYPE  = MessageAssemblyPacketContactPT
    CIPHERTEXT_TYPE = MessageAssemblyPacketContactCT


class RatchetKeyLocal(RatchetKey[CommandAssemblyPacketPT, CommandAssemblyPacketCT]):
    """The forward secret local key that encrypts/decrypts commands from Transmitter to Receiver Program."""
    PLAINTEXT_TYPE  = CommandAssemblyPacketPT
    CIPHERTEXT_TYPE = CommandAssemblyPacketCT

    def encrypt_passthrough_file(self, plaintext: PassthroughFilePT) -> PassthroughFileCT:
        """Bind file ciphertext to its datagram type to prevent command substitution."""
        ciphertext = encrypt_and_sign(plaintext.pt_bytes, self.raw_bytes, ad=DatagramHeader.PASSTHROUGH_FILE)
        return PassthroughFileCT(ciphertext)

    def decrypt_passthrough_file(self, ciphertext: PassthroughFileCT, offset: int) -> tuple[PassthroughFilePT, Self]:
        """Authenticate the file at the requested local ratchet position."""
        plaintext, next_ratchet_key = self._decrypt_at_offset(ciphertext, offset, ad=DatagramHeader.PASSTHROUGH_FILE)
        return PassthroughFilePT(plaintext), next_ratchet_key
