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
from dataclasses import dataclass, field
from datetime import datetime
from multiprocessing.queues import Queue
from queue import Empty
from time import monotonic
from typing import cast, Optional as O, TYPE_CHECKING

import nacl.exceptions

from src.common.crypto.keys.keys_symmetric import HeaderKeyLocal, LocalKeyProtectionKey, MessageKeyLocal
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, KeyLength, LocalKeyDBMgmt, ReceiverLimits
from src.common.utils.strings import separate_headers

if TYPE_CHECKING:
    from src.common.queues import RxQueue
    from src.database.db_local_key import LocalKeyDB
    from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey


@dataclass(slots=True)
class LocalKeyDatagramCache:
    """Keep one candidate, imported LKPK hashes, and bounded recent ciphertext history."""

    buffer          : dict[datetime, 'DatagramReceiverLocalKey'] = field(default_factory=dict)
    lkpk_hashes     : set[LKPKHash]                              = field(default_factory=set)
    datagram_hashes : set[bytes]                                 = field(default_factory=set)

    _datagram_history: deque[tuple[float, bytes]] = field(default_factory=deque, init=False)

    _imported_datagram_hash: O[bytes] = field(default=None, init=False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def cache_from_queue(self, queue: Queue['DatagramReceiverLocalKey']) -> bool:
        """Cache a bounded batch of local-key datagrams, keeping only the newest candidate."""
        self._expire_datagram_hashes()

        latest_datagram_before = self.latest_datagram()
        latest_hash_before     = latest_datagram_before.datagram_hash if latest_datagram_before is not None else None

        # Bound GUI work even if the producer continuously refills the already bounded input queue.
        for _ in range(ReceiverLimits.DATAGRAM_QUEUE_SIZE):
            try:
                datagram = queue.get_nowait()
            except Empty:
                break

            if self._is_known_datagram(datagram.datagram_hash):
                continue

            replaced_datagram = self.buffer.get(datagram.ts)
            if replaced_datagram is not None:
                self._remember_datagram_hash(replaced_datagram.datagram_hash)
            self.buffer[datagram.ts] = datagram
            self._discard_older_datagrams()

        latest_datagram_after = self.latest_datagram()
        return (latest_datagram_after is not None
                and latest_datagram_after.datagram_hash != latest_hash_before)

    def has_pending_datagram(self) -> bool:
        """Return True when there is a pending local-key datagram."""
        return bool(self.buffer)

    def latest_datagram(self) -> O['DatagramReceiverLocalKey']:
        """Return the newest pending local-key datagram."""
        if not self.buffer:
            return None

        return self.buffer[max(self.buffer)]

    def has_lkpk_hash(self, lkpk_hash: LKPKHash) -> bool:
        """Return True when the user entered this local key protection key before."""
        return lkpk_hash in self.lkpk_hashes

    def discard_all_pending(self) -> None:
        """Discard all pending local-key datagrams."""
        for datagram in self.buffer.values():
            self._remember_datagram_hash(datagram.datagram_hash)

        self.buffer.clear()

    def discard_imported_datagram(self,
                                  datagram  : 'DatagramReceiverLocalKey',
                                  lkpk_hash : LKPKHash,
                                  ) -> None:
        """Remember the imported candidate and clear the single pending datagram."""
        self.lkpk_hashes.add(lkpk_hash)
        if self._imported_datagram_hash is not None:
            self._remember_datagram_hash(self._imported_datagram_hash)
        self._remember_datagram_hash(datagram.datagram_hash)
        # Automatic repeats of the active key must stay inert after replay-history expiry.
        self._imported_datagram_hash = datagram.datagram_hash
        self.buffer.clear()

    def _remember_datagram_hash(self, datagram_hash: bytes) -> None:
        """Remember a discarded ciphertext within the recent replay-history budget."""
        self._expire_datagram_hashes()
        if datagram_hash in self.datagram_hashes:
            return

        if len(self._datagram_history) >= ReceiverLimits.LOCAL_KEY_HASH_HISTORY_SIZE:
            _timestamp, oldest_hash = self._datagram_history.popleft()
            self.datagram_hashes.remove(oldest_hash)

        self._datagram_history.append((monotonic(), datagram_hash))
        self.datagram_hashes.add(datagram_hash)

    def _expire_datagram_hashes(self) -> None:
        """Expire replay history using local elapsed time, never datagram timestamps."""
        cutoff = monotonic() - ReceiverLimits.LOCAL_KEY_HASH_HISTORY_TTL
        while self._datagram_history and self._datagram_history[0][0] <= cutoff:
            _timestamp, datagram_hash = self._datagram_history.popleft()
            self.datagram_hashes.remove(datagram_hash)

    def _is_known_datagram(self, datagram_hash: bytes) -> bool:
        """Return True when the datagram has already been cached or discarded."""
        return (datagram_hash == self._imported_datagram_hash
                or datagram_hash in self.datagram_hashes
                or any(datagram.datagram_hash == datagram_hash
                       for datagram in self.buffer.values()))

    def _discard_older_datagrams(self) -> None:
        """Discard pending local-key datagrams superseded by a newer one."""
        if len(self.buffer) <= 1:
            return

        latest_ts = max(self.buffer)
        for ts, datagram in list(self.buffer.items()):
            if ts == latest_ts:
                continue

            self._remember_datagram_hash(datagram.datagram_hash)
            del self.buffer[ts]


class ReceiverLocalKeyBackend:
    """GUI-facing local-key datagram cache and import operations."""
    queues                   : 'RxQueue'
    local_key_db             : 'LocalKeyDB'
    local_key_datagram_cache : LocalKeyDatagramCache

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def has_local_key(self) -> bool:
        """Return True when Receiver already has a delivered local key."""
        return bool(self.local_key_db.has_keyset)

    def cache_pending_local_key_datagrams(self) -> bool:
        """Move pending local-key datagrams from the worker queue to GUI storage."""
        self.local_key_datagram_cache.cache_from_queue(self.queues.datagram_local_keys)
        return self.local_key_datagram_cache.has_pending_datagram()

    def cache_newer_pending_local_key_datagram(self) -> bool:
        """Return True when a newer local-key datagram superseded current input."""
        return self.local_key_datagram_cache.cache_from_queue(self.queues.datagram_local_keys)

    def discard_pending_local_key_datagrams(self) -> None:
        """Discard pending local-key ciphertexts that the user declined to import."""
        self.cache_pending_local_key_datagrams()
        self.local_key_datagram_cache.discard_all_pending()

    def import_local_key(self, encoded_local_key_protection_key: str) -> str:
        """Decrypt a pending local-key datagram with the user-entered LKPK."""
        self.cache_pending_local_key_datagrams()

        if not self.local_key_datagram_cache.has_pending_datagram():
            raise ValueError('Waiting for local key data from Transmitter.')

        key_digits = ''.join(encoded_local_key_protection_key.split())
        if len(key_digits) != CryptoVarLength.ENCODED_B10_LKPK:
            raise ValueError('Enter all 87 decimal digits.')

        try:
            local_key_protection_key = LocalKeyProtectionKey.from_base10(key_digits)
        except (ValueError, ValidationError) as exc:
            raise ValueError('Checksum error - Check that the entered key is correct.') from exc

        lkpk_hash = LKPKHash.from_local_key_protection_key(local_key_protection_key)

        current_key_reused = self.local_key_db.has_keyset and self.local_key_db.lkpk_hash == lkpk_hash
        if current_key_reused or self.local_key_datagram_cache.has_lkpk_hash(lkpk_hash):
            raise ValueError('Entered an old local key protection key.')

        # Queue draining leaves exactly one candidate; never try a superseded keyset.
        datagram = cast('DatagramReceiverLocalKey', self.local_key_datagram_cache.latest_datagram())
        try:
            local_key_data = local_key_protection_key.auth_and_decrypt(datagram.local_key_ct)
        except (nacl.exceptions.CryptoError, ValidationError) as exc:
            raise ValueError('Incorrect local key protection key.') from exc

        return self._install_local_key_datagram(datagram, lkpk_hash, local_key_data.pt_bytes).hr_code

    def _install_local_key_datagram(self,
                                    datagram       : 'DatagramReceiverLocalKey',
                                    lkpk_hash      : LKPKHash,
                                    local_key_data : bytes,
                                    ) -> ConfirmationCode:
        """Store decrypted local-key material locally and update the output worker."""
        # Datagram length fixes the plaintext shape. Validate keys before replacing the active keyset.
        try:
            tx_hk_bytes, tx_mk_bytes, c_code_bytes = separate_headers(local_key_data,
                                                                      2 * [KeyLength.SYMMETRIC_KEY])

            header_key  = HeaderKeyLocal(tx_hk_bytes)
            message_key = MessageKeyLocal(tx_mk_bytes)

            confirmation_code = ConfirmationCode(c_code_bytes)
        except ValidationError as exc:
            raise RuntimeError('Invalid local key data.') from exc

        # Persist the LKPK hash so re-entering the current protection key is rejected after restart.
        self.local_key_db.add_local_keyset(header_key, message_key, lkpk_hash)
        self.queues.receiver_local_key_updates.put((LocalKeyDBMgmt.INSERT_ROW,
                                                    header_key,
                                                    message_key,
                                                    lkpk_hash))

        self.local_key_datagram_cache.discard_imported_datagram(datagram, lkpk_hash)
        return confirmation_code
