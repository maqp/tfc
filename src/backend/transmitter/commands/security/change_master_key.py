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

import contextlib
import io
import time

from collections.abc import Callable
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import raise_if_traffic_masking, SoftError
from src.common.statics import KeyDBMgmt, LogWriterMgmt, RxCommand
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_pending_keys import PendingKeys
from src.database.rekeying import RekeyingError

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_emoji_favorites import EmojiFavorites
    from src.database.db_groups import GroupList
    from src.database.db_logs import MessageLog
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import OnionService
    from src.database.db_scheduled_messages import ScheduledMessages
    from src.database.db_settings import Settings


REKEY_ACK_TIMEOUT     = 60.0
REKEY_ACK_TIMEOUT_LOG = 10*60.0  # Log file may get large. Give it 10 minutes.


class RekeyableDatabase(Protocol):
    """Expose staging under a replacement master key and migration ID."""

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Write a verified temporary database under the replacement key."""
        ...


class MasterKeyManagementBackend:
    """Own authentication and coordinated Transmitter database rekeying."""

    settings           : 'Settings'
    queues             : 'TxQueue'
    contact_list       : 'ContactList'
    group_list         : 'GroupList'
    local_key_db       : LocalKeyDB
    master_key         : 'MasterKey'
    message_log        : 'MessageLog'
    onion_service      : 'OnionService'
    pending_keys       : PendingKeys
    emoji_favorites    : 'EmojiFavorites'
    scheduled_messages : 'ScheduledMessages'

    def queue_receiver_master_password_change(self) -> None:
        """Queue Receiver-side master password change."""
        raise_if_traffic_masking(self.settings)
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.CH_MASTER_KEY))

    def queue_receiver_lock_screen(self) -> None:
        """Queue an encrypted Receiver lock-screen command."""
        queue_command(self.settings, self.queues, SerializedCommand(RxCommand.LOCK_SCREEN))

    def authenticate_master_password(self, password: str) -> bool:
        """Return whether plaintext matches the current Transmitter master key."""
        with contextlib.redirect_stdout(io.StringIO()):
            return self.master_key.authenticate_password(password)

    def authenticate_log_access(self, password: str) -> bool:
        """Return whether the supplied password authorizes log access."""
        return self.authenticate_master_password(password)

    def _change_transmitter_master_password(self,
                                            current_password       : str,
                                            new_password           : str,
                                            progress_callback      : O[Callable[[str], None]]       = None,
                                            *,
                                            key_store_factory      : O[Callable[..., KeyStore]]     = None,
                                            local_key_db_factory   : O[Callable[..., LocalKeyDB]]   = None,
                                            wait_key_store_halt    : O[Callable[['TxQueue'], None]] = None,
                                            wait_log_writer_halt   : O[Callable[['TxQueue'], None]] = None,
                                            wait_key_store_update  : O[Callable[['TxQueue'], None]] = None,
                                            wait_log_writer_update : O[Callable[['TxQueue'], None]] = None,
                                            ) -> None:
        """Authenticate, stage, and commit a recoverable Transmitter database rekey."""
        raise_if_traffic_masking(self.settings)
        if not self.authenticate_log_access(current_password):
            raise RuntimeError('Invalid current password')

        key_store_factory      = key_store_factory      or KeyStore
        local_key_db_factory   = local_key_db_factory   or LocalKeyDB
        wait_key_store_halt    = wait_key_store_halt    or wait_for_key_db_halt
        wait_log_writer_halt   = wait_log_writer_halt   or wait_for_log_writer_halt
        wait_key_store_update  = wait_key_store_update  or wait_for_key_db_ack
        wait_log_writer_update = wait_log_writer_update or wait_for_log_writer_key_update

        def report(message: str) -> None:
            """Publish one progress update when a sink is available."""
            if progress_callback is not None:
                progress_callback(message)

        def report_derivation(time_cost       : int,
                              memory_cost     : int,
                              parallelism     : int,
                              iteration       : int,
                              iteration_total : int,
                              ) -> None:
            """Format one Argon2 derivation progress update."""
            memory = (f'{max(1, round(memory_cost / 1024))}M'
                      if memory_cost >= 1024 else f'{memory_cost}K')
            report(f'Deriving new master key t={time_cost},m={memory},p={parallelism} '
                   f'({iteration}/{iteration_total})...')

        # Derive and cache the replacement key and login-database data. The
        # current key remains active until every database has a valid temp copy.
        with contextlib.redirect_stdout(io.StringIO()):
            self.master_key.create_replacement_key_from_password(new_password, report_derivation)

        # An interrupted preparation leaves the original login and databases active.
        rekeying = self.master_key.stage_replacement_login()

        try:
            # Halt writers before reading their current on-disk ratchet state.
            report('Synchronizing Transmitter database workers...')
            self.queues.key_store_mgmt.put((KeyDBMgmt.WAIT_FOR_SYNC,))
            wait_key_store_halt(self.queues)
            self.queues.log_writer_mgmt.put((LogWriterMgmt.WAIT_FOR_SYNC,))
            wait_log_writer_halt(self.queues)

            key_store            = key_store_factory(   self.master_key, self.settings, self.onion_service.profiles)
            local_key_db         = local_key_db_factory(self.master_key, self.settings)
            rekeyed_local_key_db = local_key_db.has_keyset

            rekey_databases: list[RekeyableDatabase] \
                = [self.contact_list, self.group_list, self.message_log, key_store]

            if rekeyed_local_key_db:
                rekey_databases.append(local_key_db)
            rekey_databases.extend((self.pending_keys, self.emoji_favorites, self.settings, self.onion_service,
                                    self.onion_service.buffer_key_db, self.scheduled_messages))

            database_total = len(rekey_databases)
            for database_number, database in enumerate(rekey_databases, start=1):
                report(f'Re-keying DB {database_number}/{database_total}')
                database.rekey_to_temp_db(self.master_key, migration_id=rekeying.migration_id)

            # The marker commits the verified set, including the staged login.
            # From here, recovery always finishes promotion instead of rolling back.
            report('Activating re-keyed databases...')
            rekeying.commit(database_total + 1)
            rekeying.complete(self.master_key.verify_rekeyed_database)
            self.master_key.replace_database_data(login_already_promoted=True)
            if rekeyed_local_key_db:
                self.local_key_db = local_key_db_factory(self.master_key, self.settings)

            report('Updating Transmitter database workers...')
            self.master_key.update_sender_key(self.queues)
            # Sender acknowledges the contact and local key stores separately.
            wait_key_store_update(self.queues)
            wait_key_store_update(self.queues)
            wait_log_writer_update(self.queues)
        except (Exception, KeyboardInterrupt, SystemExit) as error:
            # Any failure after requesting a halt makes this session unsafe to reuse.
            raise RekeyingError('Master-password change could not finish. '
                               'Close and restart Transmitter to recover.') from error


def wait_for_key_db_halt(queues: 'TxQueue') -> None:
    """Wait for the key database to acknowledge it has halted output of packets."""
    deadline = time.monotonic() + REKEY_ACK_TIMEOUT
    while not queues.key_mgmt_ack.qsize():
        if time.monotonic() >= deadline:
            raise RuntimeError('Key database did not acknowledge its halt.')
        time.sleep(0.001)
    if queues.key_mgmt_ack.get() != (KeyDBMgmt.RELEASE_WAIT,):
        raise SoftError('Error: Key database returned wrong signal.')


def wait_for_key_db_ack(queues: 'TxQueue') -> None:
    """Wait for a sender key database to acknowledge its replacement master key."""
    deadline = time.monotonic() + REKEY_ACK_TIMEOUT
    while not queues.key_mgmt_ack.qsize():
        if time.monotonic() >= deadline:
            raise RuntimeError('Sender key database did not acknowledge its replacement key.')
        time.sleep(0.001)
    queue_data = queues.key_mgmt_ack.get()
    if len(queue_data) != 2 or queue_data[0] != KeyDBMgmt.UPDATE_MASTER_KEY:
        raise SoftError('Error: Key database returned wrong signal.')


def wait_for_log_writer_halt(queues: 'TxQueue') -> None:
    """Wait for the log writer to acknowledge it has halted output."""
    deadline = time.monotonic() + REKEY_ACK_TIMEOUT
    while not queues.log_writer_ack.qsize():
        if time.monotonic() >= deadline:
            raise RuntimeError('Log writer did not acknowledge its halt.')
        time.sleep(0.001)
    if queues.log_writer_ack.get() != LogWriterMgmt.RELEASE_WAIT:
        raise SoftError('Error: Log writer returned wrong signal.')


def wait_for_log_writer_key_update(queues: 'TxQueue') -> None:
    """Wait until the log writer has installed its replacement key."""
    deadline = time.monotonic() + REKEY_ACK_TIMEOUT_LOG
    while not queues.log_writer_ack.qsize():
        if time.monotonic() >= deadline:
            raise RuntimeError('Log writer did not acknowledge its replacement key.')
        time.sleep(0.001)
    if queues.log_writer_ack.get() != LogWriterMgmt.UPDATE_MASTER_KEY:
        raise SoftError('Error: Log writer returned wrong signal.')
