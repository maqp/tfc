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

from queue import Empty
from typing import Callable, Optional as O, TypeAlias

from src.common.queues import RxQueue
from src.common.statics import ReceiverOutputMgmt
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying, RekeyingError

_ReceiverRekeyDatabase: TypeAlias = ContactList | KeyStore | GroupList | Settings | MessageLog | LocalKeyDB | ProfileDirectory


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverMasterPasswordBackend:
    """Receiver master-password database rekey operations."""

    OUTPUT_SYNC_TIMEOUT_SECONDS = 30.0

    queues       : RxQueue
    master_key   : MasterKey
    contact_list : ContactList
    key_store    : KeyStore
    group_list   : GroupList
    settings     : Settings
    message_log  : MessageLog
    profiles     : ProfileDirectory
    local_key_db : LocalKeyDB

    def pause_receiver_output(self) -> None:
        """Pause the database-owning output worker at a safe loop boundary."""
        self.queues.receiver_output_mgmt.put((ReceiverOutputMgmt.WAIT_FOR_SYNC,))
        self._wait_for_receiver_output_ack(ReceiverOutputMgmt.WAIT_FOR_SYNC)

    def resume_receiver_output(self) -> None:
        """Install the active key in the output worker and resume processing."""
        self.queues.receiver_output_mgmt.put(
            (ReceiverOutputMgmt.UPDATE_MASTER_KEY, self.master_key.active_rekeying_key())
        )
        self._wait_for_receiver_output_ack(ReceiverOutputMgmt.UPDATE_MASTER_KEY)

    def _wait_for_receiver_output_ack(self, expected: ReceiverOutputMgmt) -> None:
        """Bound the acknowledgement wait and release a pause that times out."""
        deadline = time.monotonic() + self.OUTPUT_SYNC_TIMEOUT_SECONDS
        while True:
            timeout = max(0.0, deadline - time.monotonic())
            try:
                signal = self.queues.receiver_output_ack.get(timeout=timeout)
            except Empty as exc:
                if expected == ReceiverOutputMgmt.WAIT_FOR_SYNC:
                    # The queued pause can still reach the worker after this timeout.
                    # Resolve its resume acknowledgement before allowing another change.
                    try:
                        self.resume_receiver_output()
                    except (OSError, RuntimeError, SystemExit, ValueError) as error:
                        raise RekeyingError('Receiver output could not resume after a pause timeout. '
                                           'Log in again to restart Receiver workers.') from error

                raise RuntimeError(f'Receiver output worker did not acknowledge {expected}.') from exc

            if signal == expected:
                return
            if expected == ReceiverOutputMgmt.UPDATE_MASTER_KEY and signal == ReceiverOutputMgmt.WAIT_FOR_SYNC:
                continue
            raise RuntimeError(f'Receiver output worker returned unexpected acknowledgement {signal!r}.')

    def change_receiver_master_password(self,
                                        current_password : str,
                                        new_password     : str,
                                        progress_callback: O[Callable[[str], None]] = None,
                                        ) -> None:
        """Change Receiver master password using GUI-provided passwords."""
        if not self.master_key.authenticate_password(current_password):
            raise RuntimeError('Invalid current password')

        self._derive_replacement_key(new_password, progress_callback)

        rekey_databases = self._receiver_rekey_databases()
        rekeying        = self.master_key.stage_replacement_login()

        self._stage_rekeyed_databases(rekey_databases, rekeying, progress_callback)
        self._activate_rekeyed_databases(rekey_databases, rekeying, progress_callback)

    def _derive_replacement_key(self,
                                new_password      : str,
                                progress_callback : O[Callable[[str], None]],
                                ) -> None:
        """Derive the replacement key while reporting memory-hard KDF progress."""

        def report_derivation(time_cost       : int,
                              memory_cost     : int,
                              parallelism     : int,
                              iteration       : int,
                              iteration_total : int,
                              ) -> None:
            """Report on derivation parameters."""
            memory = (f'{round(memory_cost / 1024)}M'
                      if memory_cost >= 1024 else f'{memory_cost}K')
            if progress_callback is not None:
                progress_callback(f'Deriving new master key t={time_cost},m={memory},p={parallelism} '
                                  f'({iteration}/{iteration_total})...')

        with contextlib.redirect_stdout(io.StringIO()):
            self.master_key.create_replacement_key_from_password(new_password, report_derivation)

    def _receiver_rekey_databases(self) -> list[_ReceiverRekeyDatabase]:
        """Return every Receiver database bound to the active master key."""
        databases: list[_ReceiverRekeyDatabase] = [
            self.contact_list,
            self.key_store,
            self.group_list,
            self.settings,
            self.message_log,
            self.profiles,
        ]
        if self.local_key_db.has_keyset:
            databases.append(self.local_key_db)

        return databases

    def _stage_rekeyed_databases(self,
                                 databases         : list[_ReceiverRekeyDatabase],
                                 rekeying          : DatabaseRekeying,
                                 progress_callback : O[Callable[[str], None]],
                                 ) -> None:
        """Write every Receiver database under the replacement key in temporary storage."""
        database_total = len(databases)
        for database_number, database in enumerate(databases, start=1):
            if progress_callback is not None:
                progress_callback(f'Re-keying DB {database_number}/{database_total}')
            database.rekey_to_temp_db(self.master_key, migration_id=rekeying.migration_id)

    def _activate_rekeyed_databases(self,
                                    databases         : list[_ReceiverRekeyDatabase],
                                    rekeying          : DatabaseRekeying,
                                    progress_callback : O[Callable[[str], None]],
                                    ) -> None:
        """Commit the verified set and require startup recovery if activation fails."""
        if progress_callback is not None:
            progress_callback('Activating re-keyed databases...')
        try:
            rekeying.commit(len(databases) + 1)
            rekeying.complete(self.master_key.verify_rekeyed_database)
            self.master_key.replace_database_data(login_already_promoted=True)
        except (Exception, KeyboardInterrupt, SystemExit) as error:
            # A commit failure may already have persisted the marker. Never resume
            # old-key writers over files that startup recovery will promote.
            raise RekeyingError('Master-password change could not finish. '
                               'Log in again to recover Receiver databases.') from error
