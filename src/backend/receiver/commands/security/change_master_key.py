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

from datetime import datetime
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.common.exceptions import SoftError
from src.common.types_custom import BoolReplaceDB
from src.database.rekeying import RekeyingError

if TYPE_CHECKING:
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_logs import MessageLog
    from src.database.db_masterkey import MasterKey
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


class RekeyableDatabase(Protocol):
    """Expose the common temporary-rekey operation used by master-key rotation."""

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Write this database encrypted under the replacement master key."""
        ...


def change_master_key(msg_log      : 'MessageLog',
                      ts           : datetime,
                      window_list  : 'WindowList',
                      contact_list : 'ContactList',
                      group_list   : 'GroupList',
                      settings     : 'Settings',
                      master_key   : 'MasterKey',
                      key_store    : 'KeyStore',
                      local_key_db : 'LocalKeyDB',
                      profiles     : 'ProfileDirectory',
                      queues       : 'O[RxQueue]' = None,
                      ) -> None:
    """Prompt the user for a new master password and derive a new master key from that."""
    if queues is not None and window_list.gui_message_queue is not None:
        queues.receiver_master_password_change_requests.put(True)
        return

    if not master_key.authenticate_action():
        raise SoftError('Error: Invalid password.', clear_after=True, clear_delay=1, padding_top=2)

    # Create new master key but do not store new master key data into any database.
    master_key.new_master_key(replace=BoolReplaceDB(False))
    rekeying = master_key.stage_replacement_login()

    # Rekey data to temp database
    rekey_databases: list[RekeyableDatabase] = [contact_list, key_store, group_list, settings, msg_log, profiles]
    if local_key_db.has_keyset:
        local_key_db.rekey_to_temp_db(master_key, migration_id=rekeying.migration_id)
        rekey_databases.append(local_key_db)

    for db in rekey_databases:
        if db is local_key_db:
            continue
        db.rekey_to_temp_db(master_key, migration_id=rekeying.migration_id)

    # Commit only after every replacement, including the login record, is verified.
    # Startup completes a committed set before opening any Receiver database.
    try:
        rekeying.commit(len(rekey_databases) + 1)
        rekeying.complete(master_key.verify_rekeyed_database)
        master_key.replace_database_data(login_already_promoted=True)
    except (Exception, KeyboardInterrupt, SystemExit) as error:
        # The output loop must not catch an interruption and resume old-key writes.
        raise RekeyingError('Master-password change could not finish. '
                           'Restart Receiver to recover its databases.') from error

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, 'Changed Receiver master password.')
