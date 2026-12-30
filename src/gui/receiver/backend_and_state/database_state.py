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

from dataclasses import dataclass
from pathlib import Path

from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import DataDir
from src.common.utils.io import get_working_dir
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.database.rekeying import lock_database_snapshot


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class ReceiverDatabaseBundle:
    """Receiver databases opened against one active master key."""
    settings     : Settings
    contact_list : ContactList
    key_store    : KeyStore
    local_key_db : LocalKeyDB
    group_list   : GroupList
    message_log  : MessageLog
    profiles     : ProfileDirectory


class ReceiverDatabaseState:
    """Receiver database object creation and reloads."""
    launch_arguments : LaunchArgumentsTCB
    master_key       : MasterKey
    settings         : Settings
    contact_list     : ContactList
    key_store        : KeyStore
    local_key_db     : LocalKeyDB
    group_list       : GroupList
    message_log      : MessageLog
    profiles         : ProfileDirectory

    @staticmethod
    def _open_receiver_database_state(master_key       : MasterKey,
                                      launch_arguments : LaunchArgumentsTCB,
                                      ) -> ReceiverDatabaseBundle:
        """Open Receiver database objects for the GUI backend."""
        settings     = Settings        (master_key, launch_arguments)
        profiles     = ProfileDirectory(master_key, settings)
        contact_list = ContactList     (master_key, settings, profiles)
        key_store    = KeyStore        (master_key, settings, profiles)
        local_key_db = LocalKeyDB      (master_key, settings)
        group_list   = GroupList       (master_key, settings, contact_list, profiles)
        message_log  = MessageLog      (master_key, settings)

        return ReceiverDatabaseBundle(settings     = settings,
                                      contact_list = contact_list,
                                      key_store    = key_store,
                                      local_key_db = local_key_db,
                                      group_list   = group_list,
                                      message_log  = message_log,
                                      profiles     = profiles)

    def reload_database_state(self, *, include_local_key: bool = False) -> None:
        """Reload GUI-visible database state written by Receiver worker processes."""
        # Preserve process-local presence observations and the authenticated selection.
        observed_statuses   = self.profiles.observed_status_snapshot()
        selected_profile_id = self.profiles.active_profile_pub_key

        database_dir = Path(get_working_dir()) / DataDir.USER_DATA
        with lock_database_snapshot(database_dir, exclusive=False):
            # Reopen metadata and the databases that depend on it from the same commit.
            settings = Settings(self.master_key, self.launch_arguments)
            profiles = ProfileDirectory(self.master_key, settings)
            profiles.restore_observed_statuses(observed_statuses)

            if selected_profile_id is not None and selected_profile_id in profiles.profile_pub_keys():
                profiles.select_profile(selected_profile_id)

            contact_list = ContactList(self.master_key, settings, profiles)
            # The output worker owns pending ratchet writes during live refresh.
            key_store = KeyStore(self.master_key, settings, profiles, recover_pending_write=False)

            local_key_db = LocalKeyDB(self.master_key, settings) if include_local_key else self.local_key_db
            group_list   = GroupList(self.master_key, settings, contact_list, profiles)
            message_log  = MessageLog(self.master_key, settings)

        # Publish only a complete replacement, so failed reloads leave recovery a coherent backend.
        self.settings     = settings
        self.profiles     = profiles
        self.contact_list = contact_list
        self.key_store    = key_store
        self.local_key_db = local_key_db
        self.group_list   = group_list
        self.message_log  = message_log
