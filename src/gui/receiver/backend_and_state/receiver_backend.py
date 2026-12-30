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

from dataclasses import dataclass, field
from multiprocessing import Process
from typing import Self

from src.common.entities.window_uid import WindowUID
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsTCB
from src.common.queues import RxQueue
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.conversation_catalog import ReceiverConversationCatalog
from src.gui.receiver.backend_and_state.database_state import ReceiverDatabaseState
from src.gui.receiver.backend_and_state.event_drain import ReceiverEventDrain
from src.gui.receiver.backend_and_state.master_password_backend import ReceiverMasterPasswordBackend
from src.gui.receiver.backend_and_state.message_history import ReceiverMessageHistoryLoader
from src.gui.receiver.backend_and_state.process_runtime import ReceiverProcessRuntime
from src.gui.receiver.backend_and_state.profile_catalog import ReceiverProfileCatalog
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_backend import ReceiverContactPSKImportBackend
from src.gui.receiver.local_key_setup.local_key_backend import LocalKeyDatagramCache, ReceiverLocalKeyBackend


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(slots=True)
class ReceiverBackend(ReceiverEventDrain,
                      ReceiverMessageHistoryLoader,
                      ReceiverConversationCatalog,
                      ReceiverContactPSKImportBackend,
                      ReceiverMasterPasswordBackend,
                      ReceiverLocalKeyBackend,
                      ReceiverProfileCatalog,
                      ReceiverDatabaseState,
                      ReceiverProcessRuntime):
    """Database-backed state and process runtime used by the Receiver GUI."""
    launch_arguments         : LaunchArgumentsTCB
    queues                   : RxQueue
    gateway                  : Gateway
    settings                 : Settings
    contact_list             : ContactList
    key_store                : KeyStore
    local_key_db             : LocalKeyDB
    group_list               : GroupList
    message_log              : MessageLog
    profiles                 : ProfileDirectory
    master_key               : MasterKey
    process_list             : list[Process]
    local_key_datagram_cache : LocalKeyDatagramCache = field(default_factory=LocalKeyDatagramCache)
    _imported_contact_psks   : set[WindowUID]        = field(default_factory=set)

    def reload_database_state(self, *, include_local_key: bool = False) -> None:
        """Reload worker state and reset PSK import guards for replaced keysets."""
        previous_key_store = self.key_store
        previous_profiles  = self.profiles
        ReceiverDatabaseState.reload_database_state(self, include_local_key=include_local_key)
        if not self._imported_contact_psks:
            return

        # A new outgoing header key begins a new PSK exchange. Retain the guard
        # during ordinary reloads, including snapshots that precede a queued import.
        outgoing_keys: dict[WindowUID, bytes] = {}
        for profile in self.profiles.profile_pub_keys():
            for keys in self.key_store.get_keysets_for_profile(profile):
                uid = WindowUID.for_profile_contact(profile, keys.onion_pub_key_contact)
                if uid in self._imported_contact_psks:
                    outgoing_keys[uid] = keys.tx_hk.raw_bytes

        unchanged_imports: set[WindowUID] = set()
        for profile in previous_profiles.profile_pub_keys():
            for keys in previous_key_store.get_keysets_for_profile(profile):
                uid = WindowUID.for_profile_contact(profile, keys.onion_pub_key_contact)
                if uid in self._imported_contact_psks and outgoing_keys.get(uid) == keys.tx_hk.raw_bytes:
                    unchanged_imports.add(uid)
        self._imported_contact_psks.intersection_update(unchanged_imports)

    @classmethod
    def create(cls,
               launch_arguments : LaunchArgumentsTCB,
               master_key       : MasterKey
               ) -> Self:
        """Create the backend objects normally opened by Receiver Program startup."""
        databases = cls._open_receiver_database_state(master_key, launch_arguments)
        runtime   = cls._create_process_runtime(launch_arguments,
                                                databases.settings,
                                                databases.contact_list,
                                                databases.key_store,
                                                databases.local_key_db,
                                                databases.group_list,
                                                master_key,
                                                databases.message_log,
                                                databases.profiles)

        return cls(launch_arguments = launch_arguments,
                   queues           = runtime.queues,
                   gateway          = runtime.gateway,
                   settings         = databases.settings,
                   contact_list     = databases.contact_list,
                   key_store        = databases.key_store,
                   local_key_db     = databases.local_key_db,
                   group_list       = databases.group_list,
                   message_log      = databases.message_log,
                   profiles         = databases.profiles,
                   master_key       = master_key,
                   process_list     = runtime.process_list)
