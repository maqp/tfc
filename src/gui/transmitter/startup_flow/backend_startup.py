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

import threading

from multiprocessing import Process

from PySide6.QtCore import QObject, Signal

from src.backend.transmitter.process_log_writer import process_log_writer
from src.backend.transmitter.process_noise_generator import process_noise_command_generator, process_noise_message_generator
from src.backend.transmitter.process_scheduled_messages import process_scheduled_messages
from src.backend.transmitter.process_sender import process_sender
from src.common.exceptions import CriticalError, SerialInterfaceError
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsTCB
from src.common.queues import TxQueue
from src.database.db_contacts import ContactList
from src.database.db_emoji_favorites import EmojiFavorites
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_onion import OnionService
from src.database.db_pending_keys import PendingKeys
from src.database.db_scheduled_messages import ScheduledMessages
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.backend_and_state.window_state import TxWindow


class TransmitterStartupSignals(QObject):
    """Carry Transmitter backend startup results from the worker to the GUI thread."""
    started       = Signal(object)
    failed        = Signal(str)
    serial_failed = Signal(str)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Background backend startup                        │
# └───────────────────────────────────────────────────────────────────────────┘

class BackendStartup:
    """Start TransmitterBackend without blocking the GUI thread."""

    def __init__(self, launch_arguments: LaunchArgumentsTCB) -> None:
        """Store launch arguments needed to build backend dependencies."""
        self._launch_arguments = launch_arguments

    def start(self,
              master_key : MasterKey,
              signals    : TransmitterStartupSignals,
              ) -> None:
        """Create the backend in a daemon thread and report over Qt signals."""
        thread = threading.Thread(target = self._create_backend_in_background,
                                  args   = (master_key, signals),
                                  daemon = True)
        thread.start()

    def _create_backend_in_background(self,
                                      master_key : MasterKey,
                                      signals    : TransmitterStartupSignals,
                                      ) -> None:
        """Create Transmitter backend objects while local-test sockets may be waiting."""
        try:
            backend = self._compose_backend(master_key)
        except BaseException as error:
            # CLI-oriented dependencies can exit; report even those failures to login.
            if isinstance(error, SystemExit) and isinstance(error.__cause__, CriticalError):
                error = error.__cause__

            error_name = error.__class__.__name__
            message    = str(error)
            signals.failed.emit(f'{error_name}: {message}' if message else error_name)
            if isinstance(error, SerialInterfaceError):
                signals.serial_failed.emit(message)
            return

        signals.started.emit(backend)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Backend and worker-process bindings                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _compose_backend(self, master_key: MasterKey) -> TransmitterBackend:
        """Assemble the explicit Transmitter object graph at the GUI boundary."""
        queues   = TxQueue()
        gateway  = Gateway(self._launch_arguments)
        settings = Settings(master_key, self._launch_arguments)

        settings.require_resends = gateway.settings.require_resends
        gateway.configure_serial_notifications(settings)

        onion_service   = OnionService(master_key, settings)
        contact_list    = ContactList( master_key, settings, onion_service.profiles)
        key_store       = KeyStore(    master_key, settings, onion_service.profiles)
        local_key_db    = LocalKeyDB(  master_key, settings)
        group_list      = GroupList(   master_key, settings, contact_list, onion_service.profiles)
        message_log     = MessageLog(  master_key, settings)
        pending_keys    = PendingKeys( master_key, settings.program_id, onion_service.profiles, settings=settings)
        emoji_favorites = EmojiFavorites(master_key, settings.program_id)
        window          = TxWindow(contact_list, group_list)

        scheduled_messages = ScheduledMessages(master_key)

        process_list = [
            Process(name='sender',                 target=process_sender,                  args=(queues, settings, gateway, key_store, local_key_db)),
            Process(name='log_writer',             target=process_log_writer,              args=(queues, settings, message_log)),
            Process(name='noise_message_generator',target=process_noise_message_generator, args=(queues,)),
            Process(name='noise_command_generator',target=process_noise_command_generator, args=(queues,)),
            Process(name   = 'scheduled_messages',
                    target = process_scheduled_messages,
                    args   = (queues.scheduled_message_deadline, queues.scheduled_messages_due,
                              scheduled_messages.next_send_at())),
        ]

        return TransmitterBackend(queues                    = queues,
                                  settings                  = settings,
                                  gateway                   = gateway,
                                  contact_list              = contact_list,
                                  key_store                 = key_store,
                                  local_key_db              = local_key_db,
                                  group_list                = group_list,
                                  window                    = window,
                                  message_log               = message_log,
                                  pending_keys              = pending_keys,
                                  emoji_favorites           = emoji_favorites,
                                  scheduled_messages        = scheduled_messages,
                                  master_key                = master_key,
                                  onion_service             = onion_service,
                                  process_list              = process_list,
                                  _relay_setup_accent_color = settings.accent_color)
