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
from dataclasses import dataclass, field
from multiprocessing import Process
from time import monotonic
from typing import Optional as O
from uuid import UUID

from src.backend.transmitter.commands.management.contact_backend import ContactManagementBackend, PendingContactAddressChange
from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_backend import GroupManagementBackend
from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay, MessageLogBackend
from src.backend.transmitter.commands.management.manage_order import OrderManagementBackend
from src.backend.transmitter.commands.management.manage_profiles import ProfileManagementBackend
from src.backend.transmitter.commands.management.manage_relay_setup import PendingRelaySetup, RelaySetupBackend
from src.backend.transmitter.commands.management.manage_settings_system import SystemSettingsBackend
from src.backend.transmitter.commands.management.manage_window import WindowManagementBackend
from src.backend.transmitter.commands.security.change_master_key import (
    MasterKeyManagementBackend,
    wait_for_key_db_ack,
    wait_for_key_db_halt,
    wait_for_log_writer_halt,
)
from src.backend.transmitter.commands.security.exit_wipe import exit_tfc, wipe
from src.backend.transmitter.commands.security.local_key_setup import LocalKeySetupBackend, PendingLocalKeyExchange
from src.backend.transmitter.key_exchanges.contact_key_management import ContactKeyManagementBackend
from src.backend.transmitter.key_exchanges.hybrid_key_exchange import HybridKeyExchangeBackend
from src.backend.transmitter.key_exchanges.hybrid_key_state import PendingMLKEM1024X448Exchange
from src.backend.transmitter.key_exchanges.pre_shared_key import PendingPSKExchange, PreSharedKeyBackend, PSKContactAddDisplay
from src.backend.transmitter.process_control import ProcessControlBackend
from src.backend.transmitter.queue_packet.outbound_delivery import OutboundDeliveryBackend
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.queue_packet.scheduled_delivery import ScheduledDeliveryBackend
from src.backend.transmitter.sender.control import SenderControlBackend
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.gateway.gateway import Gateway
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
from src.database.rekeying import RekeyingError
from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.backend_and_state.window_state import TxWindow


@dataclass(slots=True)
class TransmitterBackend(OrderManagementBackend,
                         ProfileManagementBackend,
                         WindowManagementBackend,
                         SystemSettingsBackend,
                         OutboundDeliveryBackend,
                         ScheduledDeliveryBackend,
                         SenderControlBackend,
                         ProcessControlBackend,
                         MasterKeyManagementBackend,
                         MessageLogBackend,
                         ContactKeyManagementBackend,
                         PreSharedKeyBackend,
                         HybridKeyExchangeBackend,
                         GroupManagementBackend,
                         ContactManagementBackend,
                         RelaySetupBackend,
                         LocalKeySetupBackend):
    """Expose typed Transmitter operations and state to the trusted GUI."""
    queues       : TxQueue
    settings     : Settings
    gateway      : Gateway
    contact_list : ContactList
    key_store    : KeyStore
    local_key_db : LocalKeyDB
    group_list   : GroupList

    # Backend mixins use the shared window through narrower interfaces.
    # noinspection PyTypeChecker
    window: TxWindow

    message_log        : MessageLog
    pending_keys       : PendingKeys
    emoji_favorites    : EmojiFavorites
    scheduled_messages : ScheduledMessages
    master_key         : MasterKey
    onion_service      : OnionService
    process_list       : list[Process]

    _pending_local_key_exchange : O[PendingLocalKeyExchange]      = None
    _pending_relay_setup        : O[PendingRelaySetup]            = None
    _pending_mlkem1024x448      : O[PendingMLKEM1024X448Exchange] = None
    _pending_psk                : O[PendingPSKExchange]           = None

    _history_awaiting_schedule_removal : dict[UUID, MessageHistoryDisplay]               = field(default_factory=dict)
    _pending_address_changes           : dict[WindowUID, PendingContactAddressChange]    = field(default_factory=dict)
    _relay_address_codes               : dict[WindowUID, ConfirmationCode]               = field(default_factory=dict)
    _receiver_psk_import_codes         : dict[WindowUID, tuple[bytes, ConfirmationCode]] = field(default_factory=dict)
    _used_local_key_confirmation_codes : set[bytes]                                      = field(default_factory=set)
    _reported_dead_processes           : set[str]                                        = field(default_factory=set)
    _scheduled_delivery_paused         : bool                                            = False
    _packet_tracking_history_cleared   : bool                                            = False
    _relay_setup_accent_color          : str                                             = ACCENT

    _last_user_activity : float = field(default_factory=monotonic)
    _auto_lock_timeout  : int   = 0

    def note_user_activity(self) -> None:
        """Restart the inactivity timer after local keyboard or pointer input."""
        self._last_user_activity = monotonic()

    def auto_lock_due(self) -> bool:
        """Return whether the configured inactivity period has elapsed."""
        timeout = int(self.settings.auto_lock_timeout)
        if timeout != self._auto_lock_timeout:
            self._auto_lock_timeout = timeout
            self.note_user_activity()
        if timeout == 0:
            return False
        return monotonic() - self._last_user_activity >= timeout

    @property
    def has_local_key(self) -> bool:
        """Return True when a local key has already been installed."""
        return self.local_key_db.has_keyset

    @property
    def is_onion_service_delivered(self) -> bool:
        """Return True when Onion Service setup has been delivered this session."""
        return self.onion_service.is_delivered

    @property
    def onion_address(self) -> str:
        """Return the user's Onion Service address."""
        return self.onion_service.onion_addr_user

    def get_emoji_favorites(self) -> list[str]:
        """Return saved emoji sequences in the user's preferred order."""
        return self.emoji_favorites.get_favorites()

    def set_emoji_favorite(self,
                           emoji    : str,
                           favorite : bool,
                           ) -> bool:
        """Add or remove one emoji and return its confirmed favorite status."""
        favorites = self.emoji_favorites.get_favorites()
        if favorite and emoji not in favorites:
            favorites.append(emoji)
            self.emoji_favorites.set_favorites(favorites)
        elif not favorite and emoji in favorites:
            favorites.remove(emoji)
            self.emoji_favorites.set_favorites(favorites)
        return emoji in self.emoji_favorites.get_favorites()

    def move_emoji_favorite(self,
                            emoji : str,
                            index : int,
                            ) -> None:
        """Persist one favorite's new position without changing the saved membership."""
        favorites = self.emoji_favorites.get_favorites()
        if emoji not in favorites or not 0 <= index < len(favorites):
            raise ValidationError('Invalid emoji favorite move.')
        if favorites.index(emoji) == index:
            return

        favorites.remove(emoji)
        favorites.insert(index, emoji)
        self.emoji_favorites.set_favorites(favorites)

    def select_contact(self,
                       address        : str,
                       *,
                       queue_receiver : O[bool] = None,
                       ) -> ContactDisplay:
        """Select a contact and reopen its Receiver migration confirmation if pending."""
        contact = self.contact_list.get_contact_by_address_or_nick(address)
        if queue_receiver is not False and contact.receiver_migration_code is not None:
            display = WindowManagementBackend.select_contact(self, address, queue_receiver=False)
            # Receiver may already own the new window, while Transmitter still owns the old one.
            self.resend_contact_migration(contact.profile_pub_key, contact.onion_pub_key)
            return display
        return WindowManagementBackend.select_contact(self, address, queue_receiver=queue_receiver)

    def change_transmitter_master_password(self,
                                           current_password  : str,
                                           new_password      : str,
                                           progress_callback : O[Callable[[str], None]] = None,
                                           ) -> None:
        """Adapt GUI progress and replaceable dependencies to the rekey backend."""
        # Progress callbacks may process timer events while the database snapshot is being rekeyed.
        self._scheduled_delivery_paused = True
        restart_required = False
        try:
            MasterKeyManagementBackend._change_transmitter_master_password(self,
                                                                           current_password,
                                                                           new_password,
                                                                           progress_callback,
                                                                           key_store_factory     = KeyStore,
                                                                           local_key_db_factory  = LocalKeyDB,
                                                                           wait_key_store_halt   = wait_for_key_db_halt,
                                                                           wait_log_writer_halt  = wait_for_log_writer_halt,
                                                                           wait_key_store_update = wait_for_key_db_ack)
        except RekeyingError:
            restart_required = True
            self.stop_processes()
            raise
        finally:
            self._scheduled_delivery_paused = restart_required

    def _load_local_message_history(self,
                                    selection   : MessageLogSelection,
                                    msg_to_load : int,
                                    *,
                                    since       : O[int] = None,
                                    ) -> tuple[MessageHistoryDisplay, ...]:
        """Preserve the composition-root seam around the message-log database."""
        return MessageLogBackend.load_local_message_history_from(
            self,
            MessageLog(self.master_key, self.settings),
            selection,
            msg_to_load,
            since=since)

    def request_exit(self) -> None:
        """Queue TFC exit commands for Receiver and Relay."""
        exit_tfc(self.settings, self.queues, self.gateway)

    def request_wipe(self) -> None:
        """Queue TFC wipe commands for Receiver, Relay, and Transmitter."""
        wipe(self.settings, self.queues, self.gateway, confirm=False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Pre-Shared Key Workflows                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_psk_contact_add(self,
                              address   : str,
                              nick      : str,
                              password  : str,
                              directory : O[str],
                              ) -> PSKContactAddDisplay:
        """Generate PSK export material through the Transmitter-owned backend."""
        return self._begin_psk_contact_add(address,
                                           nick,
                                           password,
                                           directory)

    def synchronized_key_store(self) -> KeyStore:
        """Read the sender-owned key store after earlier updates have committed."""
        return self._synchronized_key_store()

    def complete_receiver_psk_import(self, address: str, purp_code_hex: str) -> O[ContactDisplay]:
        """Confirm Receiver import and convert the resulting contact record for the GUI."""
        contact = self.confirm_receiver_psk_import(address, purp_code_hex)
        if contact is None:
            return None

        selected_contact = self.window.contact
        if (selected_contact is not None
                and selected_contact.profile_pub_key == contact.profile_pub_key
                and selected_contact.onion_pub_key == contact.onion_pub_key):
            self.window.contact = contact

        return contact_display_from_contact(contact)

    def _queue_settings_command(self, command: SerializedCommand) -> None:
        """Adapt settings commands to the application's Receiver-command queue."""
        queue_command(self.settings, self.queues, command)
