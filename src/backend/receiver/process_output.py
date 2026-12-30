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

import os
import sys
import time

from datetime import datetime
from functools import partial
from queue import Empty
from typing import Optional as O, TYPE_CHECKING

from src.backend.receiver.commands.handle_command_datagram import handle_command_datagram
from src.backend.receiver.files.file_normal import cache_or_store_file, discard_unavailable_contact_files, store_file
from src.backend.receiver.files.passthrough_file import receive_passthrough_datagram
from src.backend.receiver.key_exchanges.local_key import process_local_key
from src.backend.receiver.messages.handle_message_datagram import handle_message_datagram
from src.backend.receiver.messages.ratchet_catchup import RatchetCatchup
from src.backend.receiver.payload_buffer import PayloadBuffer
from src.common.crypto.keys.keys_symmetric import MasterKeyRekeying
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, SoftError, ValidationError
from src.common.statics import LocalKeyDBMgmt, ReceiverOutputMgmt
from src.common.types_compound import FileTransferStatusQueueData
from src.common.types_custom import BoolUnitTesting
from src.common.utils.security import shred_file
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough
from src.gui.receiver.backend_and_state.window_state import WindowList

if TYPE_CHECKING:
    from multiprocessing.queues import Queue

    from src.common.crypto.keys.lkpk_hash import LKPKHash
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RxQueue
    from src.common.types_compound import DatagramBufferDict, FileBufferDict, FileKeyDict
    from src.common.types_custom import IntStdInFD
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_logs import MessageLog
    from src.database.db_masterkey import MasterKey
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import ReceiverGUIMessageQueueData


MAX_PENDING_MESSAGES_PER_CONTACT = 1_000_000
MAX_PENDING_MESSAGES_TOTAL       = 10_000_000


def process_output(queues               : 'RxQueue',
                   gateway              : 'Gateway',
                   settings             : 'Settings',
                   contact_list         : 'ContactList',
                   key_store            : 'KeyStore',
                   local_key_db         : 'LocalKeyDB',
                   group_list           : 'GroupList',
                   master_key           : 'MasterKey',
                   message_log          : 'MessageLog',
                   profiles             : 'ProfileDirectory',
                   stdin_fd             : 'IntStdInFD',
                   unit_testing         : BoolUnitTesting                         = BoolUnitTesting(False),
                   system_message_queue : O['Queue[tuple[datetime, str]]']        = None,
                   gui_message_queue    : O['Queue[ReceiverGUIMessageQueueData]'] = None
                   ) -> None:
    """Process that loads and processes datagrams in queues, in the order of priority.

    The priority is handled by having each handler function throw SoftError
    at the end. This then has execution jump to the top, and the next datagram
    is the next in priority order.
    """
    sys.stdin = os.fdopen(stdin_fd)

    datagram_buffer : 'DatagramBufferDict'        = dict()
    file_buffer     : 'FileBufferDict'            = dict()
    file_keys       : 'FileKeyDict'               = dict()
    file_transfers  : FileTransferStatusQueueData = []
    lkpk_hashes     : list['LKPKHash']            = []
    datagram_hashes : list[bytes]                 = []

    last_lock_activity = 0.0

    completed_lkpk_hash: O['LKPKHash'] = None

    payload_buf = PayloadBuffer()
    catchup     = RatchetCatchup(queues, settings) if gui_message_queue is not None else None
    window_list = WindowList(settings,
                             contact_list,
                             group_list,
                             payload_buf,
                             system_message_queue   = system_message_queue,
                             gui_message_queue      = gui_message_queue,
                             window_selection_queue = queues.receiver_window_selection,
                             message_history_queue  = (queues.receiver_message_history_loads if gui_message_queue is not None else None),
                             ratchet_catchup        = catchup)

    process_command = partial(handle_queued_command_datagram, settings, queues, window_list, contact_list,
                              group_list, key_store, local_key_db, payload_buf, message_log, master_key,
                              profiles, gateway)

    while True:
        try:
            while queues.receiver_cache_clear.qsize():
                queues.receiver_cache_clear.get()
                datagram_buffer.clear()
                file_buffer    .clear()
                file_keys      .clear()
                if catchup is not None:
                    catchup.discard_pending()

            # Local password authentication may restart the fallback timer. Relay events cannot.
            while True:
                try:
                    queues.receiver_auto_lock_reset.get_nowait()
                except Empty:
                    break
                settings.last_user_activity = time.monotonic()

            if (settings.auto_lock_timeout
                    and settings.last_user_activity != last_lock_activity
                    and time.monotonic() - settings.last_user_activity >= settings.auto_lock_timeout):
                queues.receiver_lock_screen.put(datetime.now())
                last_lock_activity = settings.last_user_activity

            handle_master_key_management(queues, master_key)

            # Clear blocked incoming traffic before a later command can unblock it.
            discard_unavailable_contact_files(contact_list, file_keys, file_buffer)
            discard_blocked_contact_messages(contact_list, datagram_buffer)
            window_list.pending_contact_files.discard_unavailable(contact_list)

            message_log.prune_expired_entries()
            window_list.prune_expired_messages(int(time.time()))

            handle_gui_local_key_updates(queues, local_key_db)
            handle_gui_contact_psk_updates(queues, key_store, window_list)

            if gui_message_queue is None:
                handle_queued_local_key_datagram(settings, queues, window_list, local_key_db, lkpk_hashes, datagram_hashes)
            elif not local_key_db.has_keyset:
                time.sleep(0.1)
                raise SoftError('No local key', output=False)

            last_user_activity = settings.last_user_activity
            try:
                process_command()
                window_list.pending_contact_files.apply_decision(queues, window_list)
                if catchup is not None:
                    with catchup.approved_datagram(process_command) as datagram:
                        if datagram is not None:
                            handle_message_datagram(datagram, window_list, payload_buf, contact_list, key_store, group_list, settings, file_keys, message_log)

                handle_cached_message_datagram(settings,         window_list, contact_list, group_list, key_store, message_log, payload_buf, file_keys, datagram_buffer)
                handle_queued_message_datagram(settings, queues, window_list, contact_list, group_list, key_store, message_log, payload_buf, file_keys, datagram_buffer)

            finally:
                # Authenticated user traffic completes setup even without LOCAL_KEY_RDY.
                # Handlers may finish by raising SoftError, so notify from finally.
                if (gui_message_queue is not None
                        and settings.last_user_activity != last_user_activity
                        and local_key_db.has_keyset
                        and local_key_db.lkpk_hash != completed_lkpk_hash):
                    queues.receiver_local_key_setup_done.put(local_key_db.lkpk_hash)
                    completed_lkpk_hash = local_key_db.lkpk_hash

            receive_classified_file(queues, payload_buf, window_list)
            handle_cached_mc_file_datagram(settings,         window_list, contact_list, file_keys, file_buffer)
            handle_queued_mc_file_datagram(settings, queues, window_list, contact_list, file_keys, file_buffer)
            time.sleep(0.01)

            if unit_testing and queues.unit_test.qsize() != 0:
                sys.stdin.close()
                break

        except KeyError:
            SoftError('Error: Receiver state lookup failed.', window=window_list.sys_msg_win)
        except (KeyboardInterrupt, SoftError):
            pass
        finally:
            file_transfers = queue_file_transfer_snapshot(queues, window_list, gui_message_queue, file_transfers)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Master Key Management                            │
# └───────────────────────────────────────────────────────────────────────────┘

def handle_master_key_management(queues     : 'RxQueue',
                                 master_key : 'MasterKey',
                                 ) -> None:
    """Pause output at a safe loop boundary and install a replacement key."""
    try:
        command = queues.receiver_output_mgmt.get_nowait()
    except Empty:
        return

    if command == (ReceiverOutputMgmt.WAIT_FOR_SYNC,):
        queues.receiver_output_ack.put(ReceiverOutputMgmt.WAIT_FOR_SYNC)
        update = queues.receiver_output_mgmt.get()
    else:
        update = command

    if len(update) != 2 or update[0] != ReceiverOutputMgmt.UPDATE_MASTER_KEY:
        raise CriticalError(f'Invalid Receiver output master-key update {update!r}.')

    new_master_key = update[1]
    if not isinstance(new_master_key, MasterKeyRekeying):
        raise CriticalError(f'Invalid Receiver output master-key update {update!r}.')

    master_key.replace_active_key(new_master_key.raw_bytes)
    queues.receiver_output_ack.put(ReceiverOutputMgmt.UPDATE_MASTER_KEY)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                 Local Keys                                │
# └───────────────────────────────────────────────────────────────────────────┘

def handle_gui_local_key_updates(queues       : 'RxQueue',
                                 local_key_db : 'LocalKeyDB'
                                 ) -> None:
    """Apply local-key updates decrypted by the Receiver GUI."""
    update_queue = queues.receiver_local_key_updates

    while update_queue.qsize() > 0:
        queue_data = update_queue.get()
        command    = queue_data[0]
        if command == LocalKeyDBMgmt.INSERT_ROW:
            local_key_db.add_local_keyset(*queue_data[1:])
        elif command == LocalKeyDBMgmt.DELETE_ROW:
            local_key_db.remove_keyset()
        else:
            raise CriticalError(f'Invalid Receiver local-key update command type {type(command).__qualname__!r}.')


def handle_gui_contact_psk_updates(queues      : 'RxQueue',
                                   key_store   : 'KeyStore',
                                   window_list : WindowList,
                                   ) -> None:
    """Bind GUI-imported PSKs to the selected keyset and acknowledge durable storage."""
    update_queue = queues.receiver_contact_psk_updates

    while update_queue.qsize() > 0:
        (profile_pub_key, contact_pub_key, rx_hk, rx_mk,
         path_to_psk_file, expected_psk_identifier, request_id) = update_queue.get()
        try:
            # Decryption can outlast a reset and replacement of the selected PSK exchange.
            if key_store.get_psk_identifier(contact_pub_key, profile_pub_key) != expected_psk_identifier:
                raise ValidationError('Contact PSK import no longer matches the installed keyset.')
            key_store.add_contact_psk(contact_pub_key, profile_pub_key, rx_hk, rx_mk)
        except (KeyError, OSError, ValidationError):
            queues.receiver_contact_psk_ack.put((request_id, False))
            continue

        window_uid  = WindowUID.for_profile_contact(profile_pub_key, contact_pub_key)
        contact_win = window_list.get_or_create_window(window_uid)
        pending     = contact_win.pending_psk_confirmation
        if pending is not None:
            identifier, code = pending
            if identifier == expected_psk_identifier:
                contact_win.add_new_system_message(
                    datetime.now(), f'Confirmation code (to Transmitter): {code.hr_code}')
                window_list.set_active_rx_window(window_uid)
            contact_win.pending_psk_confirmation = None

        queues.receiver_contact_psk_ack.put((request_id, True))
        if path_to_psk_file is not None and not shred_file(path_to_psk_file):
            queues.receiver_psk_import_warnings.put(datetime.now())


def queue_file_transfer_snapshot(queues      : 'RxQueue',
                                 window_list : WindowList,
                                 gui_queue   : O['Queue[ReceiverGUIMessageQueueData]'],
                                 previous    : FileTransferStatusQueueData
                                 ) -> FileTransferStatusQueueData:
    """Queue changed file-transfer status for the Receiver GUI."""
    if gui_queue is None:
        return previous

    snapshot = window_list.file_transfer_snapshot()
    if snapshot != previous:
        queues.receiver_file_transfers.put(snapshot)
    return snapshot


def handle_queued_local_key_datagram(settings        : 'Settings',
                                     queues          : 'RxQueue',
                                     window_list     : WindowList,
                                     local_key_db    : 'LocalKeyDB',
                                     lkpk_hashes     : list['LKPKHash'],
                                     datagram_hashes : list[bytes]
                                     ) -> None:
    """Check local key queue for datagrams.

    This function also checks that local key is installed.
    """
    queue = queues.datagram_local_keys

    if queue.qsize() > 0:
        datagram = queue.get()

        process_local_key(datagram,
                          window_list,
                          local_key_db,
                          settings,
                          lkpk_hashes,
                          datagram_hashes,
                          queues)

    if not local_key_db.has_keyset:
        time.sleep(0.1)
        raise SoftError('No local key', output=False)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Commands                                 │
# └───────────────────────────────────────────────────────────────────────────┘

def handle_queued_command_datagram(settings     : 'Settings',
                                   queues       : 'RxQueue',
                                   window_list  : WindowList,
                                   contact_list : 'ContactList',
                                   group_list   : 'GroupList',
                                   key_store    : 'KeyStore',
                                   local_key_db : 'LocalKeyDB',
                                   payload_buf  : PayloadBuffer,
                                   message_log  : 'MessageLog',
                                   master_key   : 'MasterKey',
                                   profiles     : 'ProfileDirectory',
                                   gateway      : 'Gateway'
                                   ) -> None:
    """Check command queue for command datagrams."""
    command_queue = queues.datagram_commands

    if command_queue.qsize() > 0:
        datagram = command_queue.get()

        if isinstance(datagram, DatagramFilePassthrough):
            receive_passthrough_datagram(queues, window_list.sys_msg_win, settings, local_key_db, datagram)
            raise SoftError('Passthrough file received.', output=False)

        handle_command_datagram(datagram,
                                window_list,
                                payload_buf,
                                contact_list,
                                group_list,
                                key_store,
                                local_key_db,
                                message_log,
                                settings,
                                master_key,
                                profiles,
                                gateway,
                                queues)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Messages                                 │
# └───────────────────────────────────────────────────────────────────────────┘

def discard_blocked_contact_messages(contact_list    : 'ContactList',
                                     datagram_buffer : 'DatagramBufferDict',
                                     ) -> None:
    """Discard blocked incoming messages even when receive keys are missing."""
    for window_uid, datagrams in list(datagram_buffer.items()):
        try:
            contact = contact_list.get_contact_by_window_uid(window_uid)
        except KeyError:
            datagram_buffer.pop(window_uid, None)
            continue

        if contact.is_blocked:
            # Keep Source's outgoing copies separate from blocked incoming traffic.
            datagrams[:] = [datagram for datagram in datagrams if datagram.is_from_user]
            if not datagrams:
                datagram_buffer.pop(window_uid, None)


def handle_cached_message_datagram(settings        : 'Settings',
                                   window_list     : WindowList,
                                   contact_list    : 'ContactList',
                                   group_list      : 'GroupList',
                                   key_store       : 'KeyStore',
                                   message_log     : 'MessageLog',
                                   payload_buf     : PayloadBuffer,
                                   file_keys       : 'FileKeyDict',
                                   datagram_buffer : 'DatagramBufferDict'
                                   ) -> None:
    """Process cached message datagrams."""
    for window_uid, datagrams in list(datagram_buffer.items()):
        if not datagrams:
            datagram_buffer.pop(window_uid, None)
            continue

        try:
            contact = contact_list.get_contact_by_window_uid(window_uid)
        except KeyError:
            datagram_buffer.pop(window_uid, None)
            continue
        if not key_store.has_rx_mk(contact.onion_pub_key, contact.profile_pub_key):
            continue

        datagram = datagrams.pop(0)
        if not datagrams:
            datagram_buffer.pop(window_uid, None)
        handle_message_datagram(datagram, window_list, payload_buf, contact_list, key_store, group_list, settings, file_keys, message_log)
        raise SoftError('Cached message processing complete.', output=False)


def handle_queued_message_datagram(settings        : 'Settings',
                                   queues          : 'RxQueue',
                                   window_list     : WindowList,
                                   contact_list    : 'ContactList',
                                   group_list      : 'GroupList',
                                   key_store       : 'KeyStore',
                                   message_log     : 'MessageLog',
                                   payload_buf     : PayloadBuffer,
                                   file_keys       : 'FileKeyDict',
                                   datagram_buffer : 'DatagramBufferDict'
                                   ) -> None:
    """Check message queue for datagrams."""
    queue = queues.datagram_messages

    if queue.qsize() > 0:
        datagram        = queue.get()
        onion_pub_key   = datagram.pub_key_contact
        profile_pub_key = datagram.profile_pub_key

        if profile_pub_key is None:
            raise SoftError('Discarded message without a local profile.', output=False)

        if not contact_list.has_onion_pub_key(onion_pub_key, profile_pub_key):
            raise SoftError(f'Received message from unknown onion address {onion_pub_key.onion_address}.', output=False)
        contact    = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
        window_uid = WindowUID.for_contact(contact)

        if contact.is_blocked and not datagram.is_from_user:
            raise SoftError('Discarded message from blocked contact.', output=False)

        # Cache incoming (and outgoing!) messages until both keypairs are installed
        if key_store.has_rx_mk(contact.onion_pub_key, contact.profile_pub_key):
            handle_message_datagram(datagram, window_list, payload_buf, contact_list, key_store, group_list, settings, file_keys, message_log)
        else:
            # Parsed message datagrams have fixed-size fields, so these count
            # limits also bound retained bytes. Keep the earliest messages in order.
            contact_count = len(datagram_buffer.get(window_uid, []))
            total_count   = sum(len(datagrams) for datagrams in datagram_buffer.values())

            if contact_count >= MAX_PENDING_MESSAGES_PER_CONTACT or total_count >= MAX_PENDING_MESSAGES_TOTAL:
                raise SoftError('Error: Discarded message awaiting a receive key: pending-message cache is full.',
                                window=window_list.sys_msg_win)

            datagram_buffer.setdefault(window_uid, []).append(datagram)

            if datagram.is_from_user:
                raise SoftError(f"Error: Unable to decrypt messsage sent to {contact.nick.value} until you add their PSK with '/psk'.")
            else:
                raise SoftError(f"Error: Unable to decrypt message from {contact.nick.value} until you add their PSK with '/psk'.")

        raise SoftError('Message processing complete.', output=False)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                   Files                                   │
# └───────────────────────────────────────────────────────────────────────────┘

def handle_cached_mc_file_datagram(settings     : 'Settings',
                                   window_list  : WindowList,
                                   contact_list : 'ContactList',
                                   file_keys    : 'FileKeyDict',
                                   file_buffer  : 'FileBufferDict'
                                   ) -> None:
    """Check if file key has been received for cached multi-cast file datagram."""
    if not file_keys:
        return

    for identity, (ts, file_ct) in list(file_buffer.items()):
        dict_key = (identity, file_ct.ct_hash)

        if dict_key not in file_keys:
            continue

        file_buffer.pop(identity)
        store_file(file_keys, contact_list, window_list, settings, ts, dict_key, file_ct)
        raise SoftError('Cached file processing complete.', output=False)


def handle_queued_mc_file_datagram(settings     : 'Settings',
                                   queues       : 'RxQueue',
                                   window_list  : WindowList,
                                   contact_list : 'ContactList',
                                   file_keys    : 'FileKeyDict',
                                   file_buffer  : 'FileBufferDict'
                                   ) -> None:
    """Check file queue for multi-cast file datagrams."""
    queue = queues.datagram_mc_files

    if queue.qsize() > 0:
        file_datagram = queue.get()
        cache_or_store_file(file_datagram, file_keys, file_buffer, contact_list, window_list, settings)
        raise SoftError('File processing complete.', output=False)


def receive_classified_file(queues      : 'RxQueue',
                            payload_buf : PayloadBuffer,
                            window_list : WindowList,
                            ) -> None:
    """Accept one authorized import packet above normal multicast files."""
    try:
        datagram = queues.datagram_classify_files.get_nowait()
    except Empty:
        return

    try:
        stored_path = payload_buf.classify_import.receive(datagram)
    except (OSError, ValidationError) as error:
        raise SoftError(f'Unable to import classified file: {error}', window=window_list.sys_msg_win) from error

    if stored_path is not None:
        raise SoftError(f'Classified file saved to {stored_path}', window=window_list.sys_msg_win)

    raise SoftError('Classify packet processed.', output=False)
