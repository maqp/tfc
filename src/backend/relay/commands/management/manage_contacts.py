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

from queue import Empty
from typing import Optional as O, TYPE_CHECKING, TypeVar, Union

from src.backend.relay.entities import RelayPublicKeyInput
from src.backend.relay.gui_events import (
    queue_relay_gui_confirmation_code_consumed,
    queue_relay_gui_contact_update,
    queue_relay_gui_deleted_public_key,
    queue_relay_gui_fingerprints,
    queue_relay_gui_log,
    queue_relay_gui_partial_tfc_address,
    queue_relay_gui_public_key,
    queue_relay_gui_setup_completed,
)
from src.backend.relay.server.write_to_server_buffer_file import remove_contact_server_buffer_files
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.statics import MLKEMKeyMaterialType, PublicKeyEncoding, QueueSignal
from src.common.types_custom import BoolContactIsBlocked, BoolIsPending
from src.common.utils.encoding import b58decode, b58encode, encode_bound_public_key
from src.database.db_pending_keys import PendingKeys
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupConfirmation
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast

if TYPE_CHECKING:
    from multiprocessing.queues import Queue

    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue
    from src.common.statics import ProgramID
    from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete
    from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
    from src.datagrams.tx_rp.group_management.group_msg import DatagramGroupMessage
    from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
    from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
    from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
    from src.datagrams.tx_rx.message import DatagramOutgoingMessage


ContactDatagram = TypeVar('ContactDatagram',
                          bound=Union['DatagramHybridPublicKey',
                                      'DatagramOutgoingMessage',
                                      'DatagramGroupMessage',
                                      'DatagramRelayContactCard',
                                      'DatagramMigrationRequest',
                                      'DatagramMigrationResponse'])


def add_existing_contact(queues          : 'RelayQueue',
                         datagram        : DatagramRelayAddContact,
                         buffer_key      : 'O[BufferKey]' = None,
                         *,
                         schedule_client : bool           = True,
                         ) -> None:
    """Add existing clients to Relay Program.

    The queues are read by
        relay.client.client_scheduler()
        relay.client.g_msg_manager() and
        relay.client.c_req_manager()
    """
    onion_pub_key = datagram.onion_pub_key

    if schedule_client:
        command = (QueueSignal.RP_ADD_CONTACT_HEADER,
                   [onion_pub_key], BoolIsPending(False), None, datagram.profile_pub_key)
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(command + (buffer_key, False))
    queues.from_rec_to_gmm_group_mgmt                  .put(( QueueSignal.RP_ADD_CONTACT_HEADER, onion_pub_key ))
    queues.from_rec_to_crm_contact_list_mgmt.put((QueueSignal.RP_ADD_CONTACT_HEADER,
                                                  [onion_pub_key],
                                                  datagram.profile_pub_key))
    queue_relay_gui_contact_update(queues,
                                   datagram.profile_pub_key.onion_address,
                                   QueueSignal.RP_ADD_CONTACT_HEADER,
                                   onion_pub_key.onion_address)


def add_pending_contact(queues          : 'RelayQueue',
                        datagram        : DatagramRelayAddContact,
                        program_id      : 'O[ProgramID]' = None,
                        buffer_key      : 'O[BufferKey]' = None,
                        *,
                        schedule_client : bool           = True,
                        ) -> None:
    """Add pending clients to Relay Program.

    The queues are read by
        relay.client.client_scheduler()
        relay.client.g_msg_manager() and
        relay.client.c_req_manager()
    """
    onion_pub_key = datagram.onion_pub_key

    if schedule_client:
        command = (QueueSignal.RP_ADD_CONTACT_HEADER,
                   [onion_pub_key], BoolIsPending(True),
                   datagram.use_user_pubkey_and_contact_ct,
                   datagram.profile_pub_key)
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(command + (buffer_key, False))
    queues.from_rec_to_gmm_group_mgmt                  .put(( QueueSignal.RP_ADD_CONTACT_HEADER, onion_pub_key))
    queues.from_rec_to_crm_contact_list_mgmt.put((QueueSignal.RP_ADD_CONTACT_HEADER,
                                                  [onion_pub_key],
                                                  datagram.profile_pub_key))
    queue_relay_gui_contact_update(queues,
                                   datagram.profile_pub_key.onion_address,
                                   QueueSignal.RP_ADD_CONTACT_HEADER,
                                   onion_pub_key.onion_address)
    _queue_cached_public_key_for_pending_contact(queues,
                                                 program_id,
                                                 buffer_key,
                                                 onion_pub_key,
                                                 datagram.use_user_pubkey_and_contact_ct,
                                                 datagram.profile_pub_key)


def _queue_cached_public_key_for_pending_contact(queues                         : 'RelayQueue',
                                                 program_id                     : 'O[ProgramID]',
                                                 buffer_key                     : 'O[BufferKey]',
                                                 onion_pub_key                  : 'OnionPublicKeyContact',
                                                 use_user_pubkey_and_contact_ct : O[bool],
                                                 profile_pub_key                : OnionPublicKeyProfile,
                                                 ) -> None:
    """Display cached rotation key material when pending-contact role says it is typeable."""
    if program_id is None or buffer_key is None:
        return

    try:
        pending_key = PendingKeys(buffer_key,
                                  program_id,
                                  profile_pub_key=profile_pub_key).get(onion_pub_key.onion_address,
                                                             profile_pub_key)
    except Exception as e:
        queue_relay_gui_log(queues, f'Failed to load cached public key for {onion_pub_key.short_address}: {e}')
        return

    if pending_key is None:
        return

    if pending_key.record_state is not PendingKeyState.RECEIVED_PUBLIC_KEY:
        return

    if not _cached_public_key_matches_role(pending_key, use_user_pubkey_and_contact_ct):
        return

    try:
        public_key_text = _pending_public_key_text(pending_key,
                                                   onion_pub_key.onion_address,
                                                   profile_pub_key.onion_address)
    except Exception as e:
        queue_relay_gui_log(queues, f'Failed to show cached public key for {onion_pub_key.short_address}: {e}')
        return

    queue_relay_gui_public_key(queues,
                               profile_pub_key.onion_address,
                               onion_pub_key.onion_address,
                               public_key_text,
                               key_label=_pending_public_key_log_label(pending_key))


def _cached_public_key_matches_role(pending_key                    : PendingKey,
                                    use_user_pubkey_and_contact_ct : O[bool],
                                    ) -> bool:
    """Return True when cached hybrid material is the material this side should type."""
    if use_user_pubkey_and_contact_ct is None:
        return True

    if pending_key.record_state is not PendingKeyState.RECEIVED_PUBLIC_KEY:
        return True

    expected_material_type = (MLKEMKeyMaterialType.CIPHERTEXT
                              if use_user_pubkey_and_contact_ct
                              else MLKEMKeyMaterialType.PUBLIC_KEY)
    return pending_key.ml_kem_key_material[:1] == expected_material_type.value


def _pending_public_key_text(pending_key           : PendingKey,
                             key_owner_address     : str = '',
                             key_recipient_address : str = '',
                             ) -> str:
    """Return Relay GUI public-key text for cached pending key material."""
    x448_public_key = b58decode(pending_key.x448_public_key, public_key=True)
    raw_public_key  = pending_key.ml_kem_key_material[:1] + x448_public_key + pending_key.ml_kem_key_material[1:]
    if key_owner_address and key_recipient_address:
        return encode_bound_public_key(raw_public_key,
                                       PublicKeyEncoding.BASE58,
                                       key_owner_address,
                                       key_recipient_address)
    return b58encode(raw_public_key, public_key=True)


def remove_contact(queues     : 'RelayQueue',
                   program_id : 'ProgramID',
                   buffer_key : 'O[BufferKey]',
                   datagram   : DatagramRelayRemoveContact
                   ) -> None:
    """Remove clients from Relay Program.

    The queues are read by
        relay.client.client_scheduler()
        relay.client.g_msg_manager() and
        relay.client.c_req_manager()
    """
    onion_pub_key = datagram.onion_pub_key

    queues.from_rec_to_sch_client_contact_mgmt_commands.put((QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                                             [onion_pub_key], BoolIsPending(False), None,
                                                             datagram.profile_pub_key, None, False))
    queues.from_rec_to_gmm_group_mgmt                  .put(( QueueSignal.RP_REMOVE_CONTACT_HEADER,  onion_pub_key ))
    queues.from_rec_to_crm_contact_list_mgmt.put((QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                                  [onion_pub_key],
                                                  datagram.profile_pub_key))
    queue_relay_gui_contact_update(queues,
                                   datagram.profile_pub_key.onion_address,
                                   QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                   onion_pub_key.onion_address)
    _remove_contact_relay_cache(queues, program_id, buffer_key, onion_pub_key, datagram.profile_pub_key)
    queues.from_rec_to_sch_client_contact_mgmt_commands.put(
        DatagramBlockContact(datagram.profile_pub_key, onion_pub_key, BoolContactIsBlocked(False)))


def change_contact_address(queues: 'RelayQueue', datagram: DatagramRelayChangeContactAddress) -> None:
    """Retire the old client and register an established client for the new address."""
    profile_pub_key = datagram.profile_pub_key
    old_address     = datagram.old_address
    new_address     = datagram.new_address

    # Send the change through Onion Service so clients stay paused while the profile is offline.
    old_client = DatagramRelayRemoveContact(old_address, profile_pub_key)
    new_client = DatagramRelayAddContact(new_address, profile_pub_key)

    queues.from_rec_to_sch_client_contact_mgmt_commands.put((QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                                             [old_address], BoolIsPending(False), None,
                                                             profile_pub_key, None, False))
    queues.from_txp_to_onion_profile_contact_updates.put((False, False, old_client))
    queues.from_txp_to_onion_profile_contact_updates.put((True, False, new_client))

    for command, address in ((QueueSignal.RP_REMOVE_CONTACT_HEADER, old_address),
                             (QueueSignal.RP_ADD_CONTACT_HEADER,    new_address)):
        queues.from_rec_to_crm_contact_list_mgmt.put((command, [address], profile_pub_key))
        queue_relay_gui_contact_update(queues,
                                       profile_pub_key.onion_address,
                                       command,
                                       address.onion_address)
    queues.from_cli_to_onion_url_tokens.put((profile_pub_key, old_address, None))


def delete_public_key(queues     : 'RelayQueue',
                      program_id : 'ProgramID',
                      buffer_key : 'O[BufferKey]',
                      datagram   : DatagramRelayDeletePublicKey
                      ) -> None:
    """Delete a completed MLKEM1024-X448 public key from Relay Program's pending-key cache."""
    onion_address   = datagram.onion_pub_key_contact.onion_address
    profile_pub_key = datagram.profile_pub_key

    if buffer_key is None:
        queue_relay_gui_log(queues,
                            f'Unable to delete cached public key for {datagram.onion_pub_key_contact.short_address}: '
                            f'pending-key database is not available.',
                            datagram.ts)
        return

    try:
        pending_keys = PendingKeys(buffer_key,
                                   program_id,
                                   profile_pub_key=profile_pub_key)
        key_label = _pending_public_key_log_label(pending_keys.get(onion_address, profile_pub_key))
        pending_keys.remove(onion_address, profile_pub_key)
    except Exception as e:
        queue_relay_gui_log(queues,
                            f'Failed to delete cached public key for {datagram.onion_pub_key_contact.short_address}: '
                            f'{e}',
                            datagram.ts)
        return

    _promote_pending_contact_to_existing(queues,
                                         datagram.onion_pub_key_contact,
                                         profile_pub_key)
    queue_relay_gui_deleted_public_key(
        queues,
        profile_pub_key.onion_address,
        onion_address,
        datagram.ts,
        key_label)


def _remove_contact_relay_cache(queues          : 'RelayQueue',
                                program_id      : 'ProgramID',
                                buffer_key      : 'O[BufferKey]',
                                onion_pub_key   : 'OnionPublicKeyContact',
                                profile_pub_key : OnionPublicKeyProfile,
                                ) -> None:
    """Remove Relay-side cached state for a removed contact."""
    with queues.server_buffer_lock:
        onion_address = onion_pub_key.onion_address

        remove_contact_from_outgoing_queues(queues, onion_pub_key, profile_pub_key)
        queues.from_cli_to_onion_url_tokens.put((profile_pub_key, onion_pub_key, None))

        if buffer_key is None:
            queue_relay_gui_log(queues,
                                f'Unable to remove cached Relay data for {onion_pub_key.short_address}: '
                                f'pending-key database is not available.')
            return

        try:
            pending_keys = PendingKeys(buffer_key, program_id, profile_pub_key=profile_pub_key)
            key_label    = _pending_public_key_log_label(pending_keys.get(onion_address, profile_pub_key))
            pending_keys.remove(onion_address, profile_pub_key)
            remove_contact_server_buffer_files(onion_pub_key, buffer_key, profile_pub_key)
        except Exception as e:
            queue_relay_gui_log(queues,
                                f'Failed to remove cached Relay data for {onion_pub_key.short_address}: {e}')
            return

        queue_relay_gui_deleted_public_key(queues,
                                           profile_pub_key.onion_address,
                                           onion_address,
                                           key_label=key_label)


def remove_contact_from_outgoing_queues(queues          : 'RelayQueue',
                                        onion_pub_key   : 'OnionPublicKeyContact',
                                        profile_pub_key : OnionPublicKeyProfile,
                                        ) -> None:
    """Drop queued Relay datagrams that would recreate removed contact buffers."""
    _drop_queued_contact_datagrams(queues.from_txp_to_sxy_outgoing_x448_public_keys,    onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_sxy_datagram_messages,            onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_sxy_to_rxp_datagram_messages,            onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_group_mgmt_invite,   onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_group_mgmt_join,     onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_group_mgmt_add,      onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_group_mgmt_rem,      onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_group_mgmt_exit,     onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_contact_cards,       onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_migration_requests,  onion_pub_key, profile_pub_key)
    _drop_queued_contact_datagrams(queues.from_txp_to_srv_datagram_migration_responses, onion_pub_key, profile_pub_key)
    _remove_contact_from_file_queue(queues.from_txp_to_sxy_datagram_file_mcast,         onion_pub_key, profile_pub_key)


def _drop_queued_contact_datagrams(queue           : 'Queue[ContactDatagram]',
                                   onion_pub_key   : 'OnionPublicKeyContact',
                                   profile_pub_key : OnionPublicKeyProfile,
                                   ) -> None:
    """Remove queued datagrams whose recipient is the removed contact."""
    kept_datagrams = []

    for _ in range(queue.qsize()):
        try:
            datagram = queue.get(timeout=0.1)
        except Empty:
            break

        same_profile = datagram.profile_pub_key == profile_pub_key
        if datagram.pub_key_contact != onion_pub_key or not same_profile:
            kept_datagrams.append(datagram)

    for datagram in kept_datagrams:
        queue.put(datagram)


def _remove_contact_from_file_queue(queue           : 'Queue[DatagramFileMulticast]',
                                    onion_pub_key   : 'OnionPublicKeyContact',
                                    profile_pub_key : OnionPublicKeyProfile,
                                    ) -> None:
    """Remove a deleted contact from queued multicast file datagrams."""
    kept_datagrams = []

    for _ in range(queue.qsize()):
        try:
            datagram = queue.get(timeout=0.1)
        except Empty:
            break

        if datagram.profile_pub_key != profile_pub_key:
            kept_datagrams.append(datagram)
            continue
        recipients = [pub_key for pub_key in datagram.recipient_pub_keys if pub_key != onion_pub_key]
        if len(recipients) == len(datagram.recipient_pub_keys):
            kept_datagrams.append(datagram)
        elif recipients:
            kept_datagrams.append(DatagramFileMulticast(datagram.file_ct,
                                                        recipients,
                                                        timestamp       = datagram.ts,
                                                        profile_pub_key = profile_pub_key))

    for datagram in kept_datagrams:
        queue.put(datagram)


def confirm_relay_setup(queues   : 'RelayQueue',
                        datagram : DatagramRelaySetupConfirmation,
                        ) -> None:
    """Notify the Relay GUI that the user authenticated Relay setup."""
    queue_relay_gui_confirmation_code_consumed(queues, datagram.ts)


def complete_relay_setup(queues: 'RelayQueue', datagram: 'DatagramRelaySetupComplete') -> None:
    """Record the ordered end of one complete profile/contact/group setup batch."""
    timestamp = datagram.timestamp
    if timestamp is None:
        raise ValueError('Relay setup completion was missing its receive timestamp.')
    queue_relay_gui_log(queues, 'Relay setup data complete.', timestamp)
    queue_relay_gui_setup_completed(queues, timestamp)


def _promote_pending_contact_to_existing(queues          : 'RelayQueue',
                                         onion_pub_key   : 'OnionPublicKeyContact',
                                         profile_pub_key : OnionPublicKeyProfile,
                                         ) -> None:
    """Restart Relay client for a completed key exchange as an existing contact."""
    queues.from_rec_to_sch_client_contact_mgmt_commands.put( (QueueSignal.RP_PROMOTE_CONTACT_HEADER,
                                                              [onion_pub_key],
                                                              BoolIsPending(False),
                                                              None,
                                                              profile_pub_key,
                                                              None,
                                                              False) )


def _pending_public_key_log_label(pending_key: O[PendingKey]) -> str:
    """Return the user-facing name for a cached Relay public-key record."""
    if pending_key is None or pending_key.record_state is not PendingKeyState.RECEIVED_PUBLIC_KEY:
        return 'public key'

    material_type = MLKEMKeyMaterialType(pending_key.ml_kem_key_material[:1])
    if material_type == MLKEMKeyMaterialType.PUBLIC_KEY:
        return 'request public key'

    return 'response public key'


def compare_addresses(queues   : 'RelayQueue',
                      datagram : DatagramRelayDiffComparisonAddress
                      ) -> None:
    """Queue checksum-invalid address input for comparison within its local profile."""
    queues.from_rec_to_diff_comp_purported_addresses.put((datagram.profile_pub_key,
                                                         datagram.invalid_onion_address))


def compare_pub_keys(queues   : 'RelayQueue',
                     datagram : DatagramRelayDiffComparisonPublicKey
                     ) -> None:
    """\
    Compare incorrectly typed public key to
    what's available on Relay Program.
    """
    queues.from_rec_to_diff_comp_user_input_x448_public_keys.put((datagram.onion_pub_key_contact,
                                                                  datagram.invalid_key.decode(),
                                                                  datagram.profile_pub_key))


def compare_partial_pub_key(queues        : 'RelayQueue',
                            datagram      : DatagramRelayPartialMLKEM1024X448PublicKey,
                            packet_number : int = 0,
                            ) -> None:
    """Queue a complete draft and its transmission order for Relay feedback."""
    queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(datagram, packet_number))


def edit_public_key_input(queues        : 'RelayQueue',
                          datagram      : DatagramRelayPublicKeyEdit,
                          packet_number : int = 0,
                          ) -> None:
    """Queue a public-key edit and its transmission order for Relay feedback."""
    queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(datagram, packet_number))


def clear_public_key_input(queues        : 'RelayQueue',
                           datagram      : DatagramRelayClearPublicKeyInput,
                           packet_number : int = 0,
                           ) -> None:
    """Clear Relay input without letting older resends restore it."""
    queues.relay_gui_partial_public_keys.put(RelayPublicKeyInput(datagram, packet_number))


def compare_address_change(queues   : 'RelayQueue',
                           datagram : DatagramRelayDiffComparisonAddressChange,
                           ) -> None:
    """Queue replacement-account input for the local profile's migration cards."""
    queues.relay_gui_partial_address_changes.put((datagram.ts,
                                                  datagram.partial_address.decode('ascii'),
                                                  datagram.profile_pub_key.onion_address))


def compare_partial_address(queues   : 'RelayQueue',
                            datagram : DatagramRelayPartialTFCAddress
                            ) -> None:
    """Queue partial TFC address input for Relay GUI feedback."""
    queue_relay_gui_partial_tfc_address(queues,
                                        datagram.profile_pub_key.onion_address,
                                        datagram.partial_address.decode())


def export_fingerprints(queues   : 'RelayQueue',
                        datagram : DatagramRelayExportFingerprints
                        ) -> None:
    """Queue exported fingerprints for Relay GUI printing."""
    queue_relay_gui_fingerprints(queues,
                                 datagram.user_fingerprint,
                                 datagram.contact_fingerprint,
                                 datagram.ts)
