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
from typing import Optional as O, TYPE_CHECKING

from src.backend.relay.commands.management.manage_contacts import (
    add_existing_contact,
    add_pending_contact,
    change_contact_address,
    clear_public_key_input,
    compare_address_change,
    compare_addresses,
    compare_partial_address,
    compare_partial_pub_key,
    compare_pub_keys,
    complete_relay_setup,
    confirm_relay_setup,
    delete_public_key,
    edit_public_key_input,
    export_fingerprints,
    remove_contact,
)
from src.backend.relay.commands.management.manage_settings_system import (
    change_autoreplay_times,
    change_baudrate,
    change_contact_requests,
    change_ec_ratio,
    change_interface_notification,
    change_require_resends,
    change_runtime_settings,
)
from src.backend.relay.commands.security.security import (
    clear_ciphertext_cache,
    clear_packet_tracking_history,
    exit_tfc,
    race_condition_delay,
    wipe,
)
from src.backend.relay.entities import RelayGroupSnapshotBegin, RelayGroupSnapshotComplete, RelaySetupState
from src.backend.relay.gui_events import queue_relay_gui_profiles
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import DatagramHeader, FieldLength, RelayCommand
from src.common.types_custom import BytesRelayCommand
from src.common.utils.strings import separate_header
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue


def dispatch_relay_command(queues              : 'RelayQueue',
                           gateway             : 'Gateway',
                           ts                  : datetime,
                           command             : BytesRelayCommand,
                           profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]' = None,
                           setup               : O[RelaySetupState]                          = None,
                           packet_number       : int = 0,
                           ) -> None:
    """Separate header and run correct command."""
    header, payload = separate_header(command, FieldLength.RELAY_COMMAND_HEADER)

    if   header == RelayCommand.CLEAR_CIPHERTEXT_CACHE:        clear_ciphertext_cache        (gateway, queues)
    elif header == RelayCommand.CLEAR_PACKET_HISTORY:          clear_packet_tracking_history (         queues)
    elif header == RelayCommand.RESET_SCREEN:                  race_condition_delay          (gateway        )
    elif header == RelayCommand.EXIT_TFC:                      exit_tfc                      (gateway, queues)
    elif header == RelayCommand.WIPE_SYSTEM:                   wipe                          (gateway, queues)
    elif header == RelayCommand.SET_ERROR_CORRECTION:          change_ec_ratio               (gateway, queues, DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.SET_BAUDRATE:                  change_baudrate               (gateway, queues, DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.MANAGE_CONTACT_REQUESTS:       change_contact_requests       (         queues, DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.SET_REQUIRE_RESENDS:           change_require_resends        (gateway, queues, DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.SET_AUTOREPLAY_TIMES:          change_autoreplay_times       (         queues, DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.SET_DEAD_INTERFACE_DELAY:      change_interface_notification (gateway,         DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.SET_DEAD_INTERFACE_THRESHOLD:  change_interface_notification (gateway,         DatagramRelayChangeSetting                .from_txp_rep_bytes(ts, command)                     )
    elif header == RelayCommand.SET_RUNTIME_SETTINGS:          change_runtime_settings       (gateway, queues, DatagramRelayRuntimeSettings              .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.ADD_NEW_CONTACT:               add_pending_profile_contact   (gateway, queues, DatagramRelayAddContact                   .from_txp_rep_bytes(ts, payload), profile_buffer_keys)
    elif header == RelayCommand.ADD_EXISTING_CONTACT:          add_existing_profile_contact  (         queues, DatagramRelayAddContact                   .from_txp_rep_bytes(ts, payload), profile_buffer_keys)
    elif header == RelayCommand.REMOVE_CONTACT:                remove_profile_contact        (gateway, queues, DatagramRelayRemoveContact                .from_txp_rep_bytes(ts, payload), profile_buffer_keys)
    elif header == RelayCommand.BLOCK_CONTACT:                 block_contact                 (         queues, DatagramBlockContact                      .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.CHANGE_CONTACT_ACCOUNT:        change_contact_address        (         queues, DatagramRelayChangeContactAddress         .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.CLOSE_MIGRATION_REQUEST:       close_migration_request       (         queues, DatagramCloseMigrationRequest             .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.CLOSE_MIGRATION_RESPONSE:      close_migration_response      (         queues, DatagramCloseMigrationResponse            .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.HIDE_MIGRATION_CCODE:          hide_migration_code           (         queues, DatagramHideMigrationCCode                .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.DELETE_PUBLIC_KEY:             delete_profile_public_key     (gateway, queues, DatagramRelayDeletePublicKey              .from_txp_rep_bytes(ts, payload), profile_buffer_keys)
    elif header == RelayCommand.RELAY_SETUP_CONFIRMATION:      confirm_relay_setup           (         queues, DatagramRelaySetupConfirmation            .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.PROFILE_ONLINE:                bring_profile_online          (         queues, DatagramRelayBringProfileOnline           .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.PROFILE_OFFLINE:               take_profile_offline          (         queues, DatagramRelayTakeProfileOffline           .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.GROUP_STRUCTURE:               queue_group_structure         (         queues, DatagramRelayGroupStructure               .from_txp_rep_bytes(ts, payload), ts                 )
    elif header == RelayCommand.SET_ACCENT_COLOR:              set_accent_color              (         queues, DatagramSetAccentColor                    .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.CHECK_ACCOUNT_INPUT:           compare_addresses             (         queues, DatagramRelayDiffComparisonAddress        .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.CHECK_ACCOUNT_CHANGE_INPUT:    compare_address_change        (         queues, DatagramRelayDiffComparisonAddressChange  .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.CHECK_PUBLIC_KEY_INPUT:        compare_pub_keys              (         queues, DatagramRelayDiffComparisonPublicKey      .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.PARTIAL_PUBLIC_KEY_INPUT:      compare_partial_pub_key       (         queues, DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes(ts, payload), packet_number      )
    elif header == RelayCommand.PUBLIC_KEY_EDIT:               edit_public_key_input         (         queues, DatagramRelayPublicKeyEdit                .from_txp_rep_bytes(ts, payload), packet_number      )
    elif header == RelayCommand.CLEAR_PUBLIC_KEY_INPUT:        clear_public_key_input        (         queues, DatagramRelayClearPublicKeyInput          .from_txp_rep_bytes(ts, payload), packet_number      )
    elif header == RelayCommand.PARTIAL_ACCOUNT_INPUT:         compare_partial_address       (         queues, DatagramRelayPartialTFCAddress            .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.EXPORT_FINGERPRINTS:           export_fingerprints           (         queues, DatagramRelayExportFingerprints           .from_txp_rep_bytes(ts, payload)                     )
    elif header == RelayCommand.ONION_SERVICE_SETUP_PROFILES:  setup_profiles                (         queues, setup, ts, payload, profile_buffer_keys)
    elif header == RelayCommand.RELAY_SETUP_COMPLETE:          complete_setup                (gateway, queues, setup, ts, payload)

    else: raise SoftError('Error: Received an invalid command.')


def add_pending_profile_contact(gateway             : 'Gateway',
                                queues              : 'RelayQueue',
                                add_datagram        : DatagramRelayAddContact,
                                profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]',
                                ) -> None:
    """Add a pending contact and queue its profile update."""
    add_pending_contact(queues,
                        add_datagram,
                        gateway.settings.program_id,
                        _profile_buffer_key(add_datagram.profile_pub_key, profile_buffer_keys),
                        schedule_client=False)
    queues.from_txp_to_onion_profile_contact_updates.put((True, True, add_datagram))


def add_existing_profile_contact(queues              : 'RelayQueue',
                                 existing_datagram   : DatagramRelayAddContact,
                                 profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]',
                                 ) -> None:
    """Add an existing contact and queue its profile update."""
    add_existing_contact(queues,
                         existing_datagram,
                         _profile_buffer_key(existing_datagram.profile_pub_key, profile_buffer_keys),
                         schedule_client=False)
    queues.from_txp_to_onion_profile_contact_updates.put((True, False, existing_datagram))


def remove_profile_contact(gateway             : 'Gateway',
                           queues              : 'RelayQueue',
                           remove_datagram     : DatagramRelayRemoveContact,
                           profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]',
                           ) -> None:
    """Remove a contact and queue its profile update."""
    remove_contact(queues,
                   gateway.settings.program_id,
                   _profile_buffer_key(remove_datagram.profile_pub_key, profile_buffer_keys),
                   remove_datagram)
    queues.from_txp_to_onion_profile_contact_updates.put((False, False, remove_datagram))


def block_contact(queues         : 'RelayQueue',
                  block_datagram : DatagramBlockContact,
                  ) -> None:
    """Queue contact blocking and its profile update."""
    if block_datagram.is_blocked:
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(block_datagram)
    queues.from_txp_to_onion_profile_contact_updates.put((False, False, block_datagram))


def close_migration_request(queues: 'RelayQueue', request: DatagramCloseMigrationRequest) -> None:
    """Queue closure of the profile's migration request in the Relay GUI."""
    queues.relay_gui_close_migration_requests.put(request)


def close_migration_response(queues: 'RelayQueue', response: DatagramCloseMigrationResponse) -> None:
    """Queue closure of the profile's migration response in the Relay GUI."""
    queues.relay_gui_close_migration_responses.put(response)


def hide_migration_code(queues: 'RelayQueue', datagram: DatagramHideMigrationCCode) -> None:
    """Queue hiding of the profile's migration confirmation code in the Relay GUI."""
    queues.relay_gui_hide_migration_ccodes.put(datagram)


def delete_profile_public_key(gateway             : 'Gateway',
                              queues              : 'RelayQueue',
                              delete_datagram     : DatagramRelayDeletePublicKey,
                              profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]',
                              ) -> None:
    """Delete a public key using its profile Buffer key."""
    delete_public_key(queues,
                      gateway.settings.program_id,
                      _profile_buffer_key(delete_datagram.profile_pub_key, profile_buffer_keys),
                      delete_datagram)


def setup_profiles(queues              : 'RelayQueue',
                   setup               : O[RelaySetupState],
                   ts                  : datetime,
                   payload             : bytes,
                   profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]',
                   ) -> None:
    """Validate the profile snapshot and publish its keys and setup data."""
    try:
        profile_setup = DatagramRelaySetupProfiles.from_txp_rep_bytes(
            timestamp      = ts,
            datagram_bytes = payload,
            buffer_key     = setup.buffer_key if setup is not None else None)
    except (ValidationError, ValueError):
        # Active profiles survive failure; bootstrap must be resent before
        # a later completion marker may reveal a confirmation code.
        if setup is not None:
            setup.buffer_key = None
            setup.snapshot_received = False
        raise
    setup_profile_buffer_keys = {OnionPublicKeyProfile.from_private_key(record.onion_private_key): record.buffer_key
                                 for record in profile_setup.profiles}
    if profile_buffer_keys is not None:
        profile_buffer_keys.clear()
        profile_buffer_keys.update(setup_profile_buffer_keys)
    if setup is not None:
        setup.snapshot_received = True
    queues.from_txp_to_gmm_profile_buffer_keys.put(setup_profile_buffer_keys)
    queues.from_any_to_gmm_group_structures.put(RelayGroupSnapshotBegin(ts, tuple(setup_profile_buffer_keys)))
    # Make setup confirmation available before Tor starts; service status arrives separately.
    queue_relay_gui_profiles(queues,
                             tuple((record.onion_address, record.confirmation_code.hr_code, False)
                                   for record in profile_setup.profiles))
    queues.from_rec_to_onion_service_process_profile_setup_data.put(profile_setup)


def complete_setup(gateway : 'Gateway',
                   queues  : 'RelayQueue',
                   setup   : O[RelaySetupState],
                   ts      : datetime,
                   payload : bytes,
                   ) -> None:
    """Enable shared Relay storage and complete group setup after accepting a profile snapshot."""
    if setup is None or setup.buffer_key is None or not setup.snapshot_received:
        raise SoftError('Relay setup is incomplete; resend initial Relay setup.', output=False)
    setup_complete = DatagramRelaySetupComplete.from_txp_rep_bytes(timestamp     = ts,
                                                                  datagram_bytes = payload)
    gateway.buffer_key = setup.buffer_key
    queues.from_gwd_to_dst_buffer_key.put(setup.buffer_key)
    queues.relay_gui_buffer_key      .put(setup.buffer_key)
    queues.from_any_to_gmm_group_structures.put(RelayGroupSnapshotComplete(ts))
    complete_relay_setup(queues, setup_complete)


def bring_profile_online(queues: 'RelayQueue', datagram: DatagramRelayBringProfileOnline) -> None:
    """Queue the request to bring the profile's Onion Service online."""
    queues.from_txp_to_onion_profile_online_commands.put(datagram)


def take_profile_offline(queues: 'RelayQueue', datagram: DatagramRelayTakeProfileOffline) -> None:
    """Queue the request to take the profile's Onion Service offline."""
    queues.from_txp_to_onion_profile_online_commands.put(datagram)


def queue_group_structure(queues          : 'RelayQueue',
                          group_structure : DatagramRelayGroupStructure,
                          ts              : datetime,
                          ) -> None:
    """Publish the complete profile group structure to the group manager."""
    queues.from_any_to_gmm_group_structures.put((ts,
                                                group_structure.profile_pub_key,
                                                group_structure.group_id.hr_value,
                                                '',
                                                tuple(member.onion_address for member in group_structure.members),
                                                DatagramHeader.GROUP_STRUCTURE))


def set_accent_color(queues: 'RelayQueue', datagram: DatagramSetAccentColor) -> None:
    """Queue the selected accent color for the Relay GUI."""
    queues.relay_gui_accent_colors.put(datagram.accent_color)


def _profile_buffer_key(profile_pub_key     : 'O[OnionPublicKeyProfile]',
                        profile_buffer_keys : 'O[dict[OnionPublicKeyProfile, BufferKey]]',
                        ) -> 'O[BufferKey]':
    """Resolve cache mutations by explicit profile without crossing profiles."""
    if profile_pub_key is None or profile_buffer_keys is None or profile_pub_key not in profile_buffer_keys:
        return None
    return profile_buffer_keys[profile_pub_key]
