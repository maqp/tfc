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
from datetime import datetime

from src.common.statics import CompoundFieldLength, DatagramHeader, FieldLength, ProgramID, QubesLimits, RelayCommand, RelayLimits
from src.common.utils.strings import separate_headers
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.group_notification import GROUP_NOTIFICATION_PAYLOAD_MAX, GROUP_NOTIFICATION_TYPES
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.datagrams.tx_rp.classify_file_token import DatagramClassifyFileToken
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.change_setting import (
    DatagramRelayChangeSetting,
    DatagramRelayRuntimeSettings,
    RELAY_COMMAND_SETTINGS,
)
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
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough


SOURCE_DATAGRAM_PARSERS: dict[bytes, Callable[[datetime, bytes], object]] = {
    DatagramHeader.COMMAND             : DatagramReceiverCommand  .from_txp_rep_bytes,
    DatagramHeader.PASSTHROUGH_FILE    : DatagramFilePassthrough  .from_txp_rep_bytes,
    DatagramHeader.MESSAGE             : DatagramOutgoingMessage  .from_txp_rep_bytes,
    DatagramHeader.FILE                : DatagramFileMulticast    .from_txp_rep_bytes,
    DatagramHeader.CLASSIFY_FILE_TOKEN : DatagramClassifyFileToken.from_txp_rep_bytes,
    DatagramHeader.DECLASSIFY_FILE     : DatagramDeclassifyFile   .from_txp_rep_bytes,
    DatagramHeader.HYBRID_PUBLIC_KEY   : DatagramHybridPublicKey  .from_txp_rep_bytes,
    DatagramHeader.CONTACT_CARD        : DatagramRelayContactCard .from_txp_rep_bytes,
    DatagramHeader.MIGRATION_REQUEST   : DatagramMigrationRequest .from_txp_rep_bytes,
    DatagramHeader.MIGRATION_RESPONSE  : DatagramMigrationResponse.from_txp_rep_bytes,
    DatagramHeader.GROUP_INVITE        : DatagramGroupInvite      .from_txp_rep_bytes,
    DatagramHeader.GROUP_JOIN          : DatagramGroupJoin        .from_txp_rep_bytes,
    DatagramHeader.GROUP_ADD_MEMBER    : DatagramGroupAddMember   .from_txp_rep_bytes,
    DatagramHeader.GROUP_REM_MEMBER    : DatagramGroupRemMember   .from_txp_rep_bytes,
    DatagramHeader.GROUP_EXIT_GROUP    : DatagramGroupExit        .from_txp_rep_bytes,
}

DESTINATION_DATAGRAM_PARSERS: dict[bytes, Callable[[datetime, bytes], object]] = {
    DatagramHeader.CLASSIFY_COMMIT        : DatagramClassifyCommit       .from_rep_rxp_bytes,
    DatagramHeader.CLASSIFY_FILE_CANCEL   : DatagramClassifyFileCancel   .from_rep_rxp_bytes,
    DatagramHeader.CLASSIFY_FILE_FRAGMENT : DatagramClassifyFileFragment .from_rep_rxp_bytes,
    DatagramHeader.COMMAND                : DatagramReceiverCommand      .from_rep_rxp_bytes,
    DatagramHeader.PASSTHROUGH_FILE       : DatagramFilePassthrough      .from_rep_rxp_bytes,
    DatagramHeader.MESSAGE                : DatagramIncomingMessage      .from_rep_rxp_bytes,
    DatagramHeader.FILE                   : DatagramFileMulticastFragment.from_rep_rxp_bytes,
    DatagramHeader.CONTACT_STATUS         : DatagramContactOnlineStatus  .from_rep_rxp_bytes,
    DatagramHeader.PROFILE_STATUS         : DatagramProfileOnlineStatus  .from_rep_rxp_bytes,
    DatagramHeader.WHOIS_GROUP_MEMBER     : DatagramWhoisGroupMember     .from_rep_rxp_bytes,
    DatagramHeader.WHOIS_GROUP_ID         : DatagramWhoisGroupID         .from_rep_rxp_bytes,
    **{header: datagram.from_rep_rxp_bytes for header, datagram in GROUP_NOTIFICATION_TYPES.items()},
}

RELAY_COMMAND_PARSERS: dict[bytes, Callable[[datetime, bytes], object]] = {
    RelayCommand.SET_RUNTIME_SETTINGS       : DatagramRelayRuntimeSettings              .from_txp_rep_bytes,
    RelayCommand.ADD_NEW_CONTACT            : DatagramRelayAddContact                   .from_txp_rep_bytes,
    RelayCommand.ADD_EXISTING_CONTACT       : DatagramRelayAddContact                   .from_txp_rep_bytes,
    RelayCommand.REMOVE_CONTACT             : DatagramRelayRemoveContact                .from_txp_rep_bytes,
    RelayCommand.BLOCK_CONTACT              : DatagramBlockContact                      .from_txp_rep_bytes,
    RelayCommand.CHANGE_CONTACT_ACCOUNT     : DatagramRelayChangeContactAddress         .from_txp_rep_bytes,
    RelayCommand.CLOSE_MIGRATION_REQUEST    : DatagramCloseMigrationRequest             .from_txp_rep_bytes,
    RelayCommand.CLOSE_MIGRATION_RESPONSE   : DatagramCloseMigrationResponse            .from_txp_rep_bytes,
    RelayCommand.HIDE_MIGRATION_CCODE       : DatagramHideMigrationCCode                .from_txp_rep_bytes,
    RelayCommand.DELETE_PUBLIC_KEY          : DatagramRelayDeletePublicKey              .from_txp_rep_bytes,
    RelayCommand.RELAY_SETUP_CONFIRMATION   : DatagramRelaySetupConfirmation            .from_txp_rep_bytes,
    RelayCommand.RELAY_SETUP_COMPLETE       : DatagramRelaySetupComplete                .from_txp_rep_bytes,
    RelayCommand.PROFILE_ONLINE             : DatagramRelayBringProfileOnline           .from_txp_rep_bytes,
    RelayCommand.PROFILE_OFFLINE            : DatagramRelayTakeProfileOffline           .from_txp_rep_bytes,
    RelayCommand.GROUP_STRUCTURE            : DatagramRelayGroupStructure               .from_txp_rep_bytes,
    RelayCommand.SET_ACCENT_COLOR           : DatagramSetAccentColor                    .from_txp_rep_bytes,
    RelayCommand.CHECK_ACCOUNT_INPUT        : DatagramRelayDiffComparisonAddress        .from_txp_rep_bytes,
    RelayCommand.CHECK_ACCOUNT_CHANGE_INPUT : DatagramRelayDiffComparisonAddressChange  .from_txp_rep_bytes,
    RelayCommand.CHECK_PUBLIC_KEY_INPUT     : DatagramRelayDiffComparisonPublicKey      .from_txp_rep_bytes,
    RelayCommand.PARTIAL_PUBLIC_KEY_INPUT   : DatagramRelayPartialMLKEM1024X448PublicKey.from_txp_rep_bytes,
    RelayCommand.PUBLIC_KEY_EDIT            : DatagramRelayPublicKeyEdit                .from_txp_rep_bytes,
    RelayCommand.CLEAR_PUBLIC_KEY_INPUT     : DatagramRelayClearPublicKeyInput          .from_txp_rep_bytes,
    RelayCommand.PARTIAL_ACCOUNT_INPUT      : DatagramRelayPartialTFCAddress            .from_txp_rep_bytes,
    RelayCommand.EXPORT_FINGERPRINTS        : DatagramRelayExportFingerprints           .from_txp_rep_bytes,
}

PAYLOAD_FREE_RELAY_COMMANDS = frozenset({RelayCommand.CLEAR_CIPHERTEXT_CACHE,
                                         RelayCommand.CLEAR_PACKET_HISTORY,
                                         RelayCommand.RESET_SCREEN,
                                         RelayCommand.EXIT_TFC,
                                         RelayCommand.WIPE_SYSTEM})


def cached_packet_size_limit(namespace: str, prefix: bytes) -> int:
    """Derive a wire-size budget from the counter and datagram/command prefix."""
    header = prefix[FieldLength.ENCODED_INTEGER:CompoundFieldLength.NUMBERED_DATAGRAM_HEADER]
    if namespace == ProgramID.TX:
        if header not in SOURCE_DATAGRAM_PARSERS and header != DatagramHeader.RELAY_COMMAND:
            raise ValueError('Unknown cached Source datagram header.')
        if header == DatagramHeader.COMMAND:
            return CompoundFieldLength.CACHED_COMMAND_DATAGRAM
        if header == DatagramHeader.PASSTHROUGH_FILE:
            return CompoundFieldLength.NUMBERED_DATAGRAM_HEADER + DatagramFilePassthrough.MAX_PAYLOAD_SIZE
        if header == DatagramHeader.MESSAGE:
            return CompoundFieldLength.CACHED_MESSAGE_DATAGRAM_MAX
        if header == DatagramHeader.DECLASSIFY_FILE:
            return (CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                    + DatagramDeclassifyFile.MAX_NAME_BYTES
                    + 1
                    + RelayLimits.MAX_FILE_SIZE)
        if header == DatagramHeader.FILE:
            return CompoundFieldLength.CACHED_FILE_MULTICAST_MAX

        if header == DatagramHeader.RELAY_COMMAND:
            command = prefix[CompoundFieldLength.NUMBERED_DATAGRAM_HEADER:CompoundFieldLength.NUMBERED_RELAY_COMMAND_HEADER]
            if command == RelayCommand.ONION_SERVICE_SETUP_PROFILES:
                return int(QubesLimits.RELAY_RECORD_BYTES)
            if command in PAYLOAD_FREE_RELAY_COMMANDS:
                return CompoundFieldLength.NUMBERED_RELAY_COMMAND_HEADER
            if command not in RELAY_COMMAND_SETTINGS and command not in RELAY_COMMAND_PARSERS:
                raise ValueError('Unknown cached Relay command header.')
        return CompoundFieldLength.CACHED_SOURCE_FANOUT_MAX

    if namespace != ProgramID.RP or header not in DESTINATION_DATAGRAM_PARSERS:
        raise ValueError('Unknown cached Relay datagram header.')
    if header == DatagramHeader.COMMAND:
        return CompoundFieldLength.CACHED_COMMAND_RECEIVER_PACKET
    if header == DatagramHeader.PASSTHROUGH_FILE:
        return (CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                + FieldLength.TIMESTAMP_LONG
                + DatagramFilePassthrough.MAX_PAYLOAD_SIZE)
    if header == DatagramHeader.MESSAGE:
        return CompoundFieldLength.CACHED_MESSAGE_RECEIVER_PACKET_MAX
    if header == DatagramHeader.CLASSIFY_FILE_FRAGMENT:
        return (CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                + FieldLength.TIMESTAMP_LONG
                + 48
                + RelayLimits.FILE_FRAGMENT_SIZE
                + 32)
    if header == DatagramHeader.FILE:
        return CompoundFieldLength.CACHED_FILE_FRAGMENT_MAX
    if header in GROUP_NOTIFICATION_TYPES:
        return (CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                + FieldLength.TIMESTAMP_LONG + GROUP_NOTIFICATION_PAYLOAD_MAX)
    # The remaining Relay status/whois records contain identities and small state fields.
    return CompoundFieldLength.CACHED_RECEIVER_STATUS_MAX


def validate_cached_packet(namespace     : str,
                           packet_number : int,
                           packet        : bytes,
                           ) -> None:
    """Check cached wire framing and identity without executing a datagram.

    Ciphertext contents remain opaque: Receiver authenticates encrypted data.
    Bootstrap local-key packets are never numbered or cached for replay.
    """
    number_bytes, header, payload = separate_headers(packet, [FieldLength.ENCODED_INTEGER,
                                                              FieldLength.DATAGRAM_HEADER])
    if packet_number <= 0 or int.from_bytes(number_bytes) != packet_number:
        raise ValueError('Cached packet number does not match its filename.')

    timestamp = datetime.now()
    if namespace == ProgramID.TX:
        if header == DatagramHeader.RELAY_COMMAND:
            _validate_relay_command(timestamp, payload)
        else:
            SOURCE_DATAGRAM_PARSERS[header](timestamp, payload)
    elif namespace == ProgramID.RP:
        timestamp_bytes, payload = separate_headers(payload, [FieldLength.TIMESTAMP_LONG])
        timestamp = datetime.strptime(str(int.from_bytes(timestamp_bytes)), '%Y%m%d%H%M%S%f')
        DESTINATION_DATAGRAM_PARSERS[header](timestamp, payload)
    else:
        raise ValueError('Program does not send cached gateway packets.')


def _validate_relay_command(timestamp: datetime, command: bytes) -> None:
    """Validate a cached Relay command using its existing wire parser."""
    header, payload = separate_headers(command, [FieldLength.RELAY_COMMAND_HEADER])
    if header == RelayCommand.ONION_SERVICE_SETUP_PROFILES:
        DatagramRelaySetupProfiles.validate_cached_payload(payload)
    elif header in PAYLOAD_FREE_RELAY_COMMANDS:
        if payload:
            raise ValueError('Cached Relay control command contained trailing data.')
    elif header in RELAY_COMMAND_SETTINGS:
        # Setting parsers consume the command header as well as its value.
        DatagramRelayChangeSetting.from_txp_rep_bytes(timestamp, command)
    else:
        RELAY_COMMAND_PARSERS[header](timestamp, payload)
