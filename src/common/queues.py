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
from multiprocessing import Lock, Queue, Value
from typing import Optional as O, TYPE_CHECKING

from src.common.statics import ReceiverLimits, RelayLimits
from src.common.types_custom import BytesMessageID
from src.datagrams.rp_rx.classify_file import CLASSIFY_MAX_FRAGMENT_COUNT
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse

if TYPE_CHECKING:
    from multiprocessing import sharedctypes

    from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupProgress, RatchetCatchupRequest
    from src.backend.relay.classify_file import ClassifyFileUpload
    from src.backend.relay.entities import (
        RelayContactCircuits,
        RelayGroupDeletion,
        RelayMigrationRequest,
        RelayMigrationResponse,
        RelayOnionCircuit,
        RelayProfileContactRequest,
        RelayPublicKeyInput,
    )
    from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey, MasterKeyRekeying
    from src.common.crypto.keys.lkpk_hash import LKPKHash
    from src.common.entities.contact import Contact
    from src.common.entities.message_revision import MessageRevision
    from src.common.gateway.serial_receive import SerialPacketDelivery
    from src.common.packet_tracking import PacketTrackingEvent, PacketTrackingSignal
    from src.common.statics import DatagramHeader, LogWriterMgmt, MonitorQueueSignal, QueueSignal, ReceiverOutputMgmt
    from src.common.types_compound import (
        ClientMgmtCommandTuple,
        CommandPacketQueueData,
        ContactListMgmtTuple,
        DispatcherSettingUpdate,
        FileTransferStatusQueueData,
        GroupMgmtMessageTuple,
        GroupMgmtTuple,
        KeyDBAckQueueData,
        KeyStoreMgmt,
        LocalKeyMgmt,
        LogQueueData,
        LogWriterQueueData,
        ReceiverContactPSKUpdateTuple,
        RelayPacketQueueData,
        ReplaySettingUpdate,
        StandardPacketQueueData,
        TorDataTuple,
        TrafficMaskingMessageQueueData,
    )
    from src.common.types_custom import BoolLogFileMasking, BoolLogMessages, BoolTrafficMasking, BoolUnitTesting
    from src.datagrams.datagram import DatagramRelayCommand
    from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
    from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
    from src.datagrams.rp_rx.group_notification import DatagramReceiverGroupNotification
    from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
    from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
    from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
    from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
    from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
    from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
    from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
    from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
    from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
    from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
    from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline
    from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles
    from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
    from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
    from src.datagrams.tx_rx.command import DatagramReceiverCommand
    from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
    from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramIncomingNoiseMessage, DatagramOutgoingMessage
    from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough


class TxQueue:
    """TxQueue is a wrapper-object for Transmitter Program's multiprocessing queues."""

    def __init__(self) -> None:
        """Initializes a new TxQueue object."""
        self.message_packet                         = Queue()  # type: Queue[StandardPacketQueueData]
        self.command_packet                         = Queue()  # type: Queue[CommandPacketQueueData]
        self.tm_message_packet                      = Queue()  # type: Queue[TrafficMaskingMessageQueueData]
        self.tm_file_packet                         = Queue()  # type: Queue[TrafficMaskingMessageQueueData]
        self.tm_noise_packet                        = Queue()  # type: Queue[TrafficMaskingMessageQueueData]
        self.tm_command_packet                      = Queue()  # type: Queue[CommandPacketQueueData]
        self.tm_noise_command                       = Queue()  # type: Queue[CommandPacketQueueData]
        self.relay_packet                           = Queue()  # type: Queue[RelayPacketQueueData]
        self.log_packet                             = Queue()  # type: Queue[LogQueueData]
        self.log_setting                            = Queue()  # type: Queue[BoolLogMessages]
        self.traffic_masking                        = Queue()  # type: Queue[BoolTrafficMasking]
        self.logfile_masking                        = Queue()  # type: Queue[BoolLogFileMasking]
        self.log_writer_mgmt                        = Queue()  # type: Queue[LogWriterQueueData]
        self.log_writer_ack                         = Queue()  # type: Queue[LogWriterMgmt]
        self.key_store_mgmt                         = Queue()  # type: Queue[KeyStoreMgmt]
        self.local_key_mgmt                         = Queue()  # type: Queue[LocalKeyMgmt]
        self.key_mgmt_ack                           = Queue()  # type: Queue[KeyDBAckQueueData]
        self.sender_mode                            = Queue()  # type: Queue[BoolTrafficMasking]
        self.sender_setting_update                  = Queue()  # type: Queue[ReplaySettingUpdate]
        self.resend_packet_numbers                  = Queue()  # type: Queue[list[int] | range]
        self.packet_tracking_history_clear_requests = Queue()  # type: Queue[bool]
        self.tm_recipient_list                      = Queue()  # type: Queue[list[Contact]]
        self.to_monitor_proxy                       = Queue()  # type: Queue[MonitorQueueSignal]
        self.to_process_monitor                     = Queue()  # type: Queue[MonitorQueueSignal]
        self.unit_test                              = Queue()  # type: Queue[BoolUnitTesting]
        self.scheduled_message_deadline             = Queue()  # type: Queue[O[int]]

        # ┌─────────────┐
        # │ GUI Signals │
        # └─────────────┘
        self.packet_tracking_events                 = Queue()           # type: Queue[PacketTrackingEvent|PacketTrackingSignal]
        self.tm_no_longer_cancelable                = Queue()           # type: Queue[bytes]
        self.scheduled_messages_due                 = Queue(maxsize=1)  # type: Queue[bool]


class RxQueue:
    """RxQueue is a wrapper-object for Receiver Program's multiprocessing queues."""
    def __init__(self) -> None:
        """Initializes a new RxQueue object."""
        # Share the validated replay limit with the separately forked collector.
        self.serial_replay_count: sharedctypes.Synchronized[int] = Value('i', 1)

        # The reader blocks at its ingress bound. Dispatcher destinations use
        # nonblocking puts so a full channel cannot starve local-key delivery.
        self.from_gwr_to_dispatcher_datagrams         = Queue(maxsize=ReceiverLimits.GATEWAY_QUEUE_SIZE)   # type: Queue[tuple[datetime, bytes|SerialPacketDelivery]]
        self.datagram_local_keys                      = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramReceiverLocalKey]
        self.datagram_messages                        = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramIncomingMessage|DatagramOutgoingMessage]
        self.datagram_mc_files                        = Queue(maxsize=ReceiverLimits.FILE_QUEUE_SIZE)      # type: Queue[DatagramFileMulticast]
        self.datagram_classify_files                  = Queue(maxsize=CLASSIFY_MAX_FRAGMENT_COUNT + 1)     # type: Queue[DatagramClassifyCommit | DatagramClassifyFileCancel | DatagramClassifyFileFragment]
        self.datagram_commands                        = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramReceiverCommand | DatagramFilePassthrough]
        self.datagram_contact_online_statuses         = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramContactOnlineStatus]
        self.datagram_profile_online_statuses         = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramProfileOnlineStatus]
        self.datagram_whois_group_members             = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramWhoisGroupMember]
        self.datagram_whois_group_ids                 = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramWhoisGroupID]
        self.datagram_group_notifications             = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramReceiverGroupNotification]
        self.replay_cache_clear                       = Queue()                                            # type: Queue[bool]
        self.receiver_cache_clear                     = Queue()                                            # type: Queue[bool]
        self.receiver_local_key_updates               = Queue()                                            # type: Queue[LocalKeyMgmt]
        self.receiver_contact_psk_updates             = Queue()                                            # type: Queue[ReceiverContactPSKUpdateTuple]
        self.receiver_contact_psk_ack                 = Queue()                                            # type: Queue[tuple[bytes, bool]]
        self.receiver_output_mgmt                     = Queue()                                            # type: Queue[tuple[ReceiverOutputMgmt] | tuple[ReceiverOutputMgmt, MasterKeyRekeying]]
        self.receiver_output_ack                      = Queue()                                            # type: Queue[ReceiverOutputMgmt]
        self.exit                                     = Queue()                                            # type: Queue[MonitorQueueSignal]
        self.unit_test                                = Queue()                                            # type: Queue[BoolUnitTesting]
        self.to_process_monitor                       = Queue()                                            # type: Queue[MonitorQueueSignal]

        # ┌─────────────┐
        # │ GUI Signals │
        # └─────────────┘
        self.packet_tracking_events                   = Queue(maxsize=ReceiverLimits.GUI_EVENT_QUEUE_SIZE)       # type: Queue[PacketTrackingEvent]
        self.packet_tracking_history_clear            = Queue()                                                  # type: Queue[bool]
        self.receiver_confirmation_code_clears        = Queue()                                                  # type: Queue[bytes]
        self.receiver_contact_psk_imports             = Queue()                                                  # type: Queue[bytes]
        self.receiver_conversation_moves              = Queue()                                                  # type: Queue[tuple[bytes, bytes]]
        self.receiver_empty_log_accesses              = Queue()                                                  # type: Queue[tuple[bytes, bool]]
        self.receiver_file_decisions                  = Queue()                                                  # type: Queue[tuple[bytes, bool]]
        self.receiver_file_reception_progress         = Queue(maxsize=ReceiverLimits.FILE_PROGRESS_QUEUE_SIZE)   # type: Queue[tuple[DatagramFileMulticastFragment, int]]
        self.receiver_file_transfers                  = Queue()                                                  # type: Queue[FileTransferStatusQueueData]
        self.receiver_gui_accent_colors               = Queue()                                                  # type: Queue[str]
        self.receiver_gui_contact_address_scopes      = Queue()                                                  # type: Queue[str]
        self.receiver_gui_group_id_scopes             = Queue()                                                  # type: Queue[str]
        self.receiver_gui_messages                    = Queue()                                                  # type: Queue[tuple[bytes, datetime, str, str, bool, bool, bool, bool, O[str], O[str], O[str], int, BytesMessageID, tuple[MessageRevision, ...]]]
        self.receiver_gui_profile_address_scopes      = Queue()                                                  # type: Queue[str]
        self.receiver_local_key_setup_done            = Queue()                                                  # type: Queue[LKPKHash]
        self.receiver_lock_screen                     = Queue()                                                  # type: Queue[datetime]
        self.receiver_auto_lock_reset                 = Queue()                                                  # type: Queue[bool]
        self.receiver_master_password_change_requests = Queue()                                                  # type: Queue[bool]
        self.receiver_message_history_loads           = Queue()                                                  # type: Queue[tuple[bytes, int, O[int]]]
        self.receiver_message_searches                = Queue()                                                  # type: Queue[tuple[bytes, str, bool]]
        self.receiver_passthrough_directories         = Queue()                                                  # type: Queue[str]
        self.receiver_profile_selection               = Queue()                                                  # type: Queue[bytes]
        self.receiver_psk_import_warnings             = Queue()                                                  # type: Queue[datetime]
        self.receiver_ratchet_decisions               = Queue()                                                  # type: Queue[tuple[bytes, bool]]
        self.receiver_ratchet_events                  = Queue()                                                  # type: Queue[RatchetCatchupRequest | RatchetCatchupProgress]
        self.receiver_screen_clear                    = Queue()                                                  # type: Queue[bool]
        self.receiver_screen_resets                   = Queue()                                                  # type: Queue[bytes]
        self.receiver_system_messages                 = Queue(maxsize=ReceiverLimits.SYSTEM_MESSAGE_QUEUE_SIZE)  # type: Queue[tuple[datetime, str]]
        self.receiver_window_selection                = Queue()                                                  # type: Queue[bytes]


class RelayQueue:
    """RelayQueue is a wrapper-object for Relay Program's multiprocessing queues."""

    def __init__(self) -> None:
        """Initializes a new RelayQueue object."""
        # Start with one copy until Transmitter's runtime snapshot arrives.
        self.serial_replay_count: sharedctypes.Synchronized[int] = Value('i', 1)

        # Order outgoing dequeue/write operations against contact buffer cleanup.
        self.server_buffer_lock = Lock()

        # Gateway
        self.from_gwr_to_dispatcher_datagrams                     = Queue()  # type: Queue[tuple[datetime, bytes|SerialPacketDelivery]]
        self.from_gwr_to_rpe_relay_runtime_settings               = Queue()  # type: Queue[DispatcherSettingUpdate]
        self.from_gwd_to_dst_buffer_key                           = Queue()  # type: Queue[BufferKey]
        self.replay_cache_clear                                   = Queue()  # type: Queue[bool]

        # ┌────────────────┐
        # │ Endpoint Setup │
        # └────────────────┘
        self.from_onion_to_sxy_profile_buffer_keys                = Queue()                                                 # type: Queue[dict[OnionPublicKeyProfile, BufferKey]]
        self.from_onion_to_gwd_profile_buffer_keys                = Queue()                                                 # type: Queue[dict[OnionPublicKeyProfile, BufferKey]]
        self.from_txp_to_srv_buffer_key                           = Queue()                                                 # type: Queue[BufferKey]
        self.from_txp_to_gmm_profile_buffer_keys                  = Queue()                                                 # type: Queue[dict[OnionPublicKeyProfile, BufferKey]]
        self.from_rec_to_onion_service_process_profile_setup_data = Queue()                                                 # type: Queue[DatagramRelaySetupProfiles]
        self.from_txp_to_onion_profile_contact_updates            = Queue()                                                 # type: Queue[tuple[bool, bool, DatagramRelayAddContact | DatagramRelayRemoveContact | DatagramBlockContact]]
        self.from_txp_to_onion_profile_online_commands            = Queue()                                                 # type: Queue[DatagramRelayBringProfileOnline | DatagramRelayTakeProfileOffline]
        self.from_txp_to_rxp_datagram_local_key                   = Queue()                                                 # type: Queue[DatagramReceiverLocalKey]
        self.relay_status_messages                                = Queue()                                                 # type: Queue[str]
        self.from_sch_to_onion_socks_auth                         = Queue()                                                 # type: Queue[tuple[str, str, str]]
        self.from_srv_to_onion_contact_activity                   = Queue(maxsize=RelayLimits.CIRCUIT_ACTIVITY_QUEUE_SIZE)  # type: Queue[tuple[str, str]]
        self.packet_tracking_events                               = Queue()                                                 # type: Queue[PacketTrackingEvent]
        self.packet_tracking_history_clear                        = Queue()                                                 # type: Queue[bool]
        self.packet_tracking_history_clear_requests               = Queue()                                                 # type: Queue[bool]

        # ┌─────────────┐
        # │ GUI Signals │
        # └─────────────┘
        self.relay_gui_classify_tokens                            = Queue()  # type: Queue[bytes]
        self.classify_uploads                                     = Queue()  # type: Queue[ClassifyFileUpload | DatagramClassifyFileCancel]
        self.relay_gui_accent_colors                              = Queue()  # type: Queue[str]
        self.relay_gui_address                                    = Queue()  # type: Queue[tuple[str, str]]
        self.relay_gui_buffer_key                                 = Queue()  # type: Queue[BufferKey]
        self.relay_gui_close_migration_requests                   = Queue()  # type: Queue[DatagramCloseMigrationRequest]
        self.relay_gui_close_migration_responses                  = Queue()  # type: Queue[DatagramCloseMigrationResponse]
        self.relay_gui_confirmation_code_consumed                 = Queue()  # type: Queue[datetime]
        self.relay_gui_contact_requests                           = Queue()  # type: Queue[tuple[datetime, str, str, str]]
        self.relay_gui_contact_updates                            = Queue()  # type: Queue[tuple[QueueSignal, str, str]]
        self.relay_gui_deleted_public_keys                        = Queue()  # type: Queue[tuple[datetime, str, str]]
        self.relay_gui_fingerprints                               = Queue()  # type: Queue[tuple[datetime, bytes, bytes]]
        self.relay_gui_group_events                               = Queue()  # type: Queue[tuple[datetime, DatagramHeader, str, str, tuple[str, ...], str] | RelayGroupDeletion]
        self.relay_gui_group_refresh_events                       = Queue()  # type: Queue[tuple[datetime, str, str, str]]
        self.relay_gui_hide_migration_ccodes                      = Queue()  # type: Queue[DatagramHideMigrationCCode]
        self.relay_gui_log_messages                               = Queue()  # type: Queue[tuple[datetime, str]]
        self.relay_gui_migration_confirmation_codes               = Queue()  # type: Queue[DatagramMigrationRequest]
        self.relay_gui_migration_requests                         = Queue()  # type: Queue[RelayMigrationRequest]
        self.relay_gui_migration_responses                        = Queue()  # type: Queue[RelayMigrationResponse]
        self.relay_gui_onion_circuits                             = Queue()  # type: Queue[tuple[RelayOnionCircuit, ...] | tuple[RelayContactCircuits, ...]]
        self.relay_gui_partial_address_changes                    = Queue()  # type: Queue[tuple[datetime, str, str]]
        self.relay_gui_partial_public_keys                        = Queue()  # type: Queue[RelayPublicKeyInput]
        self.relay_gui_partial_tfc_addresses                      = Queue()  # type: Queue[tuple[datetime, str, str]]
        self.relay_gui_profile_buffer_keys                        = Queue()  # type: Queue[dict[OnionPublicKeyProfile, BufferKey]]
        self.relay_gui_profile_statuses                           = Queue()  # type: Queue[tuple[datetime, str, bool, str]]
        self.relay_gui_profiles                                   = Queue()  # type: Queue[tuple[tuple[str, str, bool], ...]]
        self.relay_gui_public_keys                                = Queue()  # type: Queue[tuple[datetime, str, str, str, str]]
        self.relay_gui_setup_completed                            = Queue()  # type: Queue[datetime]
        self.relay_gui_status_messages                            = Queue()  # type: Queue[tuple[datetime, str]]
        self.relay_gui_tor_status                                 = Queue()  # type: Queue[tuple[datetime, str]]


        # ┌───────────────────┐
        # │ Contact Discovery │
        # └───────────────────┘
        self.from_srv_to_crm_contact_request_addresses            = Queue(maxsize=RelayLimits.CONTACT_REQUEST_QUEUE_SIZE)  # type: Queue[RelayProfileContactRequest]
        self.from_cli_to_srv_url_tokens                           = Queue()                                                # type: Queue[tuple[OnionPublicKeyContact, O[str]]]
        self.from_cli_to_onion_url_tokens                         = Queue()                                                # type: Queue[tuple[OnionPublicKeyProfile, OnionPublicKeyContact, O[str]]]
        self.from_gui_to_sch_group_member_refresh                 = Queue()                                                # type: Queue[tuple[str, str, str]]

        # ┌───────┐
        # │ Comms │
        # └───────┘

        # Addresses
        self.from_crm_to_diff_comp_received_addresses             = Queue()  # type: Queue[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]]
        self.from_rec_to_diff_comp_purported_addresses            = Queue()  # type: Queue[tuple[OnionPublicKeyProfile, str]]
        self.from_gui_to_diff_comp_user_selected_address          = Queue()  # type: Queue[O[OnionPublicKeyContact]]

        # X448 public keys
        self.from_txp_to_sxy_outgoing_x448_public_keys            = Queue()  # type: Queue[DatagramHybridPublicKey]
        self.from_rec_to_diff_comp_user_input_x448_public_keys    = Queue()  # type: Queue[tuple[OnionPublicKeyContact, str, OnionPublicKeyProfile]]
        self.from_cli_to_diff_comp_received_x448_public_keys      = Queue()  # type: Queue[tuple[OnionPublicKeyContact, X448PubKey, OnionPublicKeyProfile]]
        self.from_rec_to_diff_comp_public_keys                    = Queue()  # type: Queue[OnionPublicKeyProfile]

        # ---

        # Outgoing messages
        self.from_txp_to_sxy_datagram_messages                    = Queue()  # type: Queue[DatagramOutgoingMessage]
        self.from_sxy_to_rxp_datagram_messages                    = Queue()  # type: Queue[DatagramOutgoingMessage]
        # Incoming messages
        self.from_cli_to_rxp_datagram_messages                    = Queue()  # type: Queue[DatagramIncomingMessage]

        # Used only by Tor-backed security E2E tests to intercept one encrypted
        # incoming datagram before the normal Receiver write path.
        self.e2e_security_hold_next_incoming                      = Queue()                                            # type: Queue[bool]
        self.e2e_security_captured_incoming                       = Queue()                                            # type: Queue[DatagramIncomingMessage]
        self.from_cli_to_rxp_contact_online_statuses              = Queue()                                            # type: Queue[DatagramContactOnlineStatus]
        self.from_onion_to_rxp_profile_statuses                   = Queue()                                            # type: Queue[DatagramProfileOnlineStatus]
        self.from_gui_to_rxp_whois_group_members                  = Queue()                                            # type: Queue[DatagramWhoisGroupMember]
        self.from_gui_to_rxp_whois_group_ids                      = Queue()                                            # type: Queue[DatagramWhoisGroupID]
        self.from_gmm_to_rxp_group_notifications                  = Queue(maxsize=ReceiverLimits.DATAGRAM_QUEUE_SIZE)  # type: Queue[DatagramReceiverGroupNotification]
        self.from_cli_to_npv_datagram_messages                    = Queue()                                            # type: Queue[DatagramIncomingNoiseMessage]

        # Outgoing files
        self.from_txp_to_sxy_datagram_file_mcast                  = Queue()  # type: Queue[DatagramFileMulticast]

        # Incoming files
        self.from_cli_to_rxp_datagram_file_mcast                  = Queue()  # type: Queue[DatagramFileMulticast]
        self.relay_runtime_settings_to_dst                        = Queue()  # type: Queue[ReplaySettingUpdate]

        # Commands
        self.from_txp_to_rep_datagram_command                     = Queue()  # type: Queue[DatagramRelayCommand]
        self.from_txp_to_rxp_datagram_command                     = Queue()  # type: Queue[DatagramReceiverCommand | DatagramFilePassthrough]
        self.from_txp_to_cli_buffer_key                           = Queue()  # type: Queue[BufferKey]

        # Outgoing group management messages
        self.from_txp_to_srv_datagram_group_mgmt_invite           = Queue()  # type: Queue[DatagramGroupInvite]
        self.from_txp_to_srv_datagram_group_mgmt_join             = Queue()  # type: Queue[DatagramGroupJoin]
        self.from_txp_to_srv_datagram_group_mgmt_add              = Queue()  # type: Queue[DatagramGroupAddMember]
        self.from_txp_to_srv_datagram_group_mgmt_rem              = Queue()  # type: Queue[DatagramGroupRemMember]
        self.from_txp_to_srv_datagram_group_mgmt_exit             = Queue()  # type: Queue[DatagramGroupExit]
        self.from_txp_to_srv_datagram_contact_cards               = Queue()  # type: Queue[DatagramRelayContactCard]
        self.from_txp_to_srv_datagram_migration_requests          = Queue()  # type: Queue[DatagramMigrationRequest]
        self.from_txp_to_srv_datagram_migration_responses         = Queue()  # type: Queue[DatagramMigrationResponse]

        # Incoming group management messages
        self.from_cli_to_rpe_datagram_group_mgmt_invite           = Queue()  # type: Queue[DatagramGroupInvite]
        self.from_cli_to_rpe_datagram_group_mgmt_join             = Queue()  # type: Queue[DatagramGroupJoin]
        self.from_cli_to_rpe_datagram_group_mgmt_add              = Queue()  # type: Queue[DatagramGroupAddMember]
        self.from_cli_to_rpe_datagram_group_mgmt_rem              = Queue()  # type: Queue[DatagramGroupRemMember]
        self.from_cli_to_rpe_datagram_group_mgmt_exit             = Queue()  # type: Queue[DatagramGroupExit]

        self.from_tor_to_sch_client_tor_data                      = Queue()  # type: Queue[TorDataTuple]
        self.from_rec_to_crm_accept_requests_setting              = Queue()  # type: Queue[bool]
        self.from_rec_to_sch_client_contact_mgmt_commands         = Queue()  # type: Queue[ClientMgmtCommandTuple | DatagramBlockContact | dict[OnionPublicKeyProfile, X448PrivKey]]
        self.from_cli_to_gmm_group_mgmt_messages                  = Queue()  # type: Queue[GroupMgmtMessageTuple]
        self.from_any_to_gmm_group_structures                     = Queue()  # type: Queue[object]
        self.from_rec_to_crm_contact_list_mgmt                    = Queue()  # type: Queue[ContactListMgmtTuple]
        self.from_gui_to_crm_dismissed_contact_requests           = Queue()  # type: Queue[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]]
        self.from_rec_to_gmm_group_mgmt                           = Queue()  # type: Queue[GroupMgmtTuple]

        # Relay teardown related
        self.close_onion_service_signal                           = Queue()  # type: Queue[MonitorQueueSignal]
        self.to_process_monitor                                   = Queue()  # type: Queue[MonitorQueueSignal]
        self.exit                                                 = Queue()  # type: Queue[MonitorQueueSignal]
        self.unit_test                                            = Queue()  # type: Queue[BoolUnitTesting]
