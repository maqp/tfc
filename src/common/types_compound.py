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
from typing import Literal, Optional as O, TYPE_CHECKING, TypeAlias, Union

from src.common.statics import (
    DatagramHeader,
    FileReceptionMode,
    KeyDBMgmt,
    LocalKeyDBMgmt,
    LogWriterMgmt,
    QueueSignal,
    SettingLimitsBool,
    SettingLimitsFloat,
    SettingLimitsInt,
    TFCSettingKey,
)
from src.common.types_custom import (
    BoolAllowContactRequests,
    BoolAskPasswordForLogAccess,
    BoolConfirmTMFiles,
    BoolDelMsgOnRequest,
    BoolRespectSelfDestructMsg,
    BoolRespectWhisperMsg,
    BoolIsPending,
    BoolLoadMessageLogAutomatically,
    BoolLogAsPlaceHolder,
    BoolLogFileMasking,
    BoolLogMessages,
    BoolNewMessageNotifyPreview,
    BoolOskAnimate,
    BoolOskRandomize,
    BoolRequireActionAuthentication,
    BoolRequireResends,
    BoolShowNotifications,
    BoolTrafficMasking,
    BoolUseSerialUSBAdapter,
    BytesMsgDeleteAt,
    BytesMsgTimestamp,
    BytesWindowUID,
    FloatNewMessageNotifyDuration,
    FloatTMRandomDelay,
    FloatTMStaticDelay,
    IntArgon2MemoryCost,
    IntArgon2Parallelism,
    IntArgon2TimeCost,
    IntAutoLockTimeout,
    IntAutoreplayTimes,
    IntDeadInterfaceNotificationDelay,
    IntDeadInterfacePacketThreshold,
    IntHashRatchetMaxLimit,
    IntMaxDecompressSizeMB,
    IntMaxNumberOfContacts,
    IntMaxNumberOfGroupMembers,
    IntMaxNumberOfGroups,
    IntMaxNumberOfProfiles,
    IntMessageTextContrast,
    IntOskContrast,
    IntOskFontSize,
    IntOskShade,
    IntPortNumberTor,
    IntSerialBaudrate,
    IntSerialErrorCorrection,
    StrAccentColor,
    StrBuiltInSerialInterface,
    StrContactAddressVisibility,
    StrDoubleSpaceAction,
    StrGroupIDVisibility,
    StrProfileAddressVisibility,
)

if TYPE_CHECKING:
    from src.backend.receiver.files.contact_file_reception import PendingFileNotice
    from src.backend.transmitter.sender.public_key_input import PublicKeyInputUpdate
    from src.common.crypto.keys.lkpk_hash import LKPKHash
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import (
        BufferKey,
        HeaderKeyContact,
        HeaderKeyLocal,
        HeaderKeyUser,
        MasterKeyRekeying,
        MessageKeyContact,
        MessageKeyLocal,
        MessageKeyUser,
        MulticastFileKey,
    )
    from src.common.crypto.pt_ct import LocalKeySetCT, MulticastFileCT, PassthroughFilePT
    from src.common.entities.assembly_packet import AssemblyPacket, CommandAssemblyPacket, MessageAssemblyPacket
    from src.common.entities.window_uid import WindowUID
    from src.common.packet_tracking import PacketTrackingMetadata
    from src.datagrams.datagram import Datagram
    from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
    from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Compound Types                              │
# └───────────────────────────────────────────────────────────────────────────┘

KeyDBAddKeysetTuple              : TypeAlias = tuple[Literal[KeyDBMgmt.INSERT_ROW], 'OnionPublicKeyContact', 'HeaderKeyUser', 'MessageKeyUser', 'HeaderKeyContact', 'MessageKeyContact', 'OnionPublicKeyProfile']
KeyDBDeleteKeysetTuple           : TypeAlias = tuple[Literal[KeyDBMgmt.DELETE_ROW], 'OnionPublicKeyContact', 'OnionPublicKeyProfile']
KeyDBChangeAddressTuple          : TypeAlias = tuple[Literal[KeyDBMgmt.CHANGE_ACCOUNT], 'OnionPublicKeyProfile', 'OnionPublicKeyContact', 'OnionPublicKeyContact']
KeyDBMigrateContactTuple         : TypeAlias = tuple[Literal[KeyDBMgmt.MIGRATE_CONTACT], 'OnionPublicKeyProfile', 'OnionPublicKeyProfile', 'OnionPublicKeyContact']
KeyDBUpdateRowsTuple             : TypeAlias = tuple[Literal[KeyDBMgmt.UPDATE_ROW_COUNT], int]
KeyDBUpdateProfilesTuple         : TypeAlias = tuple[Literal[KeyDBMgmt.UPDATE_PROFILES], tuple['OnionPublicKeyProfile', ...]]
KeyDBUpdateMasterKeyTuple        : TypeAlias = tuple[Literal[KeyDBMgmt.UPDATE_MASTER_KEY], 'MasterKeyRekeying']
KeyDBWaitForSyncTuple            : TypeAlias = tuple[Literal[KeyDBMgmt.WAIT_FOR_SYNC]]
KeyDBConfirmSyncTuple            : TypeAlias = tuple[Literal[KeyDBMgmt.CONFIRM_SYNC]]
KeyDBSyncConfirmedTuple          : TypeAlias = tuple[Literal[KeyDBMgmt.CONFIRM_SYNC]]
KeyDBReleaseWaitTuple            : TypeAlias = tuple[Literal[KeyDBMgmt.RELEASE_WAIT]]
ReceiverContactPSKUpdateTuple    : TypeAlias = tuple['OnionPublicKeyProfile', 'OnionPublicKeyContact', 'HeaderKeyContact', 'MessageKeyContact', O[str], bytes, bytes]
LocalKeyDBUpsertLocalKeysetTuple : TypeAlias = tuple[Literal[LocalKeyDBMgmt.INSERT_ROW], 'HeaderKeyLocal', 'MessageKeyLocal', 'LKPKHash']
LocalKeyDBDeleteKeysetTuple      : TypeAlias = tuple[Literal[LocalKeyDBMgmt.DELETE_ROW]]
LocalKeyDBUpdateMasterKeyTuple   : TypeAlias = tuple[Literal[LocalKeyDBMgmt.UPDATE_MASTER_KEY], 'MasterKeyRekeying']
LocalKeyDBWaitForSyncTuple       : TypeAlias = tuple[Literal[LocalKeyDBMgmt.WAIT_FOR_SYNC]]
LogWriterUpdateMasterKeyTuple    : TypeAlias = tuple[Literal[LogWriterMgmt.UPDATE_MASTER_KEY], 'MasterKeyRekeying']
LogWriterWaitForSyncTuple        : TypeAlias = tuple[Literal[LogWriterMgmt.WAIT_FOR_SYNC]]
LogWriterResumeTuple             : TypeAlias = tuple[Literal[LogWriterMgmt.RELEASE_WAIT]]
TorDataTuple                     : TypeAlias = tuple[IntPortNumberTor, 'OnionPublicKeyProfile']

ClientMgmtCommandTuple           : TypeAlias = tuple[QueueSignal, list['OnionPublicKeyContact'], BoolIsPending, O[bool], 'OnionPublicKeyProfile', 'O[BufferKey]', bool]

GroupMgmtMessageTuple            : TypeAlias = tuple[
    DatagramHeader, bytes, 'OnionPublicKeyContact', 'OnionPublicKeyProfile', datetime
]

GroupMgmtTuple                   : TypeAlias = tuple[QueueSignal, 'OnionPublicKeyContact']

ContactListMgmtTuple             : TypeAlias = tuple[QueueSignal, list['OnionPublicKeyContact'], 'OnionPublicKeyProfile']

MulticastFileFragmentDict        : TypeAlias = dict['WindowUID | OnionPublicKeyContact', list['DatagramFileMulticastFragment']]

KeyStoreMgmt : TypeAlias = (KeyDBAddKeysetTuple
                            | KeyDBDeleteKeysetTuple
                            | KeyDBChangeAddressTuple
                            | KeyDBMigrateContactTuple
                            | KeyDBUpdateRowsTuple
                            | KeyDBUpdateProfilesTuple
                            | KeyDBUpdateMasterKeyTuple
                            | KeyDBWaitForSyncTuple
                            | KeyDBConfirmSyncTuple)

KeyDBAckQueueData : TypeAlias = (KeyDBReleaseWaitTuple
                                 | KeyDBSyncConfirmedTuple
                                 | KeyDBUpdateRowsTuple
                                 | KeyDBUpdateMasterKeyTuple)

LocalKeyMgmt : TypeAlias = (LocalKeyDBUpsertLocalKeysetTuple
                            | LocalKeyDBDeleteKeysetTuple
                            | LocalKeyDBUpdateMasterKeyTuple
                            | LocalKeyDBWaitForSyncTuple)

LogWriterQueueData : TypeAlias = (LogWriterUpdateMasterKeyTuple
                                  | LogWriterWaitForSyncTuple
                                  | LogWriterResumeTuple)

ContactSetting : TypeAlias = BoolLogMessages | FileReceptionMode | BoolShowNotifications

BoolSettingValue : TypeAlias = (BoolLogMessages
                                | BoolLoadMessageLogAutomatically
                                | BoolDelMsgOnRequest
                                | BoolRespectSelfDestructMsg
                                | BoolRespectWhisperMsg
                                | BoolShowNotifications
                                | BoolLogFileMasking
                                | BoolAskPasswordForLogAccess
                                | BoolConfirmTMFiles
                                | BoolTrafficMasking
                                | BoolRequireResends
                                | BoolAllowContactRequests
                                | BoolNewMessageNotifyPreview
                                | BoolOskAnimate
                                | BoolOskRandomize
                                | BoolRequireActionAuthentication
                                | BoolUseSerialUSBAdapter)

IntSettingValue : TypeAlias = (IntAutoLockTimeout
                               | IntArgon2MemoryCost
                               | IntArgon2Parallelism
                               | IntArgon2TimeCost
                               | IntMaxNumberOfGroupMembers
                               | IntMaxNumberOfGroups
                               | IntMaxNumberOfContacts
                               | IntMaxNumberOfProfiles
                               | IntMessageTextContrast
                               | IntOskContrast
                               | IntOskFontSize
                               | IntOskShade
                               | IntHashRatchetMaxLimit
                               | IntAutoreplayTimes
                               | IntDeadInterfaceNotificationDelay
                               | IntDeadInterfacePacketThreshold
                               | IntMaxDecompressSizeMB
                               | IntSerialBaudrate
                               | IntSerialErrorCorrection)

FloatSettingValue  : TypeAlias = FloatTMStaticDelay | FloatTMRandomDelay | FloatNewMessageNotifyDuration
StrTFCSettingValue : TypeAlias = (StrAccentColor
                                  | StrContactAddressVisibility
                                  | StrDoubleSpaceAction
                                  | StrGroupIDVisibility
                                  | StrProfileAddressVisibility)
# noinspection PyTypeChecker
StrSettingValueDB   : TypeAlias = StrBuiltInSerialInterface
TFCSettingValue     : TypeAlias = BoolSettingValue | IntSettingValue | FloatSettingValue | StrTFCSettingValue | FileReceptionMode
GatewaySettingValue : TypeAlias = BoolUseSerialUSBAdapter | IntSerialBaudrate | IntSerialErrorCorrection | StrSettingValueDB
SettingValue        : TypeAlias = TFCSettingValue | GatewaySettingValue

BoolSettingLimits  : TypeAlias = tuple[SettingLimitsBool, SettingLimitsBool]
IntSettingLimits   : TypeAlias = tuple[SettingLimitsInt, SettingLimitsInt]
FloatSettingLimits : TypeAlias = tuple[SettingLimitsFloat, SettingLimitsFloat]

DispatcherSettingUpdate : TypeAlias = tuple[Literal[TFCSettingKey.REQUIRE_RESENDS], BoolRequireResends]

ReplaySettingUpdate : TypeAlias = (tuple[Literal[TFCSettingKey.REQUIRE_RESENDS], BoolRequireResends]
                                   | tuple[Literal[TFCSettingKey.AUTOREPLAY_TIMES], IntAutoreplayTimes])

StandardPacketQueueData : TypeAlias = tuple['MessageAssemblyPacket',
                                            'OnionPublicKeyProfile',
                                            'OnionPublicKeyContact',
                                            BoolLogMessages,
                                            BoolLogAsPlaceHolder,
                                            BytesWindowUID,
                                            'PacketTrackingMetadata',
                                            bytes,
                                            BytesMsgTimestamp,
                                            BytesMsgDeleteAt]

CommandPacketQueueData : TypeAlias = tuple['CommandAssemblyPacket | PassthroughFilePT',
                                           O['PacketTrackingMetadata'],
                                           O[bytes],
                                           BytesMsgTimestamp]

RelayPacketQueueData : TypeAlias = Union['Datagram',
                                         'PublicKeyInputUpdate',
                                         tuple['Datagram',
                                               'PacketTrackingMetadata',
                                               bytes]]

TrafficMaskingMessageQueueData : TypeAlias = tuple['AssemblyPacket',
                                                   BoolLogMessages,
                                                   BoolLogAsPlaceHolder,
                                                   bytes,
                                                   int,
                                                   int,
                                                   list[tuple['OnionPublicKeyContact',
                                                              'PacketTrackingMetadata',
                                                              bytes]],
                                                   BytesMsgTimestamp,
                                                   BytesMsgDeleteAt]

FileTransferStatusRow       : TypeAlias = tuple[str, str, str, str, float, str]
FileTransferStatusQueueData : TypeAlias = list[Union[FileTransferStatusRow, "PendingFileNotice"]]

LogQueueData : TypeAlias = tuple[O['OnionPublicKeyProfile'],
                                 O['OnionPublicKeyContact'],
                                 'AssemblyPacket',
                                 BoolLogMessages,
                                 BoolLogAsPlaceHolder,
                                 BytesMsgTimestamp,
                                 BytesMsgDeleteAt]

LocalKeyQueueData : TypeAlias = tuple[datetime, 'LocalKeySetCT']

NormalSenderMsgBuffer : TypeAlias = dict['WindowUID', list[StandardPacketQueueData]]

DatagramBufferDict : TypeAlias = dict['WindowUID', list['DatagramIncomingMessage|DatagramOutgoingMessage']]
FileBufferDict     : TypeAlias = dict['WindowUID', tuple[datetime, 'MulticastFileCT']]

# Note: the dict keys are concatenations of
# serialized contact onion addresses, and
# file ciphertexts
FileKeyDict : TypeAlias = dict[tuple['WindowUID', bytes], 'MulticastFileKey']
