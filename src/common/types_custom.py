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

from typing import NewType

BoolAuthenticate              = NewType('BoolAuthenticate',             bool)
BoolCachePacket               = NewType('BoolCachePacket',              bool)
BoolContactIsBlocked          = NewType('BoolContactIsBlocked',         bool)
BoolDatagramDompleted         = NewType('BoolDatagramDompleted',        bool)
BoolExportLog                 = NewType('BoolExportLog',                bool)
BoolIsFileCommand             = NewType('BoolIsFileCommand',            bool)
BoolIsOnline                  = NewType('BoolIsOnline',                 bool)
BoolIsPending                 = NewType('BoolIsPending',                bool)
BoolIsWhisperedMessage        = NewType('BoolIsWhisperedMessage',       bool)
BoolLogAsPlaceHolder          = NewType('BoolLogAsPlaceHolder',         bool)
BoolLogMessages               = NewType('BoolLogMessages',              bool)
BoolLogThisAssemblyPacket     = NewType('BoolLogThisAssemblyPacket',    bool)
BoolRespectWhisperMsg         = NewType('BoolRespectWhisperMsg',        bool)
BoolRespectSelfDestructMsg    = NewType('BoolRespectSelfDestructMsg',   bool)
BoolRespectMsgDelReq          = NewType('BoolRespectMsgDelReq',         bool)
BoolRekeyDB                   = NewType('BoolRekeyDB',                  bool)
BoolReplaceDB                 = NewType('BoolReplaceDB',                bool)
BoolSelectWinByCmd            = NewType('BoolSelectWinByCmd',           bool)
BoolSettingValue              = NewType('BoolSettingValue',             bool)
BoolShowMessagePreview        = NewType('BoolShowMessagePreview',       bool)
BoolShowNotifications         = NewType('BoolShowNotifications',        bool)
BoolUnitTesting               = NewType('BoolUnitTesting',              bool)
BytesAssembledFile            = NewType('BytesAssembledFile',          bytes)
BytesAssembledMessage         = NewType('BytesAssembledMessage',       bytes)
BytesFile                     = NewType('BytesFile',                   bytes)
BytesGroupMsgData             = NewType('BytesGroupMsgData',           bytes)
BytesMasterKeyHash            = NewType('BytesMasterKeyHash',          bytes)
BytesMessage                  = NewType('BytesMessage',                bytes)
BytesMessageID                = NewType('BytesMessageID',              bytes)
BytesMsgDeleteAt              = NewType('BytesMsgDeleteAt',            bytes)
BytesMsgTimestamp             = NewType('BytesMsgTimestamp',           bytes)
BytesRawMasterKey             = NewType('BytesRawMasterKey',           bytes)
BytesRelayCommand             = NewType('BytesRelayCommand',           bytes)
BytesServerB85Payload         = NewType('BytesServerB85Payload',       bytes)
BytesWindowUID                = NewType('BytesWindowUID',              bytes)
FloatCheckDelay               = NewType('FloatCheckDelay',             float)
FloatRxReceiveTimeout         = NewType('FloatRxReceiveTimeout',       float)
FloatTxInterPacketDelay       = NewType('FloatTxInterPacketDelay',     float)
IntArgon2MemoryCost           = NewType('IntArgon2MemoryCost',           int)
IntArgon2Parallelism          = NewType('IntArgon2Parallelism',          int)
IntArgon2TimeCost             = NewType('IntArgon2TimeCost',             int)
IntSelfDestructMsgTimer       = NewType('IntSelfDestructMsgTimer',       int)
IntMsgToLoad                  = NewType('IntMsgToLoad',                  int)
IntOrderNo                    = NewType('IntOrderNo',                    int)
IntOrderNoPinned              = NewType('IntOrderNoPinned',              int)
IntPortNumberFlask            = NewType('IntPortNumberFlask',            int)
IntPortNumberTor              = NewType('IntPortNumberTor',              int)
IntRatchetOffset              = NewType('IntRatchetOffset',              int)
IntRatchetOffsetLocalKey      = NewType('IntRatchetOffsetLocalKey',      int)
IntStdInFD                    = NewType('IntStdInFD',                    int)
StrContactBufferFileDir       = NewType('StrContactBufferFileDir',       str)
StrOnionAddressContact        = NewType('StrOnionAddressContact',        str)
StrOnionAddressUser           = NewType('StrOnionAddressUser',           str)
StrPlaintextMessage           = NewType('StrPlaintextMessage',           str)
StrSelection                  = NewType('StrSelection',                  str)
StrSettingValue               = NewType('StrSettingValue',               str)
StrTorPathToBinary            = NewType('StrTorPathToBinary',            str)
StrTorPathToControlSocketFile = NewType('StrTorPathToControlSocketFile', str)
StrUniqueBufferedFileName     = NewType('StrUniqueBufferedFileName',     str)
StrURLToken                   = NewType('StrURLToken',                   str)
StrWindowName                 = NewType('StrWindowName',                 str)

# Launch args
BoolLocalTest        = NewType('BoolLocalTest',        bool)
BoolDataDiodeSockets = NewType('BoolDataDiodeSockets', bool)
BoolQubes            = NewType('BoolQubes',            bool)
BoolTestRun          = NewType('BoolTestRun',          bool)
IntLocalTestProfile  = NewType('IntLocalTestProfile',   int)

# Settings
BoolAcceptFilesByDefault        = NewType('BoolAcceptFilesByDefault',         bool)
BoolAllowContactRequests        = NewType('BoolAllowContactRequests',         bool)
BoolAskPasswordForLogAccess     = NewType('BoolAskPasswordForLogAccess',      bool)
BoolConfirmTMFiles              = NewType('BoolConfirmTMFiles',               bool)
BoolDelMsgOnRequest             = NewType('BoolDelMsgOnRequest',              bool)
BoolLogFileMasking              = NewType('BoolLogFileMasking',               bool)
BoolLogMessagesByDefault        = NewType('BoolLogMessagesByDefault',         bool)
BoolLoadMessageLogAutomatically = NewType('BoolLoadMessageLogAutomatically',  bool)
BoolNewMessageNotifyPreview     = NewType('BoolNewMessageNotifyPreview',      bool)
BoolOskAnimate                  = NewType('BoolOskAnimate',                   bool)
BoolOskRandomize                = NewType('BoolOskRandomize',                 bool)
BoolRequireResends              = NewType('BoolRequireResends',               bool)
BoolRequireActionAuthentication = NewType('BoolRequireActionAuthentication',  bool)
BoolShowNotificationsByDefault  = NewType('BoolShowNotificationsByDefault',   bool)
BoolTrafficMasking              = NewType('BoolTrafficMasking',               bool)
FloatNewMessageNotifyDuration   = NewType('FloatNewMessageNotifyDuration',   float)
FloatTMDelay                    = NewType('FloatTMDelay',                    float)
FloatTMRandomDelay              = NewType('FloatTMRandomDelay',              float)
FloatTMStaticDelay              = NewType('FloatTMStaticDelay',              float)
IntAutoLockTimeout              = NewType('IntAutoLockTimeout',                int)
IntHashRatchetMaxLimit          = NewType('IntHashRatchetMaxLimit',            int)
IntAutoreplayTimes              = NewType('IntAutoreplayTimes',                int)

IntDeadInterfaceNotificationDelay = NewType('IntDeadInterfaceNotificationDelay', int)
IntDeadInterfacePacketThreshold   = NewType('IntDeadInterfacePacketThreshold',   int)

IntMaxDecompressSizeMB      = NewType('IntMaxDecompressSizeMB',      int)
IntMaxNumberOfContacts      = NewType('IntMaxNumberOfContacts',      int)
IntMaxNumberOfGroupMembers  = NewType('IntMaxNumberOfGroupMembers',  int)
IntMaxNumberOfGroups        = NewType('IntMaxNumberOfGroups',        int)
IntMaxNumberOfProfiles      = NewType('IntMaxNumberOfProfiles',      int)
IntMessageTextContrast      = NewType('IntMessageTextContrast',      int)
IntOskContrast              = NewType('IntOskContrast',              int)
IntOskFontSize              = NewType('IntOskFontSize',              int)
IntOskShade                 = NewType('IntOskShade',                 int)
StrAccentColor              = NewType('StrAccentColor',              str)
StrContactAddressVisibility = NewType('StrContactAddressVisibility', str)
StrDoubleSpaceAction        = NewType('StrDoubleSpaceAction',        str)
StrGroupIDVisibility        = NewType('StrGroupIDVisibility',        str)
StrProfileAddressVisibility = NewType('StrProfileAddressVisibility', str)

# Gateway Settings
BoolUseSerialUSBAdapter   = NewType('BoolUseSerialUSBAdapter',  bool)
IntSerialBaudrate         = NewType('IntSerialBaudrate',         int)
IntSerialErrorCorrection  = NewType('IntSerialErrorCorrection',  int)
StrBuiltInSerialInterface = NewType('StrBuiltInSerialInterface', str)
