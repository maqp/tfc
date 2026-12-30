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

import enum

from enum import IntEnum

from src.common.statics import KexStatus


@enum.unique
class TrustLevel(IntEnum):
    """Authentication trust levels shown in transmitter key verification UI."""
    COMPROMISED  = -1
    TOFU         = 0
    LEVEL_1      = 1
    LEVEL_2      = 2
    LEVEL_3      = 3
    LEVEL_4      = 4
    LEVEL_5      = 5
    LEVEL_6      = 6
    LEVEL_7      = 7
    LEVEL_8      = 8
    LEVEL_9      = 9
    FACE_TO_FACE = 10


PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS = {
    TrustLevel.COMPROMISED  : KexStatus.PUB_KEY_POSSIBLY_COMPROMISED,
    TrustLevel.TOFU         : KexStatus.PUB_KEY_UNVERIFIED_TOFU,
    TrustLevel.LEVEL_1      : KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_TEXT,
    TrustLevel.LEVEL_2      : KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_TEXT,
    TrustLevel.LEVEL_3      : KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL,
    TrustLevel.LEVEL_4      : KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL,
    TrustLevel.LEVEL_5      : KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL_VIDEO,
    TrustLevel.LEVEL_6      : KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_TEXT,
    TrustLevel.LEVEL_7      : KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL_VIDEO,
    TrustLevel.LEVEL_8      : KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL,
    TrustLevel.LEVEL_9      : KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL_VIDEO,
    TrustLevel.FACE_TO_FACE : KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING,
}

PSK_TRUST_LEVEL_TO_KEX_STATUS = {
    TrustLevel.COMPROMISED  : KexStatus.PSK_NO_RX_PSK,
    TrustLevel.LEVEL_1      : KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM,
    TrustLevel.LEVEL_3      : KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP,
    TrustLevel.FACE_TO_FACE : KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING,
}

KEX_STATUS_TO_TRUST_LEVEL = {
    **{status: level for level, status in PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS.items()},
    **{status: level for level, status in PSK_TRUST_LEVEL_TO_KEX_STATUS    .items()},
}

PUB_KEY_AUTH_KEX_STATUSES   = tuple(PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS.values())
PSK_KEX_STATUSES            = tuple(PSK_TRUST_LEVEL_TO_KEX_STATUS.values())
PSK_COMPLETE_KEX_STATUSES   = tuple(status for status in PSK_KEX_STATUSES if status != KexStatus.PSK_NO_RX_PSK)
GROUP_ELIGIBLE_KEX_STATUSES = tuple(status for status, trust_level in KEX_STATUS_TO_TRUST_LEVEL.items()
                                    if trust_level >= TrustLevel.TOFU and status != KexStatus.PSK_NO_RX_PSK)
EXISTING_KEX_STATUSES       = PUB_KEY_AUTH_KEX_STATUSES + PSK_KEX_STATUSES

KEX_STATUS_DISPLAY_NAMES = {
    KexStatus.NONE                                          : 'None',
    KexStatus.PUB_KEY_PENDING                               : 'Pending',
    KexStatus.PUB_KEY_POSSIBLY_COMPROMISED                  : 'Possibly compromised',
    KexStatus.PUB_KEY_UNVERIFIED_TOFU                       : 'TOFU',
    KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_TEXT        : 'Unencrypted text',
    KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_TEXT          : 'Unverified E2EE text',
    KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL        : 'Unencrypted call',
    KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL          : 'Unverified E2EE call',
    KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL_VIDEO  : 'Unencrypted video call',
    KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_TEXT          : 'Verified E2EE text',
    KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL_VIDEO    : 'Unverified E2EE video call',
    KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL          : 'Verified E2EE call',
    KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL_VIDEO    : 'Verified E2EE video call',
    KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING  : 'Face-to-face meeting',
    KexStatus.PSK_NO_RX_PSK                                 : 'No Receiver PSK',
    KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM        : 'Non-safe medium',
    KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP              : 'Dead drop',
    KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING : 'Face-to-face meeting',
}

TRUST_LEVEL_EXPLANATIONS = {
    TrustLevel.COMPROMISED  : 'This key exchange is possibly compromised.',
    TrustLevel.TOFU         : 'Trust on first use. The key exchange has not been verified, or it was verified with a stanger.',
    TrustLevel.LEVEL_1      : 'The fingerprints were verified over chat without end-to-end encryption.',
    TrustLevel.LEVEL_2      : 'The fingerprints were verified over chat with unverified end-to-end encryption.',
    TrustLevel.LEVEL_3      : 'The fingerprints were verified over a normal phone call that does not use end-to-end encryption.',
    TrustLevel.LEVEL_4      : 'The fingerprints were verified over an unverified, end-to-end encrypted call.',
    TrustLevel.LEVEL_5      : 'The fingerprints were verified over an unverified video call that does not use end-to-end encryption.',
    TrustLevel.LEVEL_6      : 'The fingerprints were verified over a verified, end-to-end encrypted chat.',
    TrustLevel.LEVEL_7      : 'The fingerprints were verified over an unverfied, end-to-end encrypted video call.',
    TrustLevel.LEVEL_8      : 'The fingerprints were verified over a verified, end-to-end encrypted call.',
    TrustLevel.LEVEL_9      : 'The fingerprints were verified over a verified, end-to-end encrypted video call.',
    TrustLevel.FACE_TO_FACE : 'The fingerprints were verified over a face-to-face meeting.',
}
