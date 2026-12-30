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

import unittest

from src.backend.transmitter.key_exchanges.key_trust_level import (
    EXISTING_KEX_STATUSES,
    GROUP_ELIGIBLE_KEX_STATUSES,
    KEX_STATUS_DISPLAY_NAMES,
    KEX_STATUS_TO_TRUST_LEVEL,
    PSK_COMPLETE_KEX_STATUSES,
    PSK_KEX_STATUSES,
    PSK_TRUST_LEVEL_TO_KEX_STATUS,
    PUB_KEY_AUTH_KEX_STATUSES,
    PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
    TRUST_LEVEL_EXPLANATIONS,
    TrustLevel,
)
from src.common.statics import KexStatus


class TestTrustLevelMappings(unittest.TestCase):
    """Test the complete mapping between user trust and key-exchange state."""

    def test_trust_level_scale_is_contiguous_and_unique(self) -> None:
        """Expose every selectable trust level in its stable numeric order."""
        self.assertEqual(tuple(TrustLevel), (TrustLevel.COMPROMISED,
                                             TrustLevel.TOFU,
                                             TrustLevel.LEVEL_1,
                                             TrustLevel.LEVEL_2,
                                             TrustLevel.LEVEL_3,
                                             TrustLevel.LEVEL_4,
                                             TrustLevel.LEVEL_5,
                                             TrustLevel.LEVEL_6,
                                             TrustLevel.LEVEL_7,
                                             TrustLevel.LEVEL_8,
                                             TrustLevel.LEVEL_9,
                                             TrustLevel.FACE_TO_FACE))
        self.assertEqual(tuple(map(int, TrustLevel)), tuple(range(-1, 11)))

    def test_public_key_levels_map_to_their_authentication_states(self) -> None:
        """Map every public-key trust choice to the corresponding stored status."""
        expected = {
            TrustLevel.COMPROMISED : KexStatus.PUB_KEY_POSSIBLY_COMPROMISED,
            TrustLevel.TOFU        : KexStatus.PUB_KEY_UNVERIFIED_TOFU,
            TrustLevel.LEVEL_1     : KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_TEXT,
            TrustLevel.LEVEL_2     : KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_TEXT,
            TrustLevel.LEVEL_3     : KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL,
            TrustLevel.LEVEL_4     : KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL,
            TrustLevel.LEVEL_5     : KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL_VIDEO,
            TrustLevel.LEVEL_6     : KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_TEXT,
            TrustLevel.LEVEL_7     : KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL_VIDEO,
            TrustLevel.LEVEL_8     : KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL,
            TrustLevel.LEVEL_9     : KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL_VIDEO,
            TrustLevel.FACE_TO_FACE: KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING,
        }

        self.assertEqual(PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS, expected)
        self.assertEqual(PUB_KEY_AUTH_KEX_STATUSES, tuple(expected.values()))

    def test_psk_levels_expose_only_supported_authentication_media(self) -> None:
        """Limit PSK trust choices and distinguish incomplete key delivery."""
        expected = {
            TrustLevel.COMPROMISED : KexStatus.PSK_NO_RX_PSK,
            TrustLevel.LEVEL_1     : KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM,
            TrustLevel.LEVEL_3     : KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP,
            TrustLevel.FACE_TO_FACE: KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING,
        }

        self.assertEqual(PSK_TRUST_LEVEL_TO_KEX_STATUS, expected)
        self.assertEqual(PSK_KEX_STATUSES, tuple(expected.values()))
        self.assertEqual(PSK_COMPLETE_KEX_STATUSES, tuple(expected.values())[1:])

    def test_reverse_and_category_mappings_cover_every_authenticated_status(self) -> None:
        """Provide one inverse trust value and the intended status categories."""
        expected_inverse = {
            **{status: level for level, status in PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS.items()},
            **{status: level for level, status in PSK_TRUST_LEVEL_TO_KEX_STATUS.items()},
        }
        expected_group_statuses = tuple(status for status, level in expected_inverse.items()
                                        if level >= TrustLevel.TOFU
                                        and status != KexStatus.PSK_NO_RX_PSK)

        self.assertEqual(KEX_STATUS_TO_TRUST_LEVEL, expected_inverse)
        self.assertEqual(EXISTING_KEX_STATUSES, PUB_KEY_AUTH_KEX_STATUSES + PSK_KEX_STATUSES)
        self.assertEqual(GROUP_ELIGIBLE_KEX_STATUSES, expected_group_statuses)
        self.assertNotIn(KexStatus.PUB_KEY_POSSIBLY_COMPROMISED, GROUP_ELIGIBLE_KEX_STATUSES)
        self.assertNotIn(KexStatus.PSK_NO_RX_PSK, GROUP_ELIGIBLE_KEX_STATUSES)

    def test_user_facing_text_covers_all_states_and_levels(self) -> None:
        """Supply the exact label and explanation for every status and trust choice."""
        expected_status_names = {
            KexStatus.NONE                                         : 'None',
            KexStatus.PUB_KEY_PENDING                              : 'Pending',
            KexStatus.PUB_KEY_POSSIBLY_COMPROMISED                 : 'Possibly compromised',
            KexStatus.PUB_KEY_UNVERIFIED_TOFU                      : 'TOFU',
            KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_TEXT       : 'Unencrypted text',
            KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_TEXT         : 'Unverified E2EE text',
            KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL       : 'Unencrypted call',
            KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL         : 'Unverified E2EE call',
            KexStatus.PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL_VIDEO : 'Unencrypted video call',
            KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_TEXT         : 'Verified E2EE text',
            KexStatus.PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL_VIDEO   : 'Unverified E2EE video call',
            KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL         : 'Verified E2EE call',
            KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL_VIDEO   : 'Verified E2EE video call',
            KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING : 'Face-to-face meeting',
            KexStatus.PSK_NO_RX_PSK                                : 'No Receiver PSK',
            KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM       : 'Non-safe medium',
            KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP             : 'Dead drop',
            KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING: 'Face-to-face meeting',
        }
        expected_explanations = {
            TrustLevel.COMPROMISED : 'This key exchange is possibly compromised.',
            TrustLevel.TOFU        : ('Trust on first use. The key exchange has not been verified, '
                                      'or it was verified with a stanger.'),
            TrustLevel.LEVEL_1     : 'The fingerprints were verified over chat without end-to-end encryption.',
            TrustLevel.LEVEL_2     : ('The fingerprints were verified over chat with unverified '
                                      'end-to-end encryption.'),
            TrustLevel.LEVEL_3     : ('The fingerprints were verified over a normal phone call that does not '
                                      'use end-to-end encryption.'),
            TrustLevel.LEVEL_4     : ('The fingerprints were verified over an unverified, end-to-end '
                                      'encrypted call.'),
            TrustLevel.LEVEL_5     : ('The fingerprints were verified over an unverified video call that does '
                                      'not use end-to-end encryption.'),
            TrustLevel.LEVEL_6     : 'The fingerprints were verified over a verified, end-to-end encrypted chat.',
            TrustLevel.LEVEL_7     : ('The fingerprints were verified over an unverfied, end-to-end encrypted '
                                      'video call.'),
            TrustLevel.LEVEL_8     : 'The fingerprints were verified over a verified, end-to-end encrypted call.',
            TrustLevel.LEVEL_9     : ('The fingerprints were verified over a verified, end-to-end encrypted '
                                      'video call.'),
            TrustLevel.FACE_TO_FACE: 'The fingerprints were verified over a face-to-face meeting.',
        }

        self.assertEqual(KEX_STATUS_DISPLAY_NAMES, expected_status_names)
        self.assertEqual(TRUST_LEVEL_EXPLANATIONS, expected_explanations)
