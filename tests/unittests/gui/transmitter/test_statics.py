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

from src.backend.transmitter.key_exchanges.key_trust_level import KEX_STATUS_DISPLAY_NAMES, PSK_TRUST_LEVEL_TO_KEX_STATUS, TrustLevel
from src.common.statics import CryptoVarLength, FieldLength, KexStatus, TFCSettingKey, TxCommand
from src.gui.common.theme.colors import (
    TEXT_CAUTION,
    TEXT_NEW,
    TRUST_COMPROMISED,
    TRUST_FACE_TO_FACE,
    TRUST_LEVEL_2,
    TRUST_LEVEL_3,
    TRUST_LEVEL_4,
    TRUST_LEVEL_5,
    TRUST_LEVEL_6,
    TRUST_LEVEL_7,
    TRUST_LEVEL_8,
    TRUST_LEVEL_9,
    TRUST_TOFU,
)
from src.gui.transmitter import statics


class TestTransmitterStatics(unittest.TestCase):
    """Protect GUI metadata contracts with the domain and shared theme owners."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_trust_colors_match_theme_roles(self) -> None:
        """Use distinct display colors for compromise and authentication assurance."""
        expected = {
            TrustLevel.COMPROMISED: TRUST_COMPROMISED,
            TrustLevel.TOFU: TRUST_TOFU,
            TrustLevel.LEVEL_1: TEXT_CAUTION,
            TrustLevel.LEVEL_2: TRUST_LEVEL_2,
            TrustLevel.LEVEL_3: TRUST_LEVEL_3,
            TrustLevel.LEVEL_4: TRUST_LEVEL_4,
            TrustLevel.LEVEL_5: TRUST_LEVEL_5,
            TrustLevel.LEVEL_6: TRUST_LEVEL_6,
            TrustLevel.LEVEL_7: TRUST_LEVEL_7,
            TrustLevel.LEVEL_8: TRUST_LEVEL_8,
            TrustLevel.LEVEL_9: TRUST_LEVEL_9,
            TrustLevel.FACE_TO_FACE: TRUST_FACE_TO_FACE,
        }
        self.assertEqual(statics.TRUST_LEVEL_COLORS, expected)
        self.assertEqual(set(statics.TRUST_LEVEL_COLORS), set(TrustLevel))
        self.assertEqual(statics.CAUTION_TEXT_COLOR, TEXT_CAUTION)
        self.assertEqual(statics.SUCCESS_TEXT_COLOR, TEXT_NEW)

    def test_key_input_dimensions_match_domain_lengths_and_transfer_instructions(self) -> None:
        """Keep key input dimensions intact and direct local-key setup guidance to the Help article."""
        self.assertEqual(statics.LOCAL_KEY_CHUNK_SIZE, 3)
        self.assertEqual(statics.LOCAL_KEY_PLACEHOLDER, '0' * int(CryptoVarLength.ENCODED_B10_LKPK))
        self.assertEqual(len(statics.LOCAL_KEY_CHUNK_LETTERS),
                         (len(statics.LOCAL_KEY_PLACEHOLDER) + 2) // 3)
        self.assertEqual(statics.LOCAL_KEY_CHUNK_LETTERS, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123')
        self.assertEqual(statics.ACCOUNT_CHUNK_SIZE, 7)
        self.assertEqual(statics.PUBLIC_KEY_CHUNK_SIZE, 7)
        self.assertEqual(statics.PUBLIC_KEY_GRID_COLUMNS, 4)
        self.assertEqual(statics.NICK_MAX_LENGTH, int(CryptoVarLength.PADDING) - 1)
        self.assertEqual(statics.LOCAL_KEY_SETUP_INFO, 'See the Help article for Local Key Setup instructions.')

    def test_security_guidance_preserves_fingerprint_and_psk_cleanup_requirements(self) -> None:
        """Keep the explicit identity comparison and destruction requirements visible to the user."""
        self.assertIn('verify the printed fingerprint', statics.PRINTED_FINGERPRINT_VERIFICATION_PROMPT)
        self.assertIn('fingerprints in this window', statics.PRINTED_FINGERPRINT_VERIFICATION_PROMPT)
        self.assertIn('physically destroy the PSK transmission media', statics.PSK_IMPORT_CLEANUP_WARNING_TEXT)
        self.assertIn('Do NOT give the USB flash drive back', statics.PSK_IMPORT_CLEANUP_WARNING_TEXT)
        self.assertIn('Import PSK from contact first', statics.PSK_IMPORT_PENDING_PLACEHOLDER)
        self.assertIn('stand out from other TFC users', statics.DATABASE_PADDING_WARNING)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         GUI interaction / state                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_composer_options_and_commands_keep_exact_domain_actions(self) -> None:
        """Each menu option selects one action and command completion retains only supported argument suffixes."""
        expected_actions = ('nothing', 'deselect_contact', 'clear_ephemeral_log', 'lock', 'exit')
        self.assertEqual(tuple(value for _label, value in statics.DOUBLE_SPACE_ACTION_OPTIONS), expected_actions)
        self.assertEqual(statics.DOUBLE_SPACE_ACTION_VALUES, frozenset(expected_actions))
        self.assertEqual(len({label for label, _value in statics.DOUBLE_SPACE_ACTION_OPTIONS}), 5)
        self.assertEqual(statics.COMPOSER_COMMAND_IDENTIFIERS, (
            TxCommand.ABOUT, TxCommand.CLEAR, TxCommand.CMD, TxCommand.CONNECT,
            TxCommand.EXIT, TxCommand.EXPORT, 'file', TxCommand.HISTORY, TxCommand.LOCALKEY,
            TxCommand.MSG, TxCommand.NICK, TxCommand.RESET, TxCommand.SETTINGS,
            TxCommand.VERIFY, TxCommand.RM, TxCommand.RMLOGS, TxCommand.WHISPER,
            TxCommand.WIPE))
        self.assertEqual(statics.COMPOSER_COMMANDS_WITH_ARGUMENT_SPACE,
                         frozenset((TxCommand.MSG, TxCommand.NICK, TxCommand.RM,
                                    TxCommand.RMLOGS, TxCommand.WHISPER)))
        self.assertEqual(len(set(statics.COMPOSER_COMMAND_IDENTIFIERS)), len(statics.COMPOSER_COMMAND_IDENTIFIERS))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_psk_choices_exclude_missing_receiver_key_and_match_backend_verdict_names(self) -> None:
        """PSK selection permits only completed exchange levels and pairs each tooltip with its own status."""
        self.assertEqual(statics.PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS, {
            TrustLevel.LEVEL_1: KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM,
            TrustLevel.LEVEL_3: KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP,
            TrustLevel.FACE_TO_FACE: KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING,
        })
        self.assertNotIn(TrustLevel.COMPROMISED, statics.PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS)
        for level, status in statics.PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS.items():
            with self.subTest(level=level):
                self.assertEqual(status, PSK_TRUST_LEVEL_TO_KEX_STATUS[level])
                self.assertEqual(statics.PSK_TRUST_LEVEL_TOOLTIPS[level], KEX_STATUS_DISPLAY_NAMES[status])
        self.assertEqual(set(statics.PSK_TRUST_LEVEL_TOOLTIPS), set(statics.PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS))

    def test_gui_sentinel_settings_bind_one_to_one_to_the_exact_encrypted_backend_fields(self) -> None:
        """GUI labels cannot route an appearance or visibility change to another backend setting."""
        self.assertEqual(statics.GUI_SETTING_BACKEND_KEYS, {
            statics.GUI_SETTING_ACCENT_COLOR: TFCSettingKey.ACCENT_COLOR,
            statics.GUI_SETTING_SHOW_TRUNCATED_PROFILE_ACCOUNT: TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN,
            statics.GUI_SETTING_SHOW_TRUNCATED_ACCOUNTS: TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,
            statics.GUI_SETTING_SHOW_GROUP_ID: TFCSettingKey.SHOW_GROUP_ID_IN,
            statics.GUI_SETTING_DOUBLE_SPACE_ACTION: TFCSettingKey.DOUBLE_SPACE_ACTION,
        })
        self.assertEqual(len(set(statics.GUI_SETTING_BACKEND_KEYS.values())), 5)
        for sentinel in statics.GUI_SETTING_BACKEND_KEYS:
            self.assertTrue(sentinel.startswith('__gui_'))
            self.assertTrue(sentinel.endswith('__'))

    def test_settings_groups_have_unique_labeled_keys_and_complete_access_control_sections(self) -> None:
        """Every settings row retains a display label and every protected action appears exactly once."""
        settings = []
        access_keys = ()
        for group, keys in statics.SETTINGS_GROUPS:
            if group == statics.ACCESS_CONTROLS_GROUP:
                access_keys = keys
            for key in keys:
                self.assertNotIn(key, settings)
                settings.append(key)
                backend_key = statics.GUI_SETTING_BACKEND_KEYS.get(key, key)
                label_key = backend_key
                self.assertIn(label_key, statics.SETTING_LABELS)
                self.assertTrue(statics.SETTING_LABELS[label_key])
        section_keys = []
        for _section, columns in statics.ACCESS_CONTROL_SECTIONS:
            for column in columns:
                section_keys.extend(column)
        self.assertEqual(tuple(section_keys), access_keys)
        self.assertEqual(len(set(section_keys)), len(section_keys))
        self.assertIn(TFCSettingKey.AUTH_WIPE, access_keys)
        self.assertIn(TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION, access_keys)
        self.assertIn(TFCSettingKey.AUTH_GROUP_MEMBERS, access_keys)

    def test_navigation_sentinels_are_distinct_from_contact_addresses_and_group_selectors(self) -> None:
        """Keep synthetic window and link identifiers separate from account addresses and each other."""
        self.assertNotEqual(statics.SYSTEM_LOG_ACCOUNT, statics.ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        for sentinel in (statics.SYSTEM_LOG_ACCOUNT, statics.ADD_CONTACT_PLACEHOLDER_ACCOUNT):
            self.assertTrue(sentinel.startswith('__'))
            self.assertNotEqual(sentinel, 'a' * int(FieldLength.ONION_ADDRESS))
            self.assertFalse(sentinel.startswith(statics.GROUP_SELECTOR_PREFIX))
        self.assertEqual(statics.GROUP_SELECTOR_PREFIX, '__group__:')
        self.assertEqual(statics.TM_CANCEL_LINK_PREFIX, 'tfc-tm-cancel:')


if __name__ == '__main__':
    unittest.main()
