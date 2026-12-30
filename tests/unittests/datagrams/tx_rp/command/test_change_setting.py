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

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, RelayCommand, SettingLimitsInt, TFCSettingKey
from src.common.types_custom import StrSettingValue
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings
from tests.unittests.datagrams.helpers import TIMESTAMP, unchecked


class TestDatagramRelayChangeSetting(unittest.TestCase):
    """Test persistent setting mappings, value formats, and accessors."""

    def test_all_settings_use_their_explicit_command_mapping(self) -> None:
        """Preserve each setting discriminator at the unusual parser boundary."""
        cases = (
            (TFCSettingKey.SERIAL_ERROR_CORRECTION, RelayCommand.SET_ERROR_CORRECTION,    b'7',      7),
            (TFCSettingKey.SERIAL_BAUDRATE,         RelayCommand.SET_BAUDRATE,            b'115200', 115_200),
            (TFCSettingKey.ALLOW_CONTACT_REQUESTS,  RelayCommand.MANAGE_CONTACT_REQUESTS, b'\x01',   True),
            (TFCSettingKey.REQUIRE_RESENDS,         RelayCommand.SET_REQUIRE_RESENDS,     b'\x00',   False),
            (TFCSettingKey.AUTOREPLAY_TIMES,        RelayCommand.SET_AUTOREPLAY_TIMES,    b'3',      3),
            (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, RelayCommand.SET_DEAD_INTERFACE_DELAY, b'30', 30),
            (TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, RelayCommand.SET_DEAD_INTERFACE_THRESHOLD, b'10', 10),
        )

        for setting, command, value, decoded in cases:
            with self.subTest(setting=setting):
                datagram = DatagramRelayChangeSetting(setting, value)
                restored = DatagramRelayChangeSetting.from_txp_rep_bytes(TIMESTAMP, command + value)

                self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + command + value)
                self.assertIs(datagram.setting_key, setting)
                self.assertEqual(datagram.setting_value, value)
                self.assertIs(restored.setting_key, setting)
                self.assertEqual(restored.setting_value, value)
                self.assertIs(restored.ts, TIMESTAMP)
                if isinstance(decoded, bool):
                    self.assertIs(restored.boolean_value, decoded)
                else:
                    self.assertEqual(restored.integer_value, decoded)

    def test_text_and_boundary_integer_values_are_accepted(self) -> None:
        """Encode ASCII text and accept every supported numeric boundary."""
        cases = (
            (TFCSettingKey.SERIAL_ERROR_CORRECTION, str(SettingLimitsInt.SERIAL_ERROR_CORRECTION_MIN)),
            (TFCSettingKey.SERIAL_ERROR_CORRECTION, str(SettingLimitsInt.SERIAL_ERROR_CORRECTION_MAX)),
            (TFCSettingKey.SERIAL_BAUDRATE,         '50'),
            (TFCSettingKey.SERIAL_BAUDRATE,         '921600'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        str(SettingLimitsInt.AUTOREPLAY_TIMES_MIN)),
            (TFCSettingKey.AUTOREPLAY_TIMES,        str(SettingLimitsInt.AUTOREPLAY_TIMES_MAX)),
            (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, str(SettingLimitsInt.DEAD_INTERFACE_DELAY_MIN)),
            (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, str(SettingLimitsInt.DEAD_INTERFACE_DELAY_MAX)),
            (TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, str(SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MIN)),
            (TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, str(SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MAX)),
        )

        for setting, value in cases:
            with self.subTest(setting=setting, value=value):
                datagram = DatagramRelayChangeSetting(setting, StrSettingValue(value))
                payload  = datagram.to_txp_rep_bytes()[len(DatagramHeader.RELAY_COMMAND):]
                restored = DatagramRelayChangeSetting.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.setting_value, value.encode())
                self.assertEqual(datagram.integer_value, int(value))
                self.assertEqual(restored.integer_value, int(value))

    def test_constructor_rejects_invalid_key_type_and_timestamp(self) -> None:
        """Reject settings outside the Relay mapping and invalid receive metadata."""
        with self.assertRaisesRegex(ValidationError, 'invalid setting key'):
            DatagramRelayChangeSetting(TFCSettingKey.ACCENT_COLOR, b'#abcdef')
        with self.assertRaisesRegex(ValidationError, 'invalid setting key'):
            DatagramRelayChangeSetting(unchecked('serial_baudrate'), b'9600')
        with self.assertRaisesRegex(ValidationError, 'invalid timestamp'):
            DatagramRelayChangeSetting(TFCSettingKey.SERIAL_BAUDRATE, b'9600', unchecked(0))

    def test_boolean_settings_reject_values_other_than_zero_and_one(self) -> None:
        """Accept only binary zero and one, excluding textual lookalikes."""
        for value in (b'\x02', b'0', b'1', b'true', b'false', '0', '1'):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    DatagramRelayChangeSetting(TFCSettingKey.ALLOW_CONTACT_REQUESTS, unchecked(value))

    def test_integer_settings_reject_bad_decimal_format_and_out_of_range_values(self) -> None:
        """Reject out-of-range integers and alternate decimal ASCII spellings."""
        cases = (
            (TFCSettingKey.SERIAL_ERROR_CORRECTION, b'0'),
            (TFCSettingKey.SERIAL_ERROR_CORRECTION, b'128'),
            (TFCSettingKey.SERIAL_BAUDRATE,         b'123'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'0'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'51'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'+1'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'01'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b' 1'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'1 '),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'1.0'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'\xff'),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b''),
            (TFCSettingKey.AUTOREPLAY_TIMES,        b'1234567'),
            (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, b'0'),
            (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, b'604801'),
            (TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, b'0'),
            (TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, b'1000001'),
        )

        for setting, value in cases:
            with self.subTest(setting=setting, value=value):
                with self.assertRaises(ValidationError):
                    DatagramRelayChangeSetting(setting, value)

    def test_values_reject_non_ascii_text_and_non_text_or_bytes_types(self) -> None:
        """Translate text encoding failures and reject unrelated runtime types."""
        with self.assertRaisesRegex(ValidationError, 'not ASCII'):
            DatagramRelayChangeSetting(TFCSettingKey.AUTOREPLAY_TIMES, unchecked('é'))
        with self.assertRaisesRegex(ValidationError, 'invalid type'):
            DatagramRelayChangeSetting(TFCSettingKey.AUTOREPLAY_TIMES, unchecked(1))

    def test_accessors_reject_the_wrong_setting_category(self) -> None:
        """Prevent boolean and integer interpretations from crossing domains."""
        with self.assertRaisesRegex(ValidationError, 'not boolean-valued'):
            _ = DatagramRelayChangeSetting(TFCSettingKey.AUTOREPLAY_TIMES, b'2').boolean_value
        with self.assertRaisesRegex(ValidationError, 'not integer-valued'):
            _ = DatagramRelayChangeSetting(TFCSettingKey.REQUIRE_RESENDS, b'\x01').integer_value

    def test_parser_rejects_unknown_unrelated_and_malformed_commands(self) -> None:
        """Require a mapped Relay command header plus a nonempty setting value."""
        for payload in (b'', b'U', b'??1', RelayCommand.RESET_SCREEN + b'1'):
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    DatagramRelayChangeSetting.from_txp_rep_bytes(TIMESTAMP, payload)


class TestDatagramRelayRuntimeSettings(unittest.TestCase):
    """Test the compact atomic runtime-settings snapshot."""

    def test_exact_field_order_and_parser_values(self) -> None:
        """Serialize two distinct booleans followed by a non-default replay count."""
        payload  = b'\x00\x01\x07'
        datagram = DatagramRelayRuntimeSettings(False, True, 7)
        restored = DatagramRelayRuntimeSettings.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.SET_RUNTIME_SETTINGS + payload)
        self.assertFalse(restored.allow_contact_requests)
        self.assertTrue(restored.require_resends)
        self.assertEqual(restored.autoreplay_times, 7)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_each_bad_boolean_count_and_timestamp(self) -> None:
        """Validate every runtime field without treating bool as an integer count."""
        cases = (
            (unchecked(0), True,          1,                                         None,         'invalid boolean'),
            (True,          unchecked(0), 1,                                         None,         'invalid boolean'),
            (True,          False,       -1,                                         None,         'invalid autoreplay count'),
            (True,          False,        SettingLimitsInt.AUTOREPLAY_TIMES_MAX + 1, None,         'invalid autoreplay count'),
            (True,          False,        unchecked(True),                           None,         'invalid autoreplay count'),
            (True,          False,        unchecked('1'),                            None,         'invalid autoreplay count'),
            (True,          False,        1,                                         unchecked(0), 'invalid timestamp'),
        )

        for allow, resend, count, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayRuntimeSettings(allow, resend, count, timestamp)

    def test_constructor_accepts_autoreplay_count_bounds(self) -> None:
        """Accept the minimum and maximum one-byte autoreplay counts."""
        for count in (SettingLimitsInt.AUTOREPLAY_TIMES_MIN, SettingLimitsInt.AUTOREPLAY_TIMES_MAX):
            with self.subTest(count=count):
                self.assertEqual(DatagramRelayRuntimeSettings(True, False, count).autoreplay_times, count)

    def test_parser_rejects_wrong_lengths_and_invalid_boolean_bytes(self) -> None:
        """Require three bytes and allow only 0 or 1 at each boolean position."""
        for payload in (b'', b'\x00\x01', b'\x00\x01\x01\x00', b'\x00\x01\x01\x00x'):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'relay_runtime_settings'):
                    DatagramRelayRuntimeSettings.from_txp_rep_bytes(TIMESTAMP, payload)
        for payload in (b'\x02\x01\x01', b'\x00\x02\x01'):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValidationError, 'requires boolean bytes of 0x00 or 0x01'):
                    DatagramRelayRuntimeSettings.from_txp_rep_bytes(TIMESTAMP, payload)
