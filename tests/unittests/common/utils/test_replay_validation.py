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
from unittest import TestCase
from unittest.mock import Mock, patch

from src.common.statics import CompoundFieldLength, DatagramHeader, FieldLength, ProgramID, QubesLimits, RelayCommand, RelayLimits
from src.common.utils import replay_validation as validation
from src.common.utils.io_replay import make_numbered_packet
from src.datagrams.rp_rx.group_notification import GROUP_NOTIFICATION_PAYLOAD_MAX
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, RELAY_COMMAND_SETTINGS
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough


class TestCachedPacketValidation(TestCase):
    """Test replay wire budgets, counter identity, and parser selection."""

    def test_source_size_limits_follow_wire_headers(self) -> None:
        """Select fixed, file, fanout, and Relay command budgets from the prefix."""
        cases = ((DatagramHeader.COMMAND, CompoundFieldLength.CACHED_COMMAND_DATAGRAM),
                 (DatagramHeader.MESSAGE, CompoundFieldLength.CACHED_MESSAGE_DATAGRAM_MAX),
                 (DatagramHeader.FILE, CompoundFieldLength.CACHED_FILE_MULTICAST_MAX),
                 (DatagramHeader.PASSTHROUGH_FILE, CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                  + DatagramFilePassthrough.MAX_PAYLOAD_SIZE),
                 (DatagramHeader.DECLASSIFY_FILE, CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                  + DatagramDeclassifyFile.MAX_NAME_BYTES + 1 + RelayLimits.MAX_FILE_SIZE),
                 (DatagramHeader.HYBRID_PUBLIC_KEY, CompoundFieldLength.CACHED_SOURCE_FANOUT_MAX),
                 (DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES,
                  QubesLimits.RELAY_RECORD_BYTES),
                 (DatagramHeader.RELAY_COMMAND + RelayCommand.RESET_SCREEN,
                  CompoundFieldLength.NUMBERED_RELAY_COMMAND_HEADER),
                 (DatagramHeader.RELAY_COMMAND + RelayCommand.ADD_NEW_CONTACT,
                  CompoundFieldLength.CACHED_SOURCE_FANOUT_MAX))
        for payload, expected in cases:
            with self.subTest(payload=payload):
                self.assertEqual(validation.cached_packet_size_limit(ProgramID.TX, make_numbered_packet(1, payload)),
                                 expected)
        for payload in (b'?', DatagramHeader.RELAY_COMMAND + b'??'):
            with self.assertRaises(ValueError):
                validation.cached_packet_size_limit(ProgramID.TX, make_numbered_packet(1, payload))

    def test_relay_size_limits_and_invalid_namespaces(self) -> None:
        """Use Receiver budgets and reject headers outside the selected namespace."""
        cases = ((DatagramHeader.COMMAND, CompoundFieldLength.CACHED_COMMAND_RECEIVER_PACKET),
                 (DatagramHeader.MESSAGE, CompoundFieldLength.CACHED_MESSAGE_RECEIVER_PACKET_MAX),
                 (DatagramHeader.FILE, CompoundFieldLength.CACHED_FILE_FRAGMENT_MAX),
                 (DatagramHeader.PASSTHROUGH_FILE, CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                  + FieldLength.TIMESTAMP_LONG + DatagramFilePassthrough.MAX_PAYLOAD_SIZE),
                 (DatagramHeader.CLASSIFY_FILE_FRAGMENT, CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                  + FieldLength.TIMESTAMP_LONG + 48 + RelayLimits.FILE_FRAGMENT_SIZE + 32),
                 (DatagramHeader.NOTIFY_GROUP_ADD_MEMBER, CompoundFieldLength.NUMBERED_DATAGRAM_HEADER
                  + FieldLength.TIMESTAMP_LONG + GROUP_NOTIFICATION_PAYLOAD_MAX),
                 (DatagramHeader.CONTACT_STATUS, CompoundFieldLength.CACHED_RECEIVER_STATUS_MAX))
        for header, expected in cases:
            self.assertEqual(validation.cached_packet_size_limit(ProgramID.RP, make_numbered_packet(1, header)), expected)
        for namespace, invalid_header in ((ProgramID.RX, DatagramHeader.COMMAND), (ProgramID.RP, b'?')):
            with self.assertRaises(ValueError):
                validation.cached_packet_size_limit(namespace, make_numbered_packet(1, invalid_header))

    def test_packet_identity_and_namespace_are_validated(self) -> None:
        """Reject mismatching filenames and programs without a replay output path."""
        packet = make_numbered_packet(1, DatagramHeader.COMMAND)
        for number in (0, 2):
            with self.assertRaises(ValueError):
                validation.validate_cached_packet(ProgramID.TX, number, packet)
        with self.assertRaises(ValueError):
            validation.validate_cached_packet(ProgramID.RX, 1, packet)

    def test_source_and_destination_parsers_receive_payload_and_timestamp(self) -> None:
        """Remove framing before calling the selected existing datagram parser."""
        parser = Mock()
        with patch.dict(validation.SOURCE_DATAGRAM_PARSERS, {DatagramHeader.COMMAND: parser}):
            validation.validate_cached_packet(ProgramID.TX, 1, make_numbered_packet(1, DatagramHeader.COMMAND + b'body'))
        self.assertEqual(parser.call_args.args[1], b'body')
        self.assertIsInstance(parser.call_args.args[0], datetime)
        parser.reset_mock()
        timestamp = datetime(2026, 10, 29, 12, 34, 56, 120000)
        timestamp_bytes = int(timestamp.strftime('%Y%m%d%H%M%S%f')[:-4]).to_bytes(FieldLength.TIMESTAMP_LONG)
        with patch.dict(validation.DESTINATION_DATAGRAM_PARSERS, {DatagramHeader.COMMAND: parser}):
            validation.validate_cached_packet(ProgramID.RP, 1,
                                              make_numbered_packet(1, DatagramHeader.COMMAND + timestamp_bytes + b'body'))
        parser.assert_called_once_with(timestamp, b'body')

    def test_relay_commands_select_setup_control_setting_and_domain_parsers(self) -> None:
        """Validate command payloads without executing their Relay behavior."""
        timestamp = datetime.now()
        with patch.object(DatagramRelaySetupProfiles, 'validate_cached_payload') as setup:
            validation._validate_relay_command(timestamp, RelayCommand.ONION_SERVICE_SETUP_PROFILES + b'ciphertext')
        setup.assert_called_once_with(b'ciphertext')
        validation.validate_cached_packet(ProgramID.TX, 1,
                                          make_numbered_packet(1, DatagramHeader.RELAY_COMMAND + RelayCommand.RESET_SCREEN))
        with self.assertRaises(ValueError):
            validation._validate_relay_command(timestamp, RelayCommand.RESET_SCREEN + b'trailing')
        setting = next(iter(RELAY_COMMAND_SETTINGS))
        with patch.object(DatagramRelayChangeSetting, 'from_txp_rep_bytes') as parse_setting:
            validation._validate_relay_command(timestamp, setting + b'value')
        parse_setting.assert_called_once_with(timestamp, setting + b'value')
        parser = Mock()
        with patch.dict(validation.RELAY_COMMAND_PARSERS, {RelayCommand.ADD_NEW_CONTACT: parser}):
            validation._validate_relay_command(timestamp, RelayCommand.ADD_NEW_CONTACT + b'contact')
        parser.assert_called_once_with(timestamp, b'contact')
