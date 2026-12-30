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

import json

from copy import copy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, MagicMock, patch

from src.common.exceptions import CriticalError, SerialInterfaceError, SoftError
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.launch_args import LaunchArgumentsRelay, LaunchArgumentsTCB
from src.common.statics import (
    CompoundFieldLength,
    DataDir,
    ProgramID,
    ProgramName,
    SerialLiterals,
    SettingLimitsBool,
    STANDARD_SERIAL_BAUDRATES,
    TFCSettingKey,
)
from src.common.types_compound import GatewaySettingValue
from src.common.types_custom import (
    BoolDataDiodeSockets,
    BoolLocalTest,
    BoolQubes,
    BoolRequireResends,
    BoolTestRun,
    BoolUseSerialUSBAdapter,
    IntSerialBaudrate,
    IntSerialErrorCorrection,
    StrBuiltInSerialInterface,
)
from src.database.db_settings_gateway import GatewaySettings
from tests.utils import TFCTestCase


class TestGatewaySettings(TFCTestCase):
    """Test typed serial settings, JSON persistence, and hardware setup."""

    def setUp(self) -> None:
        """Provide isolated local-test launch arguments."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.arguments = LaunchArgumentsTCB(program_name       = ProgramName.TRANSMITTER,
                                            program_id         = ProgramID.TX,
                                            local_test         = BoolLocalTest(True),
                                            data_diode_sockets = BoolDataDiodeSockets(False),
                                            qubes              = BoolQubes(False))

    def settings(self) -> GatewaySettings:
        """Create settings without touching the process-wide user-data directory."""
        with patch('src.database.db_settings_gateway.ensure_dir'), \
             patch('os.path.isfile', return_value=False), \
             patch.object(GatewaySettings, 'store_settings'):
            settings = GatewaySettings(self.arguments)
        settings.file_name = str(Path(self.directory.name) / 'serial.json')
        return settings

    def test_require_resends_json_round_trip_preserves_other_gateway_edits(self) -> None:
        """Use the file's latest boolean and preserve edits made by another gateway worker."""
        writer = self.settings()
        reader = self.settings()
        self.assertIs(writer.require_resends, False)
        writer.store_settings()
        reader.load_settings()

        writer.set_require_resends(BoolRequireResends(True))
        reader.change_setting(TFCSettingKey.SERIAL_BAUDRATE, '38400')
        writer.set_require_resends(BoolRequireResends(False))
        reader.load_settings()
        self.assertEqual(reader.serial_baudrate, 38400)
        self.assertIs(reader.require_resends, False)
        with patch.object(reader, 'store_settings') as store:
            reader.set_require_resends(BoolRequireResends(False))
            store.assert_not_called()

        path   = Path(reader.file_name)
        record = json.loads(path.read_text())
        record['require_resends'] = True
        path.write_text(json.dumps(record))
        writer.load_settings()
        self.assertIs(writer.require_resends, True)
        self.assertEqual(writer.serial_baudrate, 38400)

        record['require_resends'] = 'true'
        path.write_text(json.dumps(record))
        writer.load_settings()
        self.assertIs(writer.require_resends, False)
        self.assertIs(json.loads(path.read_text())['require_resends'], False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Typed Settings and Validation                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_defaults_dispatch_and_serial_delays(self) -> None:
        """Expose defaults and update every typed serial setting."""
        settings = self.settings()
        defaults = {'serial_baudrate'           : 19200,
                    'serial_error_correction'   : 5,
                    'use_serial_usb_adapter'    : True,
                    'built_in_serial_interface' : 'ttyS0'}
        self.assertEqual(settings.to_dict(), {**defaults, 'serial_interfaces': [], 'require_resends': False})
        self.assertEqual(settings.session_serial_baudrate,         19200)
        self.assertEqual(settings.session_serial_error_correction, 5)
        self.assertTrue(settings.session_usb_serial_adapter)

        values: dict[str, GatewaySettingValue] = {
            'serial_baudrate'           : IntSerialBaudrate(115200),
            'serial_error_correction'   : IntSerialErrorCorrection(3),
            'use_serial_usb_adapter'    : BoolUseSerialUSBAdapter(False),
            'built_in_serial_interface' : StrBuiltInSerialInterface('ttyUSB0'),
        }
        for key, value in values.items():
            with self.subTest(key=key):
                settings.set_setting_value(key, value)
                self.assertEqual(settings.get_setting_value(key), value)
        self.assertEqual(settings.to_dict(), {**values, 'serial_interfaces': [], 'require_resends': False})

        for baudrate, expected in ((IntSerialBaudrate(50),     (0.8, 0.4)),
                                   (IntSerialBaudrate(115200), (0.1, 0.05))):
            with self.subTest(baudrate=baudrate):
                self.assertEqual(settings.calculate_serial_delays(baudrate), expected)

    def test_parsing_and_serial_limits_reject_invalid_values(self) -> None:
        """Reject malformed input, non-standard baudrates, and invalid keys."""
        settings = self.settings()
        for parser, value in ((settings.parse_bool_value, 'yes'), (settings.parse_int_value, 'fast')):
            with self.subTest(value=value):
                self.assert_se(f"Error: Invalid setting value '{value}'.", parser, value)

        for baudrate in STANDARD_SERIAL_BAUDRATES:
            settings.validate_serial_baudrate_value(IntSerialBaudrate(baudrate))

        cases = ((49,        "Error: Value for setting 'serial_baudrate' must be between 50 and 921600."),
                 (28_800,    'Error: Select a standard serial baud rate.'),
                 (76_800,    'Error: Select a standard serial baud rate.'),
                 (500_000,   'Error: Select a standard serial baud rate.'),
                 (921_601,   "Error: Value for setting 'serial_baudrate' must be between 50 and 921600."),
                 (4_000_000, "Error: Value for setting 'serial_baudrate' must be between 50 and 921600."))

        for baudrate, message in cases:
            with self.subTest(baudrate=baudrate):
                self.assert_se(message, settings.validate_serial_baudrate_value, IntSerialBaudrate(baudrate))

        self.assert_se("Error: Value for setting 'serial_error_correction' must be between 1 and 127.",
                       settings.validate_serial_error_correction_value, IntSerialErrorCorrection(-1))

        limits = (MagicMock(value=2), MagicMock(value=3))
        with patch.object(GatewaySettings, 'get_bool_setting_limits', return_value=limits):
            self.assert_se('Error: Invalid boolean setting value.',
                           settings.validate_bool_setting_value, BoolUseSerialUSBAdapter(True))

        for method, args in ((settings.get_setting_value, ('bad',)),
                             (settings.set_setting_value, ('bad', IntSerialBaudrate(1))),
                             (settings.validate_int_setting_value, ('bad', IntSerialBaudrate(1)))):
            with self.subTest(method=method.__name__):
                with self.assertRaises(KeyError):
                    method(*args)

    def test_category_helpers_reject_keys_from_other_setting_types(self) -> None:
        """Fail closed when typed helpers receive a key from another category."""
        settings = self.settings()
        with self.assertRaises(KeyError):
            settings.set_bool_setting_value(TFCSettingKey.SERIAL_BAUDRATE, BoolUseSerialUSBAdapter(True))
        with self.assertRaises(KeyError):
            settings.set_int_setting_value('use_serial_usb_adapter', IntSerialBaudrate(19200))
        with self.assertRaises(KeyError):
            settings.set_str_setting_value(TFCSettingKey.SERIAL_BAUDRATE,
                                           StrBuiltInSerialInterface('ttyS0'))
        with self.assertRaises(KeyError):
            settings.to_bool_setting_value(TFCSettingKey.SERIAL_BAUDRATE, True)
        with self.assertRaises(KeyError):
            settings.to_int_setting_value(TFCSettingKey.ACCENT_COLOR, 1)
        with self.assertRaises(KeyError):
            settings.get_int_setting_limits(TFCSettingKey.ACCENT_COLOR)

        self.assertEqual(settings.get_bool_setting_limits(), (SettingLimitsBool.MIN, SettingLimitsBool.MAX))

    def test_change_setting_parses_each_editable_type_and_persists(self) -> None:
        """Apply valid command values and store every successful change once."""
        settings = self.settings()
        with patch.object(settings, 'store_settings') as store:
            settings.change_setting('use_serial_usb_adapter',              'false')
            settings.change_setting(TFCSettingKey.SERIAL_BAUDRATE,         '115200')
            settings.change_setting(TFCSettingKey.SERIAL_ERROR_CORRECTION, '3')

        self.assertFalse(settings.use_serial_usb_adapter)
        self.assertEqual(settings.serial_baudrate, 115200)
        self.assertEqual(settings.serial_error_correction, 3)
        self.assertEqual(store.call_count, 3)

        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Invalid attribute type'):
                settings.change_setting(TFCSettingKey.ACCENT_COLOR, '#ffffff')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              JSON and Setup                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_json_storage_round_trips_and_repairs_invalid_fields(self) -> None:
        """Persist valid records and replace malformed fields with safe defaults."""
        settings = self.settings()
        settings.set_setting_value('serial_baudrate', IntSerialBaudrate(115200))
        settings.store_settings()
        self.assertEqual(json.loads(Path(settings.file_name).read_text()), settings.to_dict())

        Path(settings.file_name).write_text(json.dumps({'serial_baudrate'            : True,
                                                         'serial_error_correction'   : '3',
                                                         'use_serial_usb_adapter'    : 'yes',
                                                         'built_in_serial_interface' : 7}))
        with patch('src.database.db_settings_gateway.os.listdir', return_value=['ttyS0']):
            settings.load_settings()
        self.assertEqual(settings.serial_baudrate, 19200)
        self.assertEqual(settings.serial_error_correction, 5)
        self.assertTrue(settings.use_serial_usb_adapter)
        self.assertEqual(settings.built_in_serial_interface, 'ttyS0')

        Path(settings.file_name).write_text(json.dumps({'serial_baudrate'            : 28_800,
                                                         'serial_error_correction'   : -1,
                                                         'use_serial_usb_adapter'    : False,
                                                         'built_in_serial_interface' : '../missing'}))
        with patch('src.database.db_settings_gateway.os.listdir', return_value=['ttyS0']):
            settings.load_settings()
        self.assertEqual(settings.serial_baudrate, 19200)
        self.assertEqual(settings.serial_error_correction, 5)
        self.assertFalse(settings.use_serial_usb_adapter)
        self.assertEqual(settings.built_in_serial_interface, 'ttyS0')

    def test_loading_repairs_missing_fields_and_removes_unknown_fields(self) -> None:
        """Restore omitted defaults and rewrite only the declared JSON schema."""
        settings = self.settings()
        Path(settings.file_name).write_text(json.dumps({'serial_error_correction'    : 3,
                                                         'use_serial_usb_adapter'    : False,
                                                         'built_in_serial_interface' : 'ttyS0',
                                                         'unknown'                   : 'discard me'}))
        with patch('src.database.db_settings_gateway.os.listdir', return_value=['ttyS0']):
            settings.load_settings()

        expected = {'serial_baudrate'           : 19200,
                    'serial_error_correction'   : 3,
                    'use_serial_usb_adapter'    : False,
                    'built_in_serial_interface' : 'ttyS0',
                    'require_resends'           : False,
                    'serial_interfaces'         : []}
        self.assertEqual(settings.to_dict(), expected)
        self.assertEqual(json.loads(Path(settings.file_name).read_text()), expected)

    def test_disconnected_configured_interface_is_preserved_in_json(self) -> None:
        """Do not silently replace a UART selection when its device is unplugged."""
        settings = self.settings()
        saved = settings.to_dict()
        saved['use_serial_usb_adapter'] = False
        saved['built_in_serial_interface'] = 'ttyAMA0'
        Path(settings.file_name).write_text(json.dumps(saved))
        with patch('src.database.db_settings_gateway.os.listdir', return_value=[]):
            settings.load_settings()
        self.assertEqual(settings.built_in_serial_interface, 'ttyAMA0')
        self.assertEqual(json.loads(Path(settings.file_name).read_text()), saved)

    def test_invalid_json_resets_defaults_and_hardware_setup_selects_interface(self) -> None:
        """Recover from invalid JSON and prefer USB interfaces during setup."""
        settings = self.settings()
        for serialized in ('{', '[]', 'null', 'true', '42', '"serial"'):
            with self.subTest(serialized=serialized):
                Path(settings.file_name).write_text(serialized)
                settings.load_settings()
                self.assertEqual(settings.settings_reset_warning,
                                 f"Invalid JSON format in '{settings.file_name}'.\n"
                                 'Serial interface settings have been set to default values.')
                self.assertEqual(json.loads(Path(settings.file_name).read_text()),
                                 {**settings.defaults, 'serial_interfaces': [], 'require_resends': False})
        settings.local_testing_mode = BoolLocalTest(False)
        with patch('src.database.db_settings_gateway.os.listdir', return_value=['ttyUSB0']):
            settings.setup()
        self.assertTrue(settings.use_serial_usb_adapter)
        with patch('src.database.db_settings_gateway.os.listdir', return_value=['ttyS0']):
            settings.setup()
        self.assertFalse(settings.use_serial_usb_adapter)
        with patch('src.database.db_settings_gateway.os.listdir', return_value=[]), \
             patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(SerialInterfaceError, SerialInterfaceError.DISCONNECTED):
                settings.setup()

    def test_constructor_selects_new_or_existing_database_path(self) -> None:
        """Initialize new storage once and load an existing settings file directly."""
        for exists in (False, True):
            with patch('src.database.db_settings_gateway.ensure_dir') as ensure_directory, \
                 patch('os.path.isfile', return_value=exists), \
                 patch.object(GatewaySettings, 'setup')               as setup, \
                 patch.object(GatewaySettings, 'store_settings')      as store, \
                 patch.object(GatewaySettings, 'load_settings')       as load:
                settings = GatewaySettings(self.arguments)

            ensure_directory.assert_called_once_with(DataDir.USER_DATA)
            self.assertEqual(settings.key_list, list(GatewaySettings.SETTING_KEYS))
            self.assertEqual(settings.defaults, {'serial_baudrate'           : 19200,
                                                 'serial_error_correction'   : 5,
                                                 'use_serial_usb_adapter'    : True,
                                                 'built_in_serial_interface' : 'ttyS0'})
            self.assertEqual(setup.call_count, int(not exists))
            self.assertEqual(store.call_count, int(not exists))
            self.assertEqual(load.call_count,  int(exists))

    def test_race_condition_delay_uses_encoded_packet_lengths(self) -> None:
        """Account for one packet and two command datagrams at the selected baudrate."""
        codec = MagicMock()
        codec.encode.side_effect = [bytes(100), bytes(30)]
        with patch('src.database.db_settings_gateway.RSCodec', return_value=codec) as codec_factory, \
             patch('src.database.db_settings_gateway.os.urandom', side_effect=lambda length: bytes(length)) as urandom:
            delay = GatewaySettings.calculate_race_condition_delay(IntSerialErrorCorrection(5),
                                                                   IntSerialBaudrate(19200))

        self.assertEqual(delay, (100 + 2 * 30) * SerialLiterals.BAUDS_PER_BYTE.value / 19200)
        codec_factory.assert_called_once_with(10)
        self.assertEqual(urandom.call_args_list,
                         [call(CompoundFieldLength.PACKET), call(CompoundFieldLength.COMMAND_DATAGRAM)])
        self.assertEqual(codec.encode.call_count, 2)

    def test_serial_interfaces_round_trip_and_failed_save_preserves_configuration(self) -> None:
        """Persist device selections and retain both disk and memory after a failed edit."""
        settings = self.settings()
        settings.local_testing_mode = BoolLocalTest(False)
        worker = copy(settings)
        self.assertFalse(worker.refresh_serial_interfaces())
        original = SerialInterfaceSettings('/dev/ttyUSB0', 'Receiver', True)
        settings.save_serial_interfaces([original])
        self.assertTrue(worker.refresh_serial_interfaces())
        self.assertEqual(worker.serial_interfaces, [original])
        self.assertFalse(worker.refresh_serial_interfaces())
        saved = Path(settings.file_name).read_bytes()
        settings.serial_interfaces = []
        settings.load_settings()
        self.assertEqual(settings.serial_interfaces, [original])

        replacement = SerialInterfaceSettings('/dev/ttyUSB1', 'Relay', False)
        for failure in (OSError('disk full'), ValueError('too large')):
            with self.subTest(failure=failure):
                with patch.object(settings, 'store_settings', side_effect=failure):
                    with self.assertRaises(type(failure)):
                        settings.save_serial_interfaces([replacement])
                self.assertEqual(settings.serial_interfaces, [original])
                self.assertEqual(Path(settings.file_name).read_bytes(), saved)
                self.assertFalse(worker.refresh_serial_interfaces())
        settings.save_serial_interfaces([replacement])
        self.assertTrue(worker.refresh_serial_interfaces())
        self.assertEqual(worker.serial_interfaces, [replacement])

    def test_local_test_interfaces_configure_links_without_writing_settings(self) -> None:
        """Apply mock device selections to either local link or the standalone simulator."""
        settings = self.settings()
        interfaces = [SerialInterfaceSettings('/dev/custom', 'Test link', False)]
        with patch.object(settings, 'store_settings') as store:
            settings.save_serial_interfaces(interfaces)
            self.assertEqual(settings.local_test_interfaces,
                             [SerialInterfaceSettings('/dev/ttyUSB0', 'Test link', False)])
            for attribute in ('local_test_input', 'local_test_output'):
                with self.subTest(attribute=attribute):
                    link = MagicMock()
                    with patch.object(settings, attribute, link):
                        settings.save_serial_interfaces(interfaces)
                    link.configure.assert_called_once_with(interfaces)
            store.assert_not_called()

    def test_save_serial_settings_updates_each_program_file_for_next_session(self) -> None:
        """Use the same per-program JSON and leave the live serial settings active until restart."""
        arguments = (self.arguments,
                     LaunchArgumentsRelay(local_test=BoolLocalTest(True), data_diode_sockets=BoolDataDiodeSockets(False),
                                          qubes=BoolQubes(False), test_run=BoolTestRun(False)),
                     replace(self.arguments, program_name=ProgramName.RECEIVER, program_id=ProgramID.RX))
        interface = SerialInterfaceSettings('/dev/ttyUSB3', 'Diode', True)
        with patch('src.database.db_settings_gateway.DataDir', USER_DATA=self.directory.name):
            for launch, filename in zip(arguments, ('tx_serial_settings.json', 'rp_serial_settings.json',
                                                     'rx_serial_settings.json'), strict=True):
                with self.subTest(filename=filename):
                    settings = GatewaySettings(launch)
                    settings.serial_interfaces = [interface]
                    settings.save_serial_settings(IntSerialBaudrate(38400), IntSerialErrorCorrection(8), interfaces=None)
                    saved = json.loads((Path(self.directory.name) / filename).read_text())
                    self.assertEqual(saved['serial_baudrate'], 38400)
                    self.assertEqual(saved['serial_error_correction'], 8)
                    self.assertEqual(saved['serial_interfaces'], [interface.to_dict()])
                    self.assertEqual(settings.session_serial_baudrate, 19200)
                    self.assertEqual(settings.session_serial_error_correction, 5)
                    restarted = GatewaySettings(launch)
                    self.assertEqual(restarted.session_serial_baudrate, 38400)
                    self.assertEqual(restarted.session_serial_error_correction, 8)

    def test_save_serial_settings_and_physical_interfaces_are_atomic(self) -> None:
        """Use a single atomic file write and roll back all configured values on error."""
        settings = self.settings()
        settings.local_testing_mode = BoolLocalTest(False)
        settings.store_settings()
        path     = Path(settings.file_name)
        original = path.read_bytes()
        device   = SerialInterfaceSettings('/dev/ttyUSB1', 'Diode', True)
        baudrate = IntSerialBaudrate(38400)
        parity   = IntSerialErrorCorrection(8)
        for invalid_baudrate, invalid_parity in ((IntSerialBaudrate(9601), parity), (baudrate, IntSerialErrorCorrection(0))):
            with self.assertRaises(SoftError):
                settings.save_serial_settings(invalid_baudrate, invalid_parity, interfaces=[device])
        with patch('src.database.db_settings_gateway.os.replace', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                settings.save_serial_settings(baudrate, parity, interfaces=[device])
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(settings.serial_baudrate, 19200)
        self.assertEqual(settings.serial_error_correction, 5)
        self.assertEqual(settings.serial_interfaces, [])
        self.assertEqual(settings.serial_interfaces_revision.value, 0)

        settings.save_serial_settings(baudrate, parity, interfaces=[device])
        self.assertEqual(json.loads(path.read_text()), settings.to_dict())
        self.assertEqual(settings.serial_interfaces_revision.value, 1)

    def test_save_serial_settings_with_mock_interfaces_preserves_hardware_configuration(self) -> None:
        """Roll back simulator edits after failure and keep simulated paths out of JSON."""
        settings  = self.settings()
        device    = SerialInterfaceSettings('/dev/ttyUSB3', 'Physical diode', True)
        simulated = SerialInterfaceSettings('/dev/ttyUSB0', 'Simulated diode', False)
        settings.serial_interfaces = [device]
        link = MagicMock(interfaces=list(settings.local_test_interfaces))
        for local_link in (None, link):
            with self.subTest(local_link=local_link):
                settings.local_test_output = local_link
                previous = list(settings.local_test_interfaces)
                with patch.object(settings, 'store_settings', side_effect=ValueError('too large')):
                    with self.assertRaisesRegex(ValueError, 'too large'):
                        settings.save_serial_settings(IntSerialBaudrate(38400), IntSerialErrorCorrection(8),
                                                      interfaces=[simulated])
                self.assertEqual(settings.serial_baudrate, 19200)
                self.assertEqual(settings.serial_error_correction, 5)
                self.assertEqual(settings.local_test_interfaces, previous)
        self.assertEqual(link.configure.call_args_list, [call([simulated]), call(link.interfaces)])

        settings.local_test_output = None
        settings.save_serial_settings(IntSerialBaudrate(38400), IntSerialErrorCorrection(8), interfaces=[simulated])
        self.assertEqual(settings.local_test_interfaces, [simulated])
        saved = json.loads(Path(settings.file_name).read_text())
        self.assertEqual(saved['serial_interfaces'], [device.to_dict()])

    def test_invalid_interface_records_reset_json_and_selection_to_defaults(self) -> None:
        """Restore default settings after reading malformed or duplicate device records."""
        settings = self.settings()
        original = SerialInterfaceSettings('/dev/ttyUSB0', 'Receiver', True)
        invalid_records: tuple[object, ...] = ({}, [None], [original.to_dict(), original.to_dict()])
        for records in invalid_records:
            with self.subTest(records=records):
                settings.serial_baudrate   = IntSerialBaudrate(38400)
                settings.serial_interfaces = [original]
                serialized = json.dumps({**settings.to_dict(), 'serial_interfaces': records})
                Path(settings.file_name).write_text(serialized)
                settings.load_settings()
                expected = {**settings.defaults, 'serial_interfaces': [], 'require_resends': False}
                self.assertEqual(json.loads(Path(settings.file_name).read_text()), expected)
                self.assertEqual(settings.to_dict(), expected)
                self.assertTrue(settings.settings_reset_warning)

    def test_failed_atomic_write_removes_temporary_file_and_preserves_saved_json(self) -> None:
        """Keep the previous file intact when replacement fails or serialization is too large."""
        settings = self.settings()
        settings.store_settings()
        saved = Path(settings.file_name).read_bytes()
        with patch('src.database.db_settings_gateway.os.replace', side_effect=OSError('replace failed')):
            with self.assertRaises(OSError):
                settings.store_settings()
        self.assertEqual(list(Path(self.directory.name).iterdir()), [Path(settings.file_name)])
        self.assertEqual(Path(settings.file_name).read_bytes(), saved)

        with patch.object(settings, 'MAX_FILE_BYTES', 1):
            with self.assertRaisesRegex(ValueError, 'maximum file size'):
                settings.store_settings()
        self.assertEqual(Path(settings.file_name).read_bytes(), saved)
