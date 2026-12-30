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

import fcntl
import json
import os

from collections.abc import Callable, Mapping, Sequence
from multiprocessing import Value
from tempfile import mkstemp
from typing import Optional as O, TYPE_CHECKING

from src.common.exceptions import CriticalError, SerialInterfaceError, SoftError
from src.common.gateway.reed_solomon import RSCodec
from src.common.gateway.serial_interface import SerialInterfaceSettings, validate_serial_interfaces
from src.common.statics import (
    CompoundFieldLength,
    DataDir,
    ProgramID,
    SerialLiterals,
    SettingLimitsBool,
    SettingLimitsInt,
    STANDARD_SERIAL_BAUDRATES,
    TFCSettingKey,
)
from src.common.types_compound import BoolSettingLimits, BoolSettingValue, GatewaySettingValue, IntSettingLimits, IntSettingValue, StrSettingValueDB
from src.common.types_custom import (
    BoolRequireResends,
    BoolUseSerialUSBAdapter,
    FloatRxReceiveTimeout,
    FloatTxInterPacketDelay,
    IntSerialBaudrate,
    IntSerialErrorCorrection,
    StrBuiltInSerialInterface,
)
from src.common.utils.io import ensure_dir, read_bounded_file

if TYPE_CHECKING:
    from src.common.launch_args import LaunchArgumentsRelay, LaunchArgumentsTCB


class GatewaySettings:
    """\
    Store serial settings and the resend policy in an unencrypted JSON file.

    The user can correct these values locally when the link cannot deliver a
    setting change.
    """

    SETTING_KEYS = (
        'serial_baudrate',
        'serial_error_correction',
        'use_serial_usb_adapter',
        'built_in_serial_interface',
    )

    BOOL_SETTING_KEYS : frozenset[str] = frozenset({'use_serial_usb_adapter'})
    INT_SETTING_KEYS  : frozenset[str] = frozenset({'serial_baudrate', 'serial_error_correction'})
    STR_SETTING_KEYS  : frozenset[str] = frozenset({'built_in_serial_interface'})

    MAX_FILE_BYTES = 1024 * 1024

    def __init__(self, launch_arguments: 'LaunchArgumentsTCB|LaunchArgumentsRelay') -> None:
        """Create a new Settings object.

        The settings below are altered from within the program itself.
        Changes made to the default settings are stored in the JSON
        file under $HOME/tfc/user_data from where, if needed, they can
        be manually altered by the user.
        """
        self.serial_baudrate           = IntSerialBaudrate        (19200)
        self.serial_error_correction   = IntSerialErrorCorrection (5)
        self.use_serial_usb_adapter    = BoolUseSerialUSBAdapter  (True)
        self.built_in_serial_interface = StrBuiltInSerialInterface('ttyS0')
        self.require_resends           = BoolRequireResends       (False)

        self.serial_interfaces: list[SerialInterfaceSettings] = []
        self.serial_interfaces_revision = Value('L', 0)
        self._serial_interfaces_revision_seen = 0

        self.local_test_input  = launch_arguments.local_test_input
        self.local_test_output = launch_arguments.local_test_output

        self.local_test_interfaces = [SerialInterfaceSettings('/dev/ttyUSB0', '', True)]

        self.program_id         = launch_arguments.program_id
        self.local_testing_mode = launch_arguments.local_test
        self.data_diode_sockets = launch_arguments.data_diode_sockets
        self.qubes              = launch_arguments.qubes
        self.local_test_profile = launch_arguments.local_test_profile

        self.key_list = list(self.SETTING_KEYS)
        self.defaults = {key: self.get_setting_value(key) for key in self.key_list}

        self.file_name = f'{DataDir.USER_DATA}/{self.program_id}_serial_settings.json'
        self.settings_reset_warning = ''

        ensure_dir(DataDir.USER_DATA)
        if os.path.isfile(self.file_name):
            self.load_settings()
        else:
            self.setup()
            self.store_settings()

        self.session_serial_baudrate         = self.serial_baudrate
        self.session_serial_error_correction = self.serial_error_correction
        self.session_usb_serial_adapter      = self.use_serial_usb_adapter

        self.session_serial_interface: O[str] = None

        self.tx_inter_packet_delay, self.rx_receive_timeout = self.calculate_serial_delays(self.session_serial_baudrate)

        self.race_condition_delay = self.calculate_race_condition_delay(self.session_serial_error_correction,
                                                                        self.serial_baudrate)

    # noinspection type-hints
    @classmethod
    def calculate_serial_delays(cls, baud_rate: IntSerialBaudrate) -> tuple[FloatTxInterPacketDelay, FloatRxReceiveTimeout]:
        """Calculate the inter-packet delay and receive timeout.

        Although this calculation mainly depends on the baud rate, a
        minimal value will be set for rx_receive_timeout. This is to
        ensure high baud rates do not cause issues by having shorter
        delays than what the `time.sleep()` resolution allows.
        """
        bytes_per_sec = baud_rate / SerialLiterals.BAUDS_PER_BYTE.value
        byte_travel_t = 1 / bytes_per_sec

        rx_receive_timeout    = FloatRxReceiveTimeout(max(2 * byte_travel_t, SerialLiterals.SERIAL_RX_MIN_TIMEOUT.value))
        tx_inter_packet_delay = FloatTxInterPacketDelay(2 * rx_receive_timeout)

        return tx_inter_packet_delay, rx_receive_timeout

    def setup(self) -> None:
        """Prompt the user to enter initial serial interface setting.

        Ensure that the serial interface is available before proceeding.
        """
        if not self.local_testing_mode and not self.qubes:
            device_names: list[str] = sorted(os.listdir('/dev/'))
            if any(f.startswith('ttyUSB') for f in device_names):
                self.use_serial_usb_adapter = BoolUseSerialUSBAdapter(True)
                return None

            if self.built_in_serial_interface in device_names:
                self.use_serial_usb_adapter = BoolUseSerialUSBAdapter(False)
                return None

            raise SerialInterfaceError(SerialInterfaceError.DISCONNECTED)
        return None

    @staticmethod
    def as_tfc_setting_key(key: str) -> TFCSettingKey:
        """Convert the shared Gateway setting name to a TFCSettingKey."""
        return TFCSettingKey(key)

    def get_setting_value(self, key: str) -> GatewaySettingValue:
        """Return the current value of a serial setting."""
        if key == 'serial_baudrate':           return self.serial_baudrate
        if key == 'serial_error_correction':   return self.serial_error_correction
        if key == 'use_serial_usb_adapter':    return self.use_serial_usb_adapter
        if key == 'built_in_serial_interface': return self.built_in_serial_interface
        raise KeyError(key)

    def set_setting_value(self, key: str, value: GatewaySettingValue) -> None:
        """Set a serial setting through explicit attribute access."""
        if key in self.BOOL_SETTING_KEYS:
            self.set_bool_setting_value(key, self.to_bool_setting_value(key, bool(value)))
            return

        if key in self.INT_SETTING_KEYS:
            self.set_int_setting_value(key, self.to_int_setting_value(key, int(value)))
            return

        if key in self.STR_SETTING_KEYS:
            self.set_str_setting_value(key, StrBuiltInSerialInterface(str(value)))
            return

        raise KeyError(key)

    def set_bool_setting_value(self, key: str, value: BoolSettingValue) -> None:
        """Store a boolean gateway setting value."""
        if key == 'use_serial_usb_adapter':
            self.use_serial_usb_adapter = BoolUseSerialUSBAdapter(bool(value))
            return
        raise KeyError(key)

    def set_int_setting_value(self, key: str, value: IntSettingValue) -> None:
        """Store an integer gateway setting value."""
        if key == 'serial_baudrate':
            self.serial_baudrate = IntSerialBaudrate(int(value))
            return
        if key == 'serial_error_correction':
            self.serial_error_correction = IntSerialErrorCorrection(int(value))
            return
        raise KeyError(key)

    def set_str_setting_value(self, key: str, value: StrSettingValueDB) -> None:
        """Store a string gateway setting value."""
        if key == 'built_in_serial_interface':
            self.built_in_serial_interface = StrBuiltInSerialInterface(str(value))
            return
        raise KeyError(key)

    @staticmethod
    def parse_bool_value(value_str: str) -> bool:
        """Parse a boolean gateway setting value."""
        try:
            return dict(true=True, false=False)[value_str.lower()]
        except KeyError as exc:
            raise SoftError(f"Error: Invalid setting value '{value_str}'.", clear_delay=1, clear_after=True) from exc

    @staticmethod
    def parse_int_value(value_str: str) -> int:
        """Parse an integer gateway setting value."""
        try:
            return int(value_str)
        except ValueError as exc:
            raise SoftError(f"Error: Invalid setting value '{value_str}'.", clear_delay=1, clear_after=True) from exc

    @staticmethod
    def to_bool_setting_value(key: str, value: bool) -> BoolSettingValue:
        """Convert a raw boolean to the gateway setting-specific type."""
        if key == 'use_serial_usb_adapter':
            return BoolUseSerialUSBAdapter(value)
        raise KeyError(key)

    def to_int_setting_value(self, key: str, value: int) -> IntSettingValue:
        """Convert a raw integer to the gateway setting-specific type."""
        setting_key = self.as_tfc_setting_key(key)
        if setting_key == TFCSettingKey.SERIAL_BAUDRATE:         return IntSerialBaudrate(value)
        if setting_key == TFCSettingKey.SERIAL_ERROR_CORRECTION: return IntSerialErrorCorrection(value)
        raise KeyError(key)

    @staticmethod
    def get_bool_setting_limits() -> BoolSettingLimits:
        """Return the shared boolean setting bounds."""
        return SettingLimitsBool.MIN, SettingLimitsBool.MAX

    def get_int_setting_limits(self, key: str) -> IntSettingLimits:
        """Return integer bounds for the specified gateway setting."""
        setting_key = self.as_tfc_setting_key(key)
        if setting_key == TFCSettingKey.SERIAL_BAUDRATE:         return SettingLimitsInt.SERIAL_BAUDRATE_MIN,         SettingLimitsInt.SERIAL_BAUDRATE_MAX
        if setting_key == TFCSettingKey.SERIAL_ERROR_CORRECTION: return SettingLimitsInt.SERIAL_ERROR_CORRECTION_MIN, SettingLimitsInt.SERIAL_ERROR_CORRECTION_MAX
        raise KeyError(key)

    def to_dict(self) -> dict[str, object]:
        """Return the persisted serial settings as a plain dictionary."""
        values: dict[str, object] = {}
        for key in self.key_list:
            values[key] = self.get_setting_value(key)

        if self.program_id in (ProgramID.TX, ProgramID.RP):
            values[TFCSettingKey.REQUIRE_RESENDS] = self.require_resends
        values['serial_interfaces'] = [interface.to_dict() for interface in self.serial_interfaces]
        return values

    def set_require_resends(self, value: BoolRequireResends) -> None:
        """Persist the resend policy before updating the local copy."""
        if value != self.require_resends:
            self.store_settings(require_resends=value)
            self.require_resends = value

    def store_settings(self, *, require_resends: O[BoolRequireResends] = None) -> None:
        """Save serial settings or update only the resend policy in the current file."""
        values       = self.to_dict()
        directory_fd = os.open(os.path.dirname(self.file_name) or '.', os.O_RDONLY)
        try:
            # UI and gateway workers may save different fields in the same file.
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            if self.program_id in (ProgramID.TX, ProgramID.RP):
                try:
                    saved = self._read_settings()
                except (FileNotFoundError, ValueError, RecursionError):
                    saved = {}
                if require_resends is not None:
                    values = saved or values
                    values[TFCSettingKey.REQUIRE_RESENDS] = require_resends
                elif isinstance(saved.get(TFCSettingKey.REQUIRE_RESENDS), bool):
                    values[TFCSettingKey.REQUIRE_RESENDS] = saved[TFCSettingKey.REQUIRE_RESENDS]
            self._write_settings(values)
        finally:
            os.close(directory_fd)

    def _write_settings(self, values: dict[str, object]) -> None:
        """Atomically replace the JSON file with validated settings."""
        serialized = json.dumps(values, indent=4)
        if len(serialized) > self.MAX_FILE_BYTES:
            raise ValueError('Serial settings exceed the maximum file size.')

        # Preserve the previous configuration if writing or replacing the file fails.
        descriptor, temporary_path = mkstemp(dir=os.path.dirname(self.file_name))
        try:
            with os.fdopen(descriptor, 'w') as f:
                f.write(serialized)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary_path, self.file_name)
        finally:
            if os.path.exists(temporary_path):
                os.remove(temporary_path)

    def save_serial_interfaces(self, interfaces: Sequence[SerialInterfaceSettings]) -> None:
        """Persist physical interfaces or apply mock interfaces only in memory."""
        local_link = self.local_test_output or self.local_test_input
        if self.local_testing_mode:
            if local_link is not None:
                local_link.configure(interfaces)
            else:
                self.local_test_interfaces = [SerialInterfaceSettings(f'/dev/ttyUSB{index}', entry.name, entry.enabled)
                                              for index, entry in enumerate(interfaces)]
            return
        validate_serial_interfaces(interfaces)
        previous = self.serial_interfaces
        self.serial_interfaces = list(interfaces)
        try:
            self.store_settings()
        except (OSError, ValueError):
            self.serial_interfaces = previous
            raise
        with self.serial_interfaces_revision.get_lock():
            self.serial_interfaces_revision.value += 1

    def save_serial_settings(self,
                             baudrate         : IntSerialBaudrate,
                             error_correction : IntSerialErrorCorrection,
                             *,
                             interfaces       : O[Sequence[SerialInterfaceSettings]],
                             ) -> None:
        """Save recovery settings for the next session, along with any edited interfaces."""
        self.validate_serial_baudrate_value(baudrate)
        self.validate_serial_error_correction_value(error_correction)

        previous_baudrate         = self.serial_baudrate
        previous_error_correction = self.serial_error_correction

        self.serial_baudrate         = baudrate
        self.serial_error_correction = error_correction
        try:
            if interfaces is None:
                self.store_settings()
            elif self.local_testing_mode:
                self._save_serial_settings_with_mock_interfaces(interfaces)
            else:
                self.save_serial_interfaces(interfaces)
        except (EOFError, OSError, ValueError):
            self.serial_baudrate         = previous_baudrate
            self.serial_error_correction = previous_error_correction
            raise

    def _save_serial_settings_with_mock_interfaces(self, interfaces: Sequence[SerialInterfaceSettings]) -> None:
        """Apply mock interfaces while keeping their device paths out of the settings file."""
        link     = self.local_test_output or self.local_test_input
        previous = link.interfaces[:] if link is not None else self.local_test_interfaces
        self.save_serial_interfaces(interfaces)
        try:
            self.store_settings()
        except (OSError, ValueError):
            self.save_serial_interfaces(previous)
            raise

    def refresh_serial_interfaces(self) -> bool:
        """Load a GUI-saved interface change in an already running worker."""
        revision = self.serial_interfaces_revision.value
        if revision == self._serial_interfaces_revision_seen:
            return False
        values = json.loads(read_bounded_file(self.file_name, self.MAX_FILE_BYTES).decode())

        interfaces = [SerialInterfaceSettings.from_dict(record) for record in values['serial_interfaces']]
        validate_serial_interfaces(interfaces)
        self.serial_interfaces = interfaces
        self._serial_interfaces_revision_seen = revision
        return True

    def invalid_setting(self,
                        key       : str,
                        json_dict : Mapping[str, object]
                        ) -> None:
        """Notify about setting an invalid value to default value."""
        _ = json_dict

        self.set_setting_value(key, self.defaults[key])

    def _read_settings(self) -> dict[str, object]:
        """Read a bounded JSON object from the gateway settings file."""
        record = json.loads(read_bounded_file(self.file_name, self.MAX_FILE_BYTES).decode())
        if not isinstance(record, dict):
            raise ValueError('Serial settings must be a JSON object.')
        return record

    def load_settings(self) -> None:
        """Load and validate JSON settings for the gateway."""
        self.require_resends = BoolRequireResends(False)
        try:
            json_dict = self._read_settings()
            if self.program_id in (ProgramID.TX, ProgramID.RP):
                saved_resends        = json_dict.get(TFCSettingKey.REQUIRE_RESENDS)
                self.require_resends = BoolRequireResends(isinstance(saved_resends, bool) and saved_resends)

            records = json_dict.get('serial_interfaces', [])
            if not isinstance(records, list):
                raise ValueError('serial_interfaces must be a list.')
            interfaces = [SerialInterfaceSettings.from_dict(record) for record in records]
            validate_serial_interfaces(interfaces)
        except (ValueError, RecursionError):
            for key, value in self.defaults.items():
                self.set_setting_value(key, value)
            self.serial_interfaces = []
            self.store_settings()
            self.settings_reset_warning = (f"Invalid JSON format in '{self.file_name}'.\n"
                                           'Serial interface settings have been set to default values.')
            return None

        self.serial_interfaces = interfaces

        # Check for missing setting
        self.check_missing_settings(json_dict)

        # Store after loading to add missing, to replace invalid settings,
        # and to remove settings that do not belong in the JSON file.
        self.store_settings()
        return None

    def check_missing_settings(self, json_dict: Mapping[str, object]) -> None:
        """Check for missing JSON fields and invalid values."""
        validators: dict[str, Callable[[str, Mapping[str, object]], GatewaySettingValue]] = {
            'serial_baudrate'           : self.validate_serial_baudrate,
            'serial_error_correction'   : self.validate_serial_error_correction,
            'use_serial_usb_adapter'    : self.validate_serial_usb_adapter_value,
            'built_in_serial_interface' : self.validate_serial_interface_value,
        }
        for key in self.key_list:
            try:
                self.check_key_in_key_store(key, json_dict)
                value = validators[key](key, json_dict)
            except SoftError:
                continue

            self.set_setting_value(key, value)

    def check_key_in_key_store(self,
                               key       : str,
                               json_dict : Mapping[str, object],
                               ) -> None:
        """Check if the setting's key value is in the setting dictionary."""
        if key not in json_dict:
            self.set_setting_value(key, self.defaults[key])
            raise SoftError('Missing key', output=False)

    def validate_serial_usb_adapter_value(self,
                                          key       : str,
                                          json_dict : Mapping[str, object],
                                          ) -> BoolUseSerialUSBAdapter:
        """Validate and return the serial USB adapter setting value."""
        value = json_dict[key]
        if not isinstance(value, bool):
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)
        setting_value = BoolUseSerialUSBAdapter(value)
        self.validate_bool_setting_value(setting_value)
        return setting_value

    def validate_serial_baudrate(self,
                                 key       : str,
                                 json_dict : Mapping[str, object],
                                 ) -> IntSerialBaudrate:
        """Validate and return the serial baudrate setting value."""
        value = json_dict[key]
        if not isinstance(value, int) or isinstance(value, bool):
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)

        baudrate = IntSerialBaudrate(value)
        try:
            self.validate_serial_baudrate_value(baudrate)
        except SoftError:
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)
        return baudrate

    def validate_serial_error_correction(self,
                                         key       : str,
                                         json_dict : Mapping[str, object],
                                         ) -> IntSerialErrorCorrection:
        """Validate and return the serial error correction setting value."""
        value = json_dict[key]
        if not isinstance(value, int) or isinstance(value, bool):
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)

        error_correction = IntSerialErrorCorrection(value)
        try:
            self.validate_serial_error_correction_value(error_correction)
        except SoftError:
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)
        return error_correction

    def validate_serial_interface_value(self,
                                         key       : str,
                                         json_dict : Mapping[str, object],
                                         ) -> StrBuiltInSerialInterface:
        """Validate and return the serial interface setting value."""
        value = json_dict[key]
        if not isinstance(value, str):
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)

        # A valid configured name must survive unplugging the corresponding device.
        # Availability is checked when Gateway opens it, where the GUI can report it.
        if not value or value in ('.', '..') or '/' in value or '\x00' in value:
            self.invalid_setting(key, json_dict)
            raise SoftError('Invalid value', output=False)
        return StrBuiltInSerialInterface(value)

    def change_setting(self, key: str, value_str: str) -> None:
        """Parse, update and store new setting value."""
        if key in self.BOOL_SETTING_KEYS:
            bool_value = self.to_bool_setting_value(key, self.parse_bool_value(value_str))
            self.validate_bool_setting_value(bool_value)
            self.set_bool_setting_value(key, bool_value)

        elif key in self.INT_SETTING_KEYS:
            int_value = self.to_int_setting_value(key, self.parse_int_value(value_str))
            self.validate_int_setting_value(key, int_value)
            self.set_int_setting_value(key, int_value)

        else:
            raise CriticalError('Invalid attribute type in settings.')

        self.store_settings()

    @staticmethod
    def validate_bool_setting_value(value: BoolSettingValue) -> None:
        """Validate a boolean gateway setting."""
        minimum, maximum = GatewaySettings.get_bool_setting_limits()
        if bool(value) not in (minimum.value, maximum.value):
            raise SoftError('Error: Invalid boolean setting value.', clear_delay=1, clear_after=True)

    def validate_int_setting_limit(self, key: str, value: IntSettingValue) -> None:
        """Validate an integer gateway setting against configured bounds."""
        minimum, maximum = self.get_int_setting_limits(key)
        numeric_value    = int(value)
        if numeric_value < minimum or numeric_value > maximum:
            raise SoftError((f"Error: Value for setting '{key}' must be between "
                             f'{minimum} and {maximum}.'), clear_delay=1, clear_after=True)

    def validate_serial_baudrate_value(self, value: IntSerialBaudrate) -> None:
        """Validate the serial baudrate setting value."""
        self.validate_int_setting_limit(TFCSettingKey.SERIAL_BAUDRATE, value)
        if int(value) not in STANDARD_SERIAL_BAUDRATES:
            raise SoftError('Error: Select a standard serial baud rate.', clear_delay=1, clear_after=True)

    def validate_serial_error_correction_value(self, value: IntSerialErrorCorrection) -> None:
        """Validate the serial error correction setting value."""
        self.validate_int_setting_limit(TFCSettingKey.SERIAL_ERROR_CORRECTION, value)

    def validate_int_setting_value(self, key: str, value: IntSettingValue) -> None:
        """Validate integer gateway settings and show restart notices."""
        if key == TFCSettingKey.SERIAL_BAUDRATE:
            self.validate_serial_baudrate_value(IntSerialBaudrate(int(value)))
            return

        if key == TFCSettingKey.SERIAL_ERROR_CORRECTION:
            self.validate_serial_error_correction_value(IntSerialErrorCorrection(int(value)))
            return

        raise KeyError(key)

    @staticmethod
    def calculate_race_condition_delay(serial_error_correction : IntSerialErrorCorrection,
                                       serial_baudrate         : IntSerialBaudrate
                                       ) -> float:
        """\
        Calculate the delay required to prevent Relay Program race condition.

        When Transmitter Program outputs a command to exit or wipe data,
        Relay program will also receive a copy of the command. If the Relay
        Program acts on the command too early, the Receiver Program will not
        receive the exit/wipe command at all.

        This function calculates the delay Transmitter Program should wait
        before outputting command to the Relay Program, to ensure the
        Receiver Program has received its encrypted command.
        """
        rs                = RSCodec(2 * serial_error_correction)
        packet_length     = CompoundFieldLength.PACKET
        enc_packet_length = len(rs.encode(os.urandom(packet_length)))
        enc_cmd_length    = len(rs.encode(os.urandom(CompoundFieldLength.COMMAND_DATAGRAM)))
        max_bytes         = enc_packet_length + (2 * enc_cmd_length)

        return (max_bytes * SerialLiterals.BAUDS_PER_BYTE.value) / serial_baudrate
