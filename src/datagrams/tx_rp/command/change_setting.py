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
from typing import Optional as O, Self, TYPE_CHECKING

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, FieldLength, RelayCommand, SettingLimitsInt, STANDARD_SERIAL_BAUDRATES, TFCSettingKey
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand

if TYPE_CHECKING:
    from src.common.types_custom import StrSettingValue


RELAY_SETTING_COMMANDS: dict[TFCSettingKey, RelayCommand] = {
    TFCSettingKey.SERIAL_ERROR_CORRECTION: RelayCommand.SET_ERROR_CORRECTION,
    TFCSettingKey.SERIAL_BAUDRATE:         RelayCommand.SET_BAUDRATE,
    TFCSettingKey.ALLOW_CONTACT_REQUESTS:  RelayCommand.MANAGE_CONTACT_REQUESTS,
    TFCSettingKey.REQUIRE_RESENDS:         RelayCommand.SET_REQUIRE_RESENDS,
    TFCSettingKey.AUTOREPLAY_TIMES:        RelayCommand.SET_AUTOREPLAY_TIMES,
    TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S: RelayCommand.SET_DEAD_INTERFACE_DELAY,
    TFCSettingKey.DEAD_INTERFACE_PACKET_THLD: RelayCommand.SET_DEAD_INTERFACE_THRESHOLD,
}
RELAY_COMMAND_SETTINGS: dict[RelayCommand, TFCSettingKey] = {
    command: setting for setting, command in RELAY_SETTING_COMMANDS.items()
}

BOOLEAN_RELAY_SETTINGS: frozenset[TFCSettingKey] = frozenset({TFCSettingKey.ALLOW_CONTACT_REQUESTS,
                                                              TFCSettingKey.REQUIRE_RESENDS})
INTEGER_RELAY_SETTINGS: frozenset[TFCSettingKey] = frozenset({TFCSettingKey.SERIAL_ERROR_CORRECTION,
                                                              TFCSettingKey.SERIAL_BAUDRATE,
                                                              TFCSettingKey.AUTOREPLAY_TIMES,
                                                              TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S,
                                                              TFCSettingKey.DEAD_INTERFACE_PACKET_THLD})

BOOLEAN_SETTING_VALUES     : tuple[bytes, bytes] = (b'\x00', b'\x01')
RUNTIME_SETTINGS_LENGTH    : int                 = 3
MAX_INTEGER_SETTING_LENGTH : int                 = len(str(max(SettingLimitsInt.SERIAL_BAUDRATE_MAX,
                                                               SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MAX)))


def _serialize_setting_value(setting_key   : TFCSettingKey,
                             setting_value : 'StrSettingValue | bytes',
                             ) -> bytes:
    """Encode a Relay setting and check its required format."""
    if isinstance(setting_value, str):
        try:
            serialized_value = setting_value.encode('ascii')
        except UnicodeEncodeError as exc:
            raise ValidationError('Relay setting value was not ASCII.') from exc
    elif isinstance(setting_value, bytes):
        serialized_value = setting_value
    else:
        raise ValidationError('Relay setting value had an invalid type.')

    if setting_key in BOOLEAN_RELAY_SETTINGS:
        validate_bytes(serialized_value, label='relay_setting_value', is_length=FieldLength.ENCODED_BOOLEAN)
        if serialized_value not in BOOLEAN_SETTING_VALUES:
            raise ValidationError('Relay boolean setting must be encoded as 0x00 or 0x01.')
        return serialized_value

    validate_bytes(serialized_value, label='relay_setting_value', min_length=1, max_length=MAX_INTEGER_SETTING_LENGTH)

    try:
        setting_integer = int(serialized_value.decode('ascii'))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValidationError('Relay integer setting must use plain ASCII decimal notation.') from exc
    if str(setting_integer).encode('ascii') != serialized_value:
        raise ValidationError('Relay integer setting must use plain ASCII decimal notation.')

    if (setting_key == TFCSettingKey.SERIAL_ERROR_CORRECTION
            and not SettingLimitsInt.SERIAL_ERROR_CORRECTION_MIN
                    <= setting_integer
                    <= SettingLimitsInt.SERIAL_ERROR_CORRECTION_MAX):
        raise ValidationError('Relay error-correction setting was outside its allowed range.')

    if (setting_key == TFCSettingKey.SERIAL_BAUDRATE
            and setting_integer not in STANDARD_SERIAL_BAUDRATES):
        raise ValidationError('Relay baud-rate setting was not supported.')

    if (setting_key == TFCSettingKey.AUTOREPLAY_TIMES
            and not SettingLimitsInt.AUTOREPLAY_TIMES_MIN
                    <= setting_integer
                    <= SettingLimitsInt.AUTOREPLAY_TIMES_MAX):
        raise ValidationError('Relay autoreplay count was outside its allowed range.')

    if (setting_key == TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S
            and not SettingLimitsInt.DEAD_INTERFACE_DELAY_MIN <= setting_integer <= SettingLimitsInt.DEAD_INTERFACE_DELAY_MAX):
        raise ValidationError('Interface warning delay was outside its allowed range.')
    if (setting_key == TFCSettingKey.DEAD_INTERFACE_PACKET_THLD
            and not SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MIN <= setting_integer <= SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MAX):
        raise ValidationError('Interface failure threshold was outside its allowed range.')

    return serialized_value


class DatagramRelayChangeSetting(DatagramRelayCommand):
    """Carry one validated persistent or runtime setting from Transmitter to Relay."""

    def __init__(self,
                 setting_key   : TFCSettingKey,
                 setting_value : 'StrSettingValue | bytes',
                 timestamp     : O[datetime] = None,
                 ) -> None:
        """Create a Relay setting datagram with its command discriminator intact."""
        if not isinstance(setting_key, TFCSettingKey) or setting_key not in RELAY_SETTING_COMMANDS:
            raise ValidationError('Relay setting datagram had an invalid setting key.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Relay setting datagram had an invalid timestamp.')

        self.__setting_key   = setting_key
        self.__setting_value = _serialize_setting_value(setting_key, setting_value)
        self._timestamp      = timestamp

    @property
    def setting_key(self) -> TFCSettingKey:
        """Return the setting selected by the Relay command header."""
        return self.__setting_key

    @property
    def setting_value(self) -> bytes:
        """Return the setting value as bytes."""
        return self.__setting_value

    @property
    def boolean_value(self) -> bool:
        """Return the boolean setting as True or False."""
        if self.__setting_key not in BOOLEAN_RELAY_SETTINGS:
            raise ValidationError('Relay setting is not boolean-valued.')
        return self.__setting_value == b'\x01'

    @property
    def integer_value(self) -> int:
        """Return the ASCII decimal setting as an integer."""
        if self.__setting_key not in INTEGER_RELAY_SETTINGS:
            raise ValidationError('Relay setting is not integer-valued.')
        return int(self.__setting_value)

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.RELAY_COMMAND
                + RELAY_SETTING_COMMANDS[self.__setting_key]
                + self.__setting_value)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse a complete Relay setting command after its outer datagram header."""
        validate_bytes(datagram_bytes,
                       label      = 'relay_setting_command',
                       min_length = FieldLength.RELAY_COMMAND_HEADER + 1,
                       max_length = FieldLength.RELAY_COMMAND_HEADER + MAX_INTEGER_SETTING_LENGTH)
        command_bytes, setting_value = separate_header(datagram_bytes, FieldLength.RELAY_COMMAND_HEADER)

        try:
            command     = RelayCommand(command_bytes)
            setting_key = RELAY_COMMAND_SETTINGS[command]
        except (KeyError, ValueError) as exc:
            raise ValidationError('Relay setting datagram had an invalid command header.') from exc

        return cls(setting_key, setting_value, timestamp)


class DatagramRelayRuntimeSettings(DatagramRelayCommand):
    """Carry an atomic bootstrap snapshot of volatile Relay runtime settings."""

    def __init__(self,
                 allow_contact_requests : bool,
                 require_resends        : bool,
                 autoreplay_times       : int,
                 timestamp              : O[datetime] = None,
                 ) -> None:
        """Create and validate a compact Relay runtime-settings snapshot."""
        boolean_values = (allow_contact_requests, require_resends)
        if not all(isinstance(value, bool) for value in boolean_values):
            raise ValidationError('Relay runtime snapshot contained an invalid boolean.')
        if (not isinstance(autoreplay_times, int)
                or isinstance(autoreplay_times, bool)
                or not SettingLimitsInt.AUTOREPLAY_TIMES_MIN
                       <= autoreplay_times
                       <= SettingLimitsInt.AUTOREPLAY_TIMES_MAX):
            raise ValidationError('Relay runtime snapshot contained an invalid autoreplay count.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Relay runtime snapshot had an invalid timestamp.')

        self.__allow_contact_requests = allow_contact_requests
        self.__require_resends        = require_resends
        self.__autoreplay_times       = autoreplay_times
        self._timestamp               = timestamp

    @property
    def allow_contact_requests(self) -> bool:
        """Return whether Relay accepts unknown contact requests."""
        return self.__allow_contact_requests

    @property
    def require_resends(self) -> bool:
        """Return whether Relay tracks missing gateway packets."""
        return self.__require_resends

    @property
    def autoreplay_times(self) -> int:
        """Return how many automatic copies Relay sends for each packet."""
        return self.__autoreplay_times

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the compact snapshot for Transmitter-to-Relay transport."""
        payload = bytes((self.__allow_contact_requests,
                         self.__require_resends,
                         self.__autoreplay_times))
        return DatagramHeader.RELAY_COMMAND + RelayCommand.SET_RUNTIME_SETTINGS + payload

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact compact Relay runtime-settings snapshot."""
        validate_bytes(datagram_bytes, label='relay_runtime_settings', is_length=RUNTIME_SETTINGS_LENGTH)
        allow_contact_requests, require_resends, autoreplay_times = datagram_bytes

        if any(value not in (0, 1) for value in (allow_contact_requests, require_resends)):
            raise ValidationError('Relay runtime snapshot requires boolean bytes of 0x00 or 0x01.')

        return cls(bool(allow_contact_requests),
                   bool(require_resends),
                   autoreplay_times,
                   timestamp)
