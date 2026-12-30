"""Test gateway identity, transport descriptions, and security notices.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from typing import cast
from unittest.mock import Mock

from serial import Serial

from src.common.gateway.gateway import Gateway
from src.database.db_settings_gateway import GatewaySettings
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_DANGER, TEXT_NEW
from src.gui.common.widgets.gateway_info import gateway_info_lines, gateway_security_notice, InfoLine, InfoNotice


def gateway(*, local_testing: bool = False, qubes: bool = False,
            usb_adapter: bool = True, built_in_interface: str = 'ttyS1',
            baudrate: int = 115200, error_correction: int = 5) -> Gateway:
    """Mock the read-only gateway boundary without opening a transport or settings file."""
    instance = Mock(spec=Gateway)
    instance.settings = Mock(spec=GatewaySettings,
                             local_testing_mode=local_testing,
                             qubes=qubes,
                             use_serial_usb_adapter=usb_adapter,
                             built_in_serial_interface=built_in_interface,
                             session_serial_baudrate=baudrate,
                             serial_error_correction=error_correction)
    instance.tx_serial = None
    instance.rx_serial = None
    return cast(Gateway, instance)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class TestGatewayInformation(unittest.TestCase):
    """Check that each gateway displays its own settings and security notice."""

    def test_local_testing_describes_socket_and_warns_about_lost_endpoint_security(self) -> None:
        """Local testing must never display the hardware-isolation assurance."""
        local = gateway(local_testing=True, error_correction=3)
        self.assertEqual(gateway_info_lines(local),
                         [InfoLine('Connection', 'Local testing socket'),
                          InfoLine('Reed Solomon error correction', '3')])
        notice = gateway_security_notice(local)
        self.assertEqual(notice.color, TEXT_DANGER)
        self.assertEqual(notice.text,
                         "Warning: You're running TFC in local testing configuration. "
                         'This mode does NOT provide endpoint security. This means anyone who '
                         'compromises this computer can steal your encryption keys and message logs, or '
                         'watch you type messages.')
        self.assertNotIn('hardware isolated', notice.text)

    def test_qubes_describes_rpc_and_warns_about_reduced_endpoint_security(self) -> None:
        """Software-only VM isolation must use the caution notice, not hardware assurance."""
        qubes = gateway(qubes=True, error_correction=7)
        self.assertEqual(gateway_info_lines(qubes),
                         [InfoLine('Connection', 'qrexec RPC'),
                          InfoLine('Reed Solomon error correction', '7')])
        self.assertEqual(gateway_security_notice(qubes),
                         InfoNotice("Warning: You're running TFC in qubes configuration. This mode provides "
                                    'reduced endpoint security via software-only VM isolation.', TEXT_CAUTION))

    def test_hardware_configuration_describes_serial_settings_and_isolation(self) -> None:
        """The ordinary configuration shows its baud rate and hardware-isolation notice."""
        hardware = gateway(baudrate=57600, error_correction=9)
        self.assertEqual(gateway_info_lines(hardware),
                         [InfoLine('Connection', 'Serial (/dev/ttyUSB0)'),
                          InfoLine('Baud rate', '57600'),
                          InfoLine('Reed Solomon error correction', '9')])
        self.assertEqual(gateway_security_notice(hardware),
                         InfoNotice("You're running TFC in endpoint secure, hardware isolated configuration.", TEXT_NEW))

    def test_live_serial_port_precedes_default_until_port_is_unset(self) -> None:
        """Report the active device rather than the configured fallback device."""
        hardware = gateway(usb_adapter=False, built_in_interface='ttyS9')
        serial_port = Serial()
        self.addCleanup(serial_port.close)
        serial_port.port = '/dev/live-device'
        hardware.tx_serial = hardware.rx_serial = cast(Serial, cast(object, serial_port))
        self.assertEqual(gateway_info_lines(hardware)[0], InfoLine('Connection', 'Serial (/dev/live-device)'))
        serial_port.port = None
        self.assertEqual(gateway_info_lines(hardware)[0], InfoLine('Connection', 'Serial (/dev/ttyS9)'))

    def test_distinct_gateways_keep_their_own_settings_and_security_notice(self) -> None:
        """Reading another program's gateway must not overwrite an earlier result."""
        local = gateway(local_testing=True, error_correction=2)
        hardware = gateway(usb_adapter=False, built_in_interface='ttyAMA0', baudrate=38400, error_correction=8)
        local_lines = gateway_info_lines(local)
        local_notice = gateway_security_notice(local)
        hardware_lines = gateway_info_lines(hardware)
        hardware_notice = gateway_security_notice(hardware)
        self.assertEqual(local_lines,
                         [InfoLine('Connection', 'Local testing socket'),
                          InfoLine('Reed Solomon error correction', '2')])
        self.assertEqual(hardware_lines,
                         [InfoLine('Connection', 'Serial (/dev/ttyAMA0)'),
                          InfoLine('Baud rate', '38400'),
                          InfoLine('Reed Solomon error correction', '8')])
        self.assertEqual(local_notice.color, TEXT_DANGER)
        self.assertEqual(hardware_notice.color, TEXT_NEW)
        self.assertNotEqual(local_notice.text, hardware_notice.text)
        self.assertEqual(gateway_info_lines(local), local_lines)
        self.assertEqual(gateway_security_notice(local), local_notice)

    def test_info_rows_refresh_after_backend_transport_settings_change(self) -> None:
        """Each information request must use current settings instead of stale display values."""
        hardware = gateway()
        before = gateway_info_lines(hardware)
        hardware.settings.use_serial_usb_adapter = False
        hardware.settings.built_in_serial_interface = 'ttyAMA0'
        hardware.settings.session_serial_baudrate = 38400
        after = gateway_info_lines(hardware)
        self.assertEqual(before[0], InfoLine('Connection', 'Serial (/dev/ttyUSB0)'))
        self.assertEqual(after[0], InfoLine('Connection', 'Serial (/dev/ttyAMA0)'))
        self.assertEqual(after[1], InfoLine('Baud rate', '38400'))
        self.assertEqual(after[2], before[2])


if __name__ == '__main__':
    unittest.main()
