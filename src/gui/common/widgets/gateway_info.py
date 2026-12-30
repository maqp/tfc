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

from dataclasses import dataclass
from typing import TYPE_CHECKING

from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_DANGER, TEXT_NEW

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class InfoLine:
    """One row in a program information dialog."""
    label : str
    value : str


@dataclass(frozen=True, slots=True)
class InfoNotice:
    """Colored footer notice in a program information dialog."""
    text  : str
    color : str


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def gateway_info_lines(gateway: 'Gateway') -> list[InfoLine]:
    """Return serial gateway information shared by all GUI programs."""
    settings = gateway.settings

    if settings.local_testing_mode:
        return [
            InfoLine('Connection', 'Local testing socket'),
            InfoLine('Reed Solomon error correction', str(settings.serial_error_correction)),
        ]

    if settings.qubes:
        return [
            InfoLine('Connection', 'qrexec RPC'),
            InfoLine('Reed Solomon error correction', str(settings.serial_error_correction)),
        ]

    serial_port = _gateway_serial_port(gateway)

    return [
        InfoLine('Connection', f'Serial ({serial_port})'),
        InfoLine('Baud rate', str(settings.session_serial_baudrate)),
        InfoLine('Reed Solomon error correction', str(settings.serial_error_correction)),
    ]


def _gateway_serial_port(gateway: 'Gateway') -> str:
    """Return the configured or default serial device shown to the user."""
    settings = gateway.settings
    # Gateway uses the same Serial object for transmission and reception.
    if gateway.tx_serial is not None and gateway.tx_serial.port is not None:
        return str(gateway.tx_serial.port)
    if settings.use_serial_usb_adapter:
        return '/dev/ttyUSB0'

    return f'/dev/{settings.built_in_serial_interface}'


def gateway_security_notice(gateway: 'Gateway') -> InfoNotice:
    """Return the endpoint-security notice for a gateway configuration."""
    settings = gateway.settings
    if settings.local_testing_mode:
        return InfoNotice(
            "Warning: You're running TFC in local testing configuration. "
            'This mode does NOT provide endpoint security. This means anyone who '
            'compromises this computer can steal your encryption keys and message logs, or '
            'watch you type messages.',
            TEXT_DANGER,
        )

    if settings.qubes:
        return InfoNotice(
            "Warning: You're running TFC in qubes configuration. This mode provides "
            'reduced endpoint security via software-only VM isolation.',
            TEXT_CAUTION,
        )

    return InfoNotice(
        "You're running TFC in endpoint secure, hardware isolated configuration.",
        TEXT_NEW,
    )
