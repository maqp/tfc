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

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from src.common.gateway.serial_interface import SerialInterfaceSettings

if TYPE_CHECKING:
    import multiprocessing.managers as managers


@dataclass(frozen=True, slots=True)
class LocalTestDiodeLink:
    """Share one direction's mock interfaces between the GUI and forked workers.

    The wrapper owns the temporary socket directory and manager lifetime.
    Replace the interface list in one operation so workers see a complete edit.
    Neither mock interfaces nor socket addresses belong in settings JSON.
    """

    directory  : str
    interfaces : 'managers.ListProxy[SerialInterfaceSettings]'

    def address(self, device: str, side: str) -> str:
        """Return a private Unix socket address for one mock diode endpoint."""
        number = device.removeprefix('/dev/ttyUSB')
        return str(Path(self.directory) / f'{number}-{side}.sock')

    def configure(self, interfaces: Sequence[SerialInterfaceSettings]) -> None:
        """Apply names and enable states with sequential mock device paths."""
        configured = []
        for index, interface in enumerate(interfaces):
            configured.append(SerialInterfaceSettings(f'/dev/ttyUSB{index}', interface.name, interface.enabled))
        self.interfaces[:] = configured
