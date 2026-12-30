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
import time

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Optional as O, TYPE_CHECKING
from unittest.mock import Mock, patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from src.backend.transmitter.commands.management import manage_profiles, manage_relay_setup
from src.common.gateway.gateway import Gateway
from src.common.packet_tracking import PacketDirection
from src.common.statics import ProgramID
from src.common.utils.io_replay import incoming_datagram_dir, PACKET_HISTORY_SUFFIX
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney, publish
from tests.end_to_end.infrastructure.packet_range_steps import packet_rows
from tests.end_to_end.local_keys.initial_setup_steps import InitialSetupJourney
from tests.end_to_end.settings.data_diode_steps import click_button

if TYPE_CHECKING:
    from src.datagrams.datagram import Datagram
    from tests.end_to_end.common.functionality_worker import FunctionalityJourney


PLAINTEXT_PACKET_ID = 910_000
INCOMPLETE_SETUP    = 'Relay setup is incomplete; resend initial Relay setup.'


def resend_relay_setup_in_order(journey: 'FunctionalityJourney', *, reverse: bool) -> None:
    """Choose a repeatable export permutation while the real resend writes its datagrams."""
    def shuffle(items: list[object]) -> None:
        """Keep or reverse each exported list without mutating the saved order."""
        if reverse:
            items.reverse()

    export_randomness = Mock()
    export_randomness.return_value.shuffle.side_effect = shuffle
    with (patch.multiple(manage_profiles, SystemRandom=export_randomness),
          patch.multiple(manage_relay_setup, SystemRandom=export_randomness)):
        journey.resend_relay_setup_with_password_policy()
    export_randomness.return_value.shuffle.assert_called()


@contextmanager
def interrupt_relay_setup(fault_file: Path) -> Iterator[None]:
    """Withhold selected Source datagrams or deliver them after the completion marker."""
    write = Gateway.write
    delayed: O[Datagram] = None

    def write_setup(gateway      : Gateway,
                    datagram     : Datagram,
                    *,
                    cache_packet : bool = False,
                    ) -> int:
        """Inject the fault at Source while sending the other datagrams through the real Gateway."""
        nonlocal delayed

        mode = fault_file.read_text().strip() if fault_file.exists() else ''
        if isinstance(datagram, DatagramRelayBufferKey):
            if mode == 'late-key':
                delayed = datagram
            if mode in ('missing-key', 'late-key'):
                return 0
        if isinstance(datagram, DatagramRelaySetupProfiles):
            if mode == 'early-completion':
                delayed = datagram
            if mode in ('missing-snapshot', 'early-completion'):
                return 0
        if isinstance(datagram, DatagramRelaySetupComplete):
            number = 0 if mode == 'missing-completion' else write(gateway, datagram, cache_packet=cache_packet)
            if delayed is not None:
                write(gateway, delayed)
                delayed = None
            if mode:
                publish(fault_file.with_name(f'{mode}.json'), {'fault': mode})
            return number
        return write(gateway, datagram, cache_packet=cache_packet)

    with patch.object(Gateway, 'write', write_setup):
        yield


# noinspection PyProtectedMember
class RelayBootstrapJourney(InitialSetupJourney):
    """Keep first-run setup on the real screens while the Source datagrams are interrupted."""

    def relay_setup(self) -> None:
        """Use the standard confirmation flow after the already-published profile is online."""
        relay = self.window.relay

        def confirmed_setup_ready() -> bool:
            """Wait for both the real service and the newly released confirmation code."""
            backend = relay.backend
            dialog  = relay._onion_status_dialog
            return (backend is not None and any(profile.online for profile in backend.profiles)
                    and dialog is not None and dialog._confirmation_code.isVisible())

        self.wait('Relay Setup confirmation after resend', confirmed_setup_ready, lambda: HybridJourney.relay_setup(self))

    def run_command(self, command: dict[str, str]) -> None:
        """Check incomplete setup or press the same resend button a user would press."""
        if command['action'] not in ('check_incomplete_relay_setup', 'retry_relay_setup'):
            super().run_command(command)
            return

        self.last_command = command['id']
        self.pending_id   = command['id']
        self.stage        = command['action']

        tx = self.window.transmitter
        if tx._stack.currentWidget() is not tx._relay_setup_page:
            raise AssertionError('Transmitter left Relay Setup without a confirmation')
        if command['action'] == 'retry_relay_setup':
            button = tx._relay_setup_page._resend_button
            if not button.isVisible() or not button.isEnabled() or button.text() != 'Resend Relay Setup Data':
                raise AssertionError('Resend Relay Setup Data is unavailable')
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            self.finish_command()
            return
        self.check_incomplete_setup(command['method'])

    def check_incomplete_setup(self, mode: str) -> None:
        """Observe Relay receiving the surviving setup data without revealing a code."""
        relay            = self.window.relay
        fault_observed   = self.shared / f'{mode}.json'
        observe_until    = time.monotonic() + 1.5
        expected_warning = 2 if mode == 'early-completion' else 1

        def incomplete() -> bool:
            """Keep confirmation hidden while waiting for the surviving setup frames."""
            backend = relay.backend
            if backend is None:
                raise AssertionError('Relay stopped during setup')
            dialog = relay._onion_status_dialog
            if backend.confirmation_code or (dialog is not None and not dialog._confirmation_code.isHidden()):
                raise AssertionError(f'Relay offered a setup confirmation after {mode}')
            if mode in ('missing-key', 'late-key', 'missing-snapshot') and backend.profiles:
                raise AssertionError(f'Relay installed a profile after {mode}')
            if backend.buffer_key is not None:
                raise AssertionError(f'Relay activated its storage key after {mode}')

            if not fault_observed.exists() or time.monotonic() < observe_until:
                return False
            if mode in ('missing-snapshot', 'early-completion'):
                count = relay._log.toPlainText().count(INCOMPLETE_SETUP)
                if count < expected_warning:
                    return False
            return mode not in ('missing-completion', 'early-completion') or any(p.online for p in backend.profiles)

        self.wait(f'withhold Relay confirmation after {mode}', incomplete, self.finish_command)


# noinspection PyProtectedMember
def check_relay_packet_history(journey: 'FunctionalityJourney', *, reopened: bool) -> None:
    """Check genuine Relay history and reject a plaintext copy through the visible packet log."""
    relay = journey.window.relay
    page  = relay._packet_tracking_page

    QTest.mouseClick(relay._header.connection_button, Qt.MouseButton.LeftButton)
    if not page.isVisible():
        raise AssertionError('Relay packet log did not open')

    history = journey.file(journey.side, 'relay_history')
    rows    = packet_rows(page)

    if reopened:
        record    = journey.required_record(journey.side, 'relay_history')
        packet_id = int(record['packet_id'])

        if not any(row.packet_id == packet_id and row.packet_type == 'Message' for row in rows):
            raise AssertionError('Relay packet log did not restore the encrypted message row')
        if any(row.packet_id == PLAINTEXT_PACKET_ID for row in rows):
            raise AssertionError('Relay packet log accepted an unencrypted history row')
    else:
        backend = relay.backend
        if backend is None or backend.buffer_key is None:
            raise AssertionError('Relay has no storage key after setup')

        cache = incoming_datagram_dir(ProgramID.RP)

        candidates : list[int] = []
        for row in rows:
            row_number = row.packet_id
            if row_number is not None and row.packet_type == 'Message':
                if (cache / f'{row_number:020d}{PACKET_HISTORY_SUFFIX}').is_file():
                    candidates.append(row_number)
        if not candidates:
            raise AssertionError('The visible Relay message had no persisted From Source row')
        packet_id = max(candidates)
        path      = cache / f'{packet_id:020d}{PACKET_HISTORY_SUFFIX}'

        record = json.loads(backend.buffer_key.auth_and_decrypt(path.read_bytes()))
        if (record['packet_id'] != packet_id or record['packet_type'] != 'Message'
                or record['direction'] != PacketDirection.RELAY_FROM_SOURCE):
            raise AssertionError('The saved Relay record does not match the visible message row')
        record['packet_id'] = PLAINTEXT_PACKET_ID
        forged = cache / f'{PLAINTEXT_PACKET_ID:020d}{PACKET_HISTORY_SUFFIX}'
        forged.write_text(json.dumps(record))
        publish(history, {'packet_id': str(packet_id)})

    click_button(page, 'Close')
    journey.finish_command()
