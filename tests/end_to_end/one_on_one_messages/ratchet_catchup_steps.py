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

import time

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from queue import Empty
from typing import Any, Optional as O
from unittest.mock import patch

from PySide6.QtWidgets import QLabel, QProgressBar

from src.backend.receiver.messages.handle_message_datagram import handle_message_datagram
from src.backend.receiver.messages.ratchet_catchup import RatchetCatchup
from src.common.crypto.keys.keys_symmetric_ratchet import RatchetKeyContact
from src.common.statics import HashRatchet
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.gui.receiver.main_window.conversation_pane.ratchet_catchup_popover import RatchetCatchupPopover
from tests.end_to_end.common.e2e_settings import GUI_UPDATE_TIMEOUT_SECONDS
from tests.end_to_end.common.functionality_worker import FunctionalityJourney
from tests.end_to_end.settings.data_diode_steps import click_button, wait_for_diode


DROP_NEXT_MESSAGE = 'drop-next-ratchet-message'
PAUSE_CATCHUP     = 'pause-ratchet-catchup'
CATCHUP_PAUSED    = 'ratchet-catchup-paused'
CATCHUP_PREVIEW   = 'ratchet-catchup-preview'


# noinspection PyProtectedMember
@contextmanager
def ratchet_catchup_conditions(shared: Path) -> Iterator[None]:
    """Simulate message loss and provide controlled catch-up progress for GUI checks."""
    drop_next       = shared / DROP_NEXT_MESSAGE
    pause_catchup   = shared / PAUSE_CATCHUP
    catchup_paused  = shared / CATCHUP_PAUSED
    preview         = shared / CATCHUP_PREVIEW
    start_progress  = RatchetCatchup._start_progress

    def receive(datagram: DatagramIncomingMessage | DatagramOutgoingMessage, *args: Any) -> None:
        """Drop one ordinary incoming packet before it reaches decryption."""
        if isinstance(datagram, DatagramIncomingMessage) and drop_next.exists():
            drop_next.unlink()
            return
        handle_message_datagram(datagram, *args)

    def start(catchup         : RatchetCatchup,
              request_id      : bytes,
              offset          : int,
              process_command : Callable[[], None],
              ) -> Callable[[int], None]:
        """Check cancellation and allow a local benchmark to drive the visible progress."""
        preview_iterations = int(preview.read_text()) if preview.exists() else 0
        preview.unlink(missing_ok=True)
        report = start_progress(catchup, request_id, preview_iterations or offset, process_command)

        def checkpoint(completed: int) -> None:
            """Run the requested preview or deliver the actual progress checkpoint."""
            if preview_iterations:
                if completed == offset:
                    run_catchup_preview(preview_iterations, report)
                return

            if not pause_catchup.exists():
                report(completed)
                return

            pause_catchup.unlink()
            catchup_paused.touch()
            wait_for_cancellation(catchup, report, completed)

        return checkpoint

    with (patch('src.backend.receiver.process_output.handle_message_datagram', new=receive),
          patch.object(RatchetCatchup, '_start_progress', new=start)):
        yield


def run_catchup_preview(iterations: int, report: Callable[[int], None]) -> None:
    """Use dummy ratchet derivations to drive the test progress bar."""
    interval = HashRatchet.CATCHUP_POLL_INTERVAL
    for batch_start in range(0, iterations, interval):
        batch_end = min(batch_start + interval, iterations)
        RatchetKeyContact.benchmark_catchup(batch_end - batch_start)
        report(batch_end)


def wait_for_cancellation(catchup: RatchetCatchup, report: Callable[[int], None], completed: int) -> None:
    """Wait for the first real GUI reply at the paused checkpoint."""
    decisions    = catchup.queues.receiver_ratchet_decisions
    drain_nowait = decisions.get_nowait

    def replies() -> Iterator[tuple[bytes, bool]]:
        """Block for one reply, then use the normal nonblocking queue reads."""
        try:
            yield decisions.get(timeout=GUI_UPDATE_TIMEOUT_SECONDS)
        except Empty as error:
            raise AssertionError('The progress popover did not send a cancellation decision') from error
        while True:
            yield drain_nowait()

    with patch.object(decisions, 'get_nowait', side_effect=replies()):
        report(completed)


# noinspection PyProtectedMember
class RatchetCatchupJourney(FunctionalityJourney):
    """Drive the ratchet confirmation and progress controls on Alice's real Receiver."""

    def run_command(self, command: dict[str, str]) -> None:
        """Run catch-up checks and delegate regular settings and message actions."""
        action = command['action']
        if action not in ('check_ratchet_limit', 'wait_for_ratchet_drop', 'answer_ratchet_prompt'):
            super().run_command(command)
            return

        self.last_command = command['id']
        self.pending_id   = command['id']

        if action == 'check_ratchet_limit':
            backend = self.window.receiver.backend
            if backend is None:
                raise AssertionError('Receiver must be running to read its saved ratchet limit')
            self.wait('the ratchet limit to sync to Receiver',
                      lambda: backend.settings.hash_ratchet_max_limit == int(command['value']),
                      self.finish_command, deadline=time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS)
            return
        if action == 'wait_for_ratchet_drop':
            wait_for_diode('the next incoming message to be dropped',
                           lambda: not (self.shared / DROP_NEXT_MESSAGE).exists())
        else:
            self.answer_ratchet_prompt(int(command['count']), command['text'],
                                       cancel             = command['method'] == 'cancel',
                                       preview_iterations = int(command.get('value', '0')))
        self.finish_command()

    def visible_catchup(self) -> O[RatchetCatchupPopover]:
        """Find the currently visible Receiver catch-up popover."""
        page    = self.window.receiver._conversation_page
        popover = page.findChild(RatchetCatchupPopover)
        if isinstance(popover, RatchetCatchupPopover) and popover.isVisible():
            return popover
        return None

    def answer_ratchet_prompt(self,
                              lost               : int,
                              text               : str,
                              *,
                              cancel             : bool,
                              preview_iterations : int,
                              ) -> None:
        """Approve the displayed jump and optionally cancel while the worker is catching up."""
        wait_for_diode('the ratchet confirmation prompt', lambda: self.visible_catchup() is not None)
        popover = self.visible_catchup()
        assert popover is not None

        warning = popover.findChild(QLabel)
        if warning is None or any(fragment not in warning.text() for fragment in (
                f'{lost} messages have been lost', 'This takes approximately', 'Bob may be attempting')):
            raise AssertionError(f'Expected the catch-up warning for {lost} lost messages from Bob')

        state = self.window.receiver._conversation_page._conversation_state
        if any(message.content == text for message in state.live_messages_by_uid.get(self.contact_uid(), [])):
            raise AssertionError('Receiver displayed the message before its jump was approved')

        paused = self.shared / CATCHUP_PAUSED
        if cancel:
            paused.unlink(missing_ok=True)
            (self.shared / PAUSE_CATCHUP).touch()
        elif preview_iterations:
            (self.shared / CATCHUP_PREVIEW).write_text(str(preview_iterations))
        click_button(popover, 'Catch Up')

        progress = popover.findChild(QProgressBar) if cancel or preview_iterations else None
        if cancel:
            wait_for_diode('the worker to reach the catch-up cancellation check', paused.exists)
            if progress is None or not progress.isVisible():
                raise AssertionError('The catch-up progress bar was not visible')
            click_button(popover, 'Cancel')
        elif preview_iterations:
            if progress is None:
                raise AssertionError('The catch-up progress bar was missing')
            progress_value = progress.value
            wait_for_diode('an intermediate catch-up progress update',
                           lambda: self.visible_catchup() is popover and 0 < progress_value() < 100)

        wait_for_diode('the catch-up popover to close', lambda: self.visible_catchup() is None)
