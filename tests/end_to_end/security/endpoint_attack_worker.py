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

import os
import sys
import time
import traceback

from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from src.common.crypto.keys.keys_symmetric import HeaderKeyContact
from src.common.crypto.keys.ratchet_state import RatchetState
from src.common.crypto.pt_ct import (
    MessageAssemblyPacketContactCT,
    MessageAssemblyPacketUserCT,
    MessageHeaderContactPT,
    MessageHeaderUserPT,
)
from src.common.launch_args import LaunchArgumentsLocalTest
from src.common.statics import CompoundFieldLength, HashRatchet, SECURITY_THREAT_PREFIX, TFCSettingKey
from src.common.types_custom import BoolDataDiodeSockets, IntLocalTestProfile
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.local_testing.local_testing import run_local_test_gui
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.main_window.conversation_pane.ratchet_catchup_popover import RatchetCatchupPopover
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.end_to_end.common.e2e_settings import WORKER_SESSION_TIMEOUT_SECONDS, configure_qt_platform
from tests.end_to_end.common.functionality_worker import FunctionalityJourney
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.statics import User

if TYPE_CHECKING:
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow


# noinspection PyProtectedMember
class EndpointAttackJourney(FunctionalityJourney):
    """Submit attacker-controlled ciphertext and inspect Receiver's visible log."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.captured: O[DatagramIncomingMessage] = None
        self.probe             = ''
        self.threat_fragment   = ''
        self.baseline_messages = 0
        self.pending_action    = ''

    def poll_commands(self) -> None:
        """Run the next controller action in the already authenticated apps."""
        self.stage = 'security commands'
        if time.monotonic() >= self.deadline:
            raise TimeoutError(f'{self.side}: security session exceeded its deadline')
        command = read_record(self.file(self.side, 'command'))
        if command is None or command['id'] == self.last_command:
            self.later(self.poll_commands)
            return

        self.last_command   = command['id']
        self.pending_id     = command['id']
        self.probe          = command.get('value', '')
        action              = command['action']
        self.pending_action = action

        if action == 'shutdown':
            self.done = True
            self.window.close()

        elif action == 'hold_next':
            tx = self.window.transmitter._conversation_page
            QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)
            self.wait('Receiver opens System Log', self.system_log_selected, self.hold_next)

        elif action == 'send_probe':
            self.send_probe()

        elif action in ('forged_header', 'tampered_payload'):
            self.wait('Tor-delivered encrypted probe captured at Relay',
                      lambda: self.relay_queues.e2e_security_captured_incoming.qsize() > 0,
                      lambda: self.inject_intercepted(action))

        elif action == 'replay':
            self.inject_replay()

        elif action == 'excessive_offset':
            self.send_excessive_offset()

        elif action == 'expect_excessive_offset':
            self.wait('Receiver requests approval for the excessive hash ratchet offset',
                      self.catchup_prompt_visible, self.finish_action)

        elif action == 'change_ratchet_limit':
            self.change_ratchet_limit()

        else:
            raise AssertionError(f'Unknown security action: {action}')

    @property
    def relay_queues(self) -> Any:
        """Return the live Relay process queues in this local-test installation."""
        backend = self.window.relay._backend
        if backend is None:
            raise AssertionError('Relay backend was unavailable')
        return backend.queues

    def send_probe(self) -> None:
        """Queue ordinary text through the Transmitter composer and Relay."""
        tx = self.window.transmitter._conversation_page
        if not tx.select_contact_address(self.peer_address):
            raise AssertionError('Peer contact was not selectable')
        QTest.keyClicks(tx.message_input, self.probe)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('Transmitter did not queue the probe message')
        self.finish_action()

    def hold_next(self) -> None:
        """Ask Relay to capture the next incoming probe."""
        self.relay_queues.e2e_security_hold_next_incoming.put(True)
        self.finish_action()

    def inject_intercepted(self, action: str) -> None:
        """Submit altered ciphertext and wait for Receiver to show its rejection."""
        original = self.relay_queues.e2e_security_captured_incoming.get()
        self.captured          = original
        self.baseline_messages = self.received_message_count()

        if action == 'forged_header':
            forged_header = HeaderKeyContact(bytes([9]) * 32).encrypt_and_sign(MessageHeaderContactPT(RatchetState().serialize()))
            altered       = DatagramIncomingMessage(original.pub_key_contact,
                                                    forged_header,
                                                    original.ct_packet,
                                                    datetime.now(),
                                                    original.profile_pub_key)
            self.threat_fragment = 'invalid header MAC'
        else:
            changed      = bytearray(original.ct_packet.ct_bytes)
            changed[-1] ^= 1
            altered      = DatagramIncomingMessage(original.pub_key_contact,
                                                   original.ct_header,
                                                   MessageAssemblyPacketContactCT(bytes(changed)),
                                                   datetime.now(),
                                                   original.profile_pub_key)
            self.threat_fragment = 'invalid MAC'

        self.relay_queues.from_cli_to_rxp_datagram_messages.put(altered)
        self.wait('Receiver shows the altered packet warning', self.threat_visible,
                  lambda: self.release_original(original))

    def release_original(self, original: DatagramIncomingMessage) -> None:
        """Release the genuine probe after Receiver has rejected the altered packet."""
        self.relay_queues.from_cli_to_rxp_datagram_messages.put(original)
        self.wait('Receiver displays the genuine probe exactly once', self.probe_received, self.finish_action)

    def probe_received(self) -> bool:
        """Require exactly one new received message, containing the genuine text."""
        state = self.window.receiver._conversation_page._conversation_state
        uids  = [uid for uid, contact in state.conversations_by_uid.items()
                 if contact.kind == 'contact' and contact.identifier == self.peer_address]

        if len(uids) != 1:
            return False

        received = [message for message in state.live_messages_by_uid.get(uids[0], [])
                    if not message.is_from_user and not message.system]

        if len(received) > self.baseline_messages + 1:
            raise AssertionError('Receiver displayed an injected or duplicate message')

        return (len(received) == self.baseline_messages + 1
                and sum(message.content == self.probe for message in received) == 1)

    def received_message_count(self) -> int:
        """Count already visible incoming chat messages from this contact."""
        state = self.window.receiver._conversation_page._conversation_state
        return sum(not message.is_from_user and not message.system
                   for uid, contact in state.conversations_by_uid.items()
                   if contact.kind == 'contact' and contact.identifier == self.peer_address
                   for message in state.live_messages_by_uid.get(uid, []))

    def system_log_selected(self) -> bool:
        """Check whether Receiver has applied Transmitter's System Log selection."""
        rx: 'ReceiverMainWindow' = self.window.receiver._conversation_page
        return rx._conversation_state.active_uid == SYSTEM_LOG_UID

    def threat_visible(self) -> bool:
        """Require a caution-colored threat in Receiver's System Log pane."""
        if not self.system_log_selected():
            return False

        rx       = self.window.receiver._conversation_page
        messages = rx._conversation_state.system_log_messages
        if not any(message.content.startswith(SECURITY_THREAT_PREFIX)
                   and self.threat_fragment in message.content for message in messages):
            return False

        html = rx._conversation_state.rendered_transcript_html or ''
        return self.threat_fragment.lower() in rx._messages.toPlainText().lower() \
            and f'color: {TEXT_CAUTION}'.lower() in html.lower()

    def inject_replay(self) -> None:
        """Send consumed ciphertext through Relay's normal fresh-number write."""
        if self.captured is None:
            raise AssertionError('No genuine Tor packet was captured for replay')
        if not self.probe_received():
            raise AssertionError('Original probe was not received before replay')

        self.threat_fragment = 'expired hash ratchet counter'
        self.relay_queues.from_cli_to_rxp_datagram_messages.put(self.captured)
        self.wait('Receiver decryptor identifies a fresh-ID replay',
                  lambda: self.probe_received() and self.threat_visible(),
                  self.finish_action)

    def change_ratchet_limit(self) -> None:
        """Verify that a Transmitter setting change reaches the paired Receiver."""
        tx = self.window.transmitter.backend
        rx = self.window.receiver.backend
        if tx is None or rx is None:
            raise AssertionError('The endpoints were unavailable for settings synchronization')

        key = TFCSettingKey.HASH_RATCHET_MAX_LIMIT
        tx.change_system_setting(key, '5000')
        self.wait('Receiver stores the new hash ratchet limit',
                  lambda: rx.settings.hash_ratchet_max_limit == 5000, self.finish_action)

    def catchup_prompt_visible(self) -> bool:
        """Read the real Receiver warning and dismiss it without authorizing the jump."""
        page    = self.window.receiver._conversation_page
        popover = page.findChild(RatchetCatchupPopover)
        if popover is None or not popover.isVisible():
            return False
        warning = popover.findChild(QLabel)
        if warning is None or 'denial of service attack' not in warning.text():
            return False
        self.threat_fragment = warning.text()
        popover.reject()
        return True

    def send_excessive_offset(self) -> None:
        """Act as a malicious contact with a valid header and huge ratchet offset."""
        backend = self.window.transmitter._conversation_page.backend
        if backend is None:
            raise AssertionError('Transmitter backend was unavailable')
        contact = backend.contact_list.get_contact_by_address_or_nick(self.peer_address)

        # The sender runs in a separate process, so the GUI's original KeyStore
        # can have an old ratchet value after the two ordinary probe messages.
        keyset = backend._synchronized_key_store()._get_keyset(contact.onion_pub_key,
                                                               contact.profile_pub_key)
        if keyset.tx_hk is None or keyset.tx_rk is None:
            raise AssertionError('Sender message keys were unavailable')

        state    = RatchetState(keyset.tx_rk.ratchet_state.value + HashRatchet.MAX_CATCHUP_OFFSET + 1)
        header   = keyset.tx_hk.encrypt_and_sign(MessageHeaderUserPT(state.serialize()))
        payload  = MessageAssemblyPacketUserCT(os.urandom(CompoundFieldLength.CT_ASSEMBLY_PACKET))
        datagram = DatagramOutgoingMessage(contact.profile_pub_key, contact.onion_pub_key, header, payload,
                                           timestamp=datetime.now())

        # Relay buffers the genuine contact's message and sends it through Tor.
        self.relay_queues.from_txp_to_sxy_datagram_messages.put(datagram)
        self.finish_action()

    def finish_action(self) -> None:
        """Acknowledge only after the required Receiver UI state is visible."""
        publish(self.file(self.side, 'result'), {'id'    : self.pending_id,
                                                'action' : self.pending_action,
                                                'threat' : self.threat_fragment})
        self.later(self.poll_commands)


# noinspection PyBroadException
def main(side                 : User,
         shared               : Path,
         working              : Path,
         profile              : int,
         e2e_test_port_number : int,
         ) -> int:
    """Launch one independent full stack with local routing and attack controls."""
    configure_qt_platform()
    journey = EndpointAttackJourney(side, shared, time.monotonic() + WORKER_SESSION_TIMEOUT_SECONDS)
    previous_cwd = Path.cwd()
    try:
        with small_argon2_costs(), \
             patch.dict(os.environ, {TFC_WORKING_DIR_ENV: str(working)}), \
             patch('src.gui.local_testing.local_testing.setup_working_dir'), \
             patch('src.gui.local_testing.local_testing.print_terminal_banner'), \
             patch('src.gui.local_testing.local_testing.process_arguments_local_test',
                   return_value=LaunchArgumentsLocalTest(local_test_profile = IntLocalTestProfile(profile),
                                                         data_diode_sockets = BoolDataDiodeSockets(False),
                                                         local_test_user    = f'e2e-security-{side}',
                                                         e2e_test_port_number = e2e_test_port_number)):
            os.chdir(working)
            run_local_test_gui(on_window_ready=journey.ready)
    except Exception:
        publish(journey.file(side, 'error'), {'stage'     : journey.stage,
                                              'traceback' : traceback.format_exc()})
        return 1
    finally:
        os.chdir(previous_cwd)
    if not journey.done and journey.error is None:
        publish(journey.file(side, 'error'), {
            'stage'     : journey.stage,
            'traceback' : 'Local-testing application exited early.'})
    return 0 if journey.done else 1


if __name__ == '__main__':
    sys.exit(main(User(sys.argv[1]),
                  Path(sys.argv[2]),
                  Path(sys.argv[3]),
                  int(sys.argv[4]),
                  int(sys.argv[5])))
