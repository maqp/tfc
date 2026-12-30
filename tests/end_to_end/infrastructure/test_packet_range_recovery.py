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
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User
from tests.end_to_end.infrastructure.packet_range_steps import FOLLOWUP_MESSAGE, GAP_MESSAGE


class TestPacketRangeRecovery(unittest.TestCase):
    """Recover missing chat packets through the packet log without duplicates or unsafe manual resends."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends and save single-copy delivery with explicit missing-packet tracking."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'open_settings_dialog')
        for setting, value in (('autoreplay_times', 1), ('tm_static_delay', 0.5), ('tm_random_delay', 0.25)):
            run_action(self.session, User.Alice, 'edit_numeric_setting', setting=setting, value=value)
        run_action(self.session, User.Alice, 'edit_bool_setting', setting='require_resends', enabled=True)
        run_action(self.session, User.Alice, 'save_settings_changes')

    def test_resending_a_missing_packet_range_recovers_every_message_once_even_when_requested_twice(self) -> None:
        """Read a grouped three-packet gap and recover the original messages and the traffic waiting behind them."""
        run_action(self.session, User.Alice, 'exercise_packet_range', method='recover')
        for side in self.session.sides:
            run_action(self.session, side, 'check_serial_messages', text='Lost range message')
        run_action(self.session, User.Bob, 'check_message', text='Message after the missing range', direction=MsgDir.Incoming)

    def test_turning_off_require_resends_lets_relay_deliver_past_a_missing_source_packet(self) -> None:
        """Turn off Require resends on Source and deliver later traffic without a manual resend."""
        run_action(self.session, User.Alice, 'open_settings_dialog')
        run_action(self.session, User.Alice, 'check_bool_setting', setting='require_resends', enabled=True)
        run_action(self.session, User.Alice, 'edit_bool_setting', setting='require_resends', enabled=False)
        run_action(self.session, User.Alice, 'save_settings_changes')
        run_action(self.session, User.Alice, 'send_message', text='Message before a Source packet is dropped')
        run_action(self.session, User.Alice, 'exercise_packet_range', method='source-gap')
        run_action(self.session, User.Bob, 'check_message', text=FOLLOWUP_MESSAGE, direction=MsgDir.Incoming)
        run_action(self.session, User.Bob, 'check_message_absent', text=GAP_MESSAGE)

    def test_with_require_resends_on_receiver_still_shows_messages_after_a_missing_packet(self) -> None:
        """Reopen with Require resends enabled and lose only Receiver's copy of a message."""
        self.session.restart()
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'open_settings_dialog')
        run_action(self.session, User.Alice, 'check_bool_setting', setting='require_resends', enabled=True)
        run_action(self.session, User.Alice, 'close_settings_dialog')
        run_action(self.session, User.Alice, 'send_message', text='Message before a Receiver packet is dropped')
        run_action(self.session, User.Alice, 'exercise_packet_range', method='receiver-gap')
        run_action(self.session, User.Bob, 'check_message', text=GAP_MESSAGE, direction=MsgDir.Incoming)
        run_action(self.session, User.Bob, 'check_message', text=FOLLOWUP_MESSAGE, direction=MsgDir.Incoming)

    def test_invalid_packet_ranges_and_cancel_send_nothing_and_a_corrected_range_still_works(self) -> None:
        """Reject zero, reversed, oversized, malformed, and empty bounds before accepting a real cached packet."""
        run_action(self.session, User.Alice, 'exercise_packet_range', method='invalid')
        run_action(self.session, User.Bob, 'check_message', text='Packet range controls probe', direction=MsgDir.Incoming)

    def test_large_saved_packet_numbers_keep_all_their_digits_after_restart(self) -> None:
        """Restore single packet IDs and grouped error ranges above 2**53 from saved packet history."""
        run_action(self.session, User.Alice, 'exercise_packet_range', method='store-large')
        self.session.restart()
        run_action(self.session, User.Alice, 'exercise_packet_range', method='check-large')

    def test_traffic_masking_disables_all_manual_packet_resends_and_stopping_it_restores_them(self) -> None:
        """Keep range, selected-row, and per-packet resends out of the backend until masking ends."""
        run_action(self.session, User.Alice, 'send_message', text='A real packet to resend after masking')
        run_action(self.session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(self.session, User.Alice, 'exercise_packet_range', method='masked')
        run_action(self.session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(self.session, User.Alice, 'exercise_packet_range', method='unmasked')
        run_action(self.session, User.Alice, 'send_message', text='Chat works after packet resend controls return')
        run_action(self.session, User.Bob, 'check_message',
                   text='Chat works after packet resend controls return', direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
