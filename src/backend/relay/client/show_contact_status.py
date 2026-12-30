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
from typing import TYPE_CHECKING

from src.backend.relay.gui_events import queue_relay_gui_log
from src.common.statics import Delay
from src.common.types_custom import BoolIsOnline, FloatCheckDelay
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.queues import RelayQueue


# noinspection PyTypeHints
def show_contact_status(onion_pub_key_contact   : 'OnionPublicKeyContact',
                        url_token_authenticated : bool,
                        check_delay             : FloatCheckDelay,
                        is_online               : BoolIsOnline,
                        queues                  : 'RelayQueue',
                        local_profile_id        : 'OnionPublicKeyProfile',
                        ) -> tuple[BoolIsOnline, FloatCheckDelay]:
    """Manage contact status based on authenticated use of the shared URL token."""
    if not url_token_authenticated:
        if check_delay < Delay.RELAY_CLIENT_MAX_DELAY.value:
            check_delay = FloatCheckDelay(check_delay * 2)
        if check_delay > Delay.CLIENT_OFFLINE_THRESHOLD.value and is_online:
            is_online = BoolIsOnline(False)
            message   = f'{onion_pub_key_contact.short_address} is now offline'
            queue_relay_gui_log(queues, message)
            queue_contact_online_status(queues, onion_pub_key_contact, is_online, local_profile_id)

    else:
        check_delay = FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY.value)
        if not is_online:
            is_online = BoolIsOnline(True)
            message   = f'{onion_pub_key_contact.short_address} is now online'
            queue_relay_gui_log(queues, message)
            queue_contact_online_status(queues, onion_pub_key_contact, is_online, local_profile_id)

    return is_online, check_delay


def queue_contact_online_status(queues                 : 'RelayQueue',
                                 onion_pub_key_contact : 'OnionPublicKeyContact',
                                 is_online             : BoolIsOnline,
                                 local_profile_id      : 'OnionPublicKeyProfile',
                                ) -> None:
    """Queue an online/offline status datagram for Receiver Program."""
    datagram = DatagramContactOnlineStatus(onion_pub_key_contact,
                                           is_online,
                                           datetime.now(),
                                           local_profile_id)

    queues.from_cli_to_rxp_contact_online_statuses.put(datagram)
