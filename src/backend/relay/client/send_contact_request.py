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

from typing import Optional as O, TYPE_CHECKING

import requests

from requests import Session

from src.backend.relay.gui_events import queue_relay_gui_log
from src.common.statics import Delay

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.queues import RelayQueue


def send_contact_request(session               : 'Session',
                         onion_pub_key_user    : 'OnionPublicKeyProfile',
                         onion_pub_key_contact : 'OnionPublicKeyContact',
                         queues                : 'RelayQueue',
                         ) -> None:
    """Log once the contact's server accepts the request, without implying delivery to its GUI."""
    while True:
        response : O[requests.Response] = None
        try:
            # noinspection HttpUrlsUsage
            response = session.get(f'http://{onion_pub_key_contact.onion_address}.onion'
                                   f'/contact_request'
                                   f'/{onion_pub_key_user.onion_address}',
                                   stream          = True,
                                   timeout         = (Delay.RELAY_CLIENT_CONNECT_TIMEOUT.value, 5),
                                   allow_redirects = False)

            if response is None:
                raise requests.exceptions.RequestException('Missing contact-request response.')

            # Connection establishment must not consume the response-body budget.
            deadline = time.monotonic() + 5
            reply    = b''
            # Read one excess byte to reject longer replies without buffering them.
            for chunk in response.iter_content():
                reply += chunk
                if time.monotonic() >= deadline or len(reply) > len(b'OK'):
                    break

            if response.status_code == 200 and reply == b'OK' and time.monotonic() < deadline:
                queue_relay_gui_log(queues,
                                    f'Contact request to {onion_pub_key_contact.short_address} accepted by server')
                break
        except requests.exceptions.RequestException:
            pass
        finally:
            if response is not None:
                response.close()

        time.sleep(Delay.RELAY_CLIENT_MIN_DELAY.value)
