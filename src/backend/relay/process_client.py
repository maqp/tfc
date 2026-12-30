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

import random
import secrets
import signal
import time

from queue import Empty
from types import FrameType
from typing import Optional as O, TYPE_CHECKING
from urllib.parse import quote

import requests

from src.backend.relay.client.get_group_member_list import fetch_group_member_list
from src.backend.relay.client.get_messages import load_message_batch
from src.backend.relay.client.send_contact_request import send_contact_request
from src.backend.relay.client.show_contact_status import show_contact_status
from src.backend.relay.client.url_token import load_url_token_public_key, update_url_token
from src.backend.relay.gui_events import queue_relay_gui_group_refresh_event, queue_relay_gui_log
from src.backend.relay.local_e2e_tor import LocalE2ESession
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.exceptions import ignored, SoftError, ValidationError
from src.common.statics import Delay, NetworkLiterals
from src.common.types_custom import BoolIsOnline, BoolUnitTesting, FloatCheckDelay, IntPortNumberTor, StrURLToken

if TYPE_CHECKING:
    from multiprocessing import Queue

    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue


def process_client(queues                         : 'RelayQueue',
                   gateway                        : 'Gateway',
                   onion_pub_key_user             : O['OnionPublicKeyProfile'],
                   onion_pub_key_contact          : 'OnionPublicKeyContact',
                   url_token_private_key          : X448PrivKey,
                   tor_port                       : IntPortNumberTor,
                   buffer_key                     : 'BufferKey',
                   unit_test                      : BoolUnitTesting            = BoolUnitTesting(False),
                   use_user_pubkey_and_contact_ct : O[bool]                    = None,
                   accept_public_keys             : bool                       = True,
                   group_member_request_queue     : 'O[Queue[str]]'            = None,
                   local_profile_id               : 'O[OnionPublicKeyProfile]' = None,
                   socks_username                 : O[str]                     = None,
                   socks_password                 : O[str]                     = None,
                   e2e_test_port_number           : O[int]                     = None,
                   migration_only                 : bool                       = False,
                   ) -> None:
    """Process that loads packets from contact's Onion Service."""
    if not unit_test:
        # The scheduler's inherited handler owns sibling clients, not this client.
        signal.signal(signal.SIGTERM, signal.SIG_DFL)

    if local_profile_id is None:
        raise ValidationError('Relay client requires a local profile identity.')
    profile_id = local_profile_id

    cached_url_token : O[StrURLToken] = None
    cached_pub_key   : O[X448PubKey]  = None

    # Keep acknowledgements across failed requests and URL-token rotations.
    delete_tokens: dict[str, bytes] = {}

    check_delay = FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY.value)
    is_online   = BoolIsOnline(False)
    session     = (LocalE2ESession(e2e_test_port_number) if e2e_test_port_number is not None else requests.session())

    username = socks_username or secrets.token_urlsafe(18)
    password = socks_password or secrets.token_urlsafe(18)

    proxy = (f'socks5h://{quote(username, safe="")}:{quote(password, safe="")}'
             f'@{NetworkLiterals.LOCALHOST_IP}:{tor_port}')

    if e2e_test_port_number is None:
        session.trust_env = False  # Prevent proxy settings from overriding the Tor route
        session.proxies   = {'http': proxy, 'https': proxy}

    message = f'Connecting to {onion_pub_key_contact.short_address}...'
    queue_relay_gui_log(queues, message)

    # When Transmitter Program sends contact under UNENCRYPTED_ADD_EXISTING_CONTACT, this function
    # receives user's own Onion Address: That way it knows to request the contact to add them:
    if onion_pub_key_user is not None:
        send_contact_request(session, onion_pub_key_user, onion_pub_key_contact, queues)

    rng = random.SystemRandom()

    shutdown_requested = False

    def request_shutdown(_signum: int, _frame: O[FrameType]) -> None:
        """Finish a response already drained from the peer before retiring."""
        nonlocal shutdown_requested
        shutdown_requested = True

    previous_sigterm_handler = signal.signal(signal.SIGTERM, request_shutdown)
    try:
        while not shutdown_requested:
            with ignored(EOFError, KeyboardInterrupt, SoftError):
                time.sleep(check_delay)
                if shutdown_requested:
                    break

                url_token_public_key = load_url_token_public_key(session, onion_pub_key_contact)
                if url_token_public_key is None:
                    if not migration_only:
                        fail_group_member_requests(queues, onion_pub_key_contact, group_member_request_queue, profile_id)
                    is_online, check_delay = show_contact_status(onion_pub_key_contact,
                                                                 False,
                                                                 check_delay,
                                                                 is_online,
                                                                 queues,
                                                                 local_profile_id)
                    continue

                url_token_authenticated = False

                try:
                    cached_url_token, cached_pub_key = update_url_token(queues,
                                                                        url_token_private_key,
                                                                        url_token_public_key,
                                                                        cached_pub_key, cached_url_token,
                                                                        onion_pub_key_contact,
                                                                        local_profile_id)

                    if cached_url_token is None:
                        if not migration_only:
                            fail_group_member_requests(queues, onion_pub_key_contact, group_member_request_queue, profile_id)
                        is_online, check_delay = show_contact_status(onion_pub_key_contact,
                                                                     False,
                                                                     check_delay,
                                                                     is_online,
                                                                     queues,
                                                                     local_profile_id)
                        continue

                    def mark_url_token_authenticated() -> None:
                        """Announce online before processing the first authenticated response record."""
                        nonlocal is_online, check_delay, url_token_authenticated
                        if url_token_authenticated:
                            return
                        url_token_authenticated = True
                        is_online, check_delay  = show_contact_status(onion_pub_key_contact,
                                                                      True,
                                                                      check_delay,
                                                                      is_online,
                                                                      queues,
                                                                      profile_id)

                    load_message_batch(queues,
                                       gateway,
                                       session,
                                       onion_pub_key_contact,
                                       cached_url_token,
                                       buffer_key,
                                       local_profile_id,
                                       use_user_pubkey_and_contact_ct,
                                       accept_public_keys,
                                       mark_url_token_authenticated,
                                       migration_only = migration_only,
                                       delete_tokens  = delete_tokens)
                    if shutdown_requested:
                        break

                    if not url_token_authenticated:
                        if not migration_only:
                            fail_group_member_requests(queues, onion_pub_key_contact, group_member_request_queue, profile_id)
                        is_online, check_delay = show_contact_status(onion_pub_key_contact,
                                                                     False,
                                                                     check_delay,
                                                                     is_online,
                                                                     queues,
                                                                     local_profile_id)
                        continue

                    if not migration_only:
                        process_group_member_requests(queues,
                                                      session,
                                                      onion_pub_key_contact,
                                                      cached_url_token,
                                                      group_member_request_queue,
                                                      local_profile_id)

                    # Normal-distributed random wait
                    min_delay  = Delay.RELAY_CLIENT_MIN_RANDOM_DELAY.value
                    max_delay  = Delay.RELAY_CLIENT_MAX_RANDOM_DELAY.value
                    mean       = (min_delay + max_delay) / 2
                    std_dev    = (max_delay - min_delay) / 6
                    delay_time = max(0, min(max_delay, round(rng.normalvariate(mean, std_dev))))
                    time.sleep(delay_time)

                except SoftError:
                    if not migration_only:
                        fail_group_member_requests(queues, onion_pub_key_contact, group_member_request_queue, profile_id)
                    if not url_token_authenticated:
                        is_online, check_delay = show_contact_status(onion_pub_key_contact,
                                                                     False,
                                                                     check_delay,
                                                                     is_online,
                                                                     queues,
                                                                     local_profile_id)
                    continue

                if unit_test:
                    break

    finally:
        signal.signal(signal.SIGTERM, previous_sigterm_handler)


def fail_group_member_requests(
        queues                     : 'RelayQueue',
        onion_pub_key_contact      : 'OnionPublicKeyContact',
        group_member_request_queue : O['Queue[str]'],
        local_profile_id           : 'OnionPublicKeyProfile',
        ) -> None:
    """Complete queued refresh attempts when the contact cannot provide an authenticated response."""
    if group_member_request_queue is None:
        return
    while True:
        try:
            group_id = group_member_request_queue.get_nowait()
        except Empty:
            return
        queue_relay_gui_group_refresh_event(queues,
                                            local_profile_id.onion_address,
                                            str(group_id),
                                            onion_pub_key_contact.onion_address)


def process_group_member_requests(queues                     : 'RelayQueue',
                                  session                    : requests.Session,
                                  onion_pub_key_contact      : 'OnionPublicKeyContact',
                                  url_token                  : StrURLToken,
                                  group_member_request_queue : O['Queue[str]'],
                                  local_profile_id           : 'O[OnionPublicKeyProfile]' = None,
                                  ) -> None:
    """Process pending group-member-list requests for one contact client."""
    if group_member_request_queue is None:
        return
    if local_profile_id is None:
        raise ValidationError('Group-member refresh requires a local profile identity.')

    while True:
        try:
            group_id = group_member_request_queue.get_nowait()
        except Empty:
            return

        fetch_group_member_list(queues,
                                session,
                                onion_pub_key_contact,
                                url_token,
                                str(group_id),
                                local_profile_id)
