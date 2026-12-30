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

import secrets

from threading import Lock
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.sender.sender_traffic_masking import HideRunTime
from src.common.types_custom import FloatTMDelay, StrURLToken

if TYPE_CHECKING:
    from src.backend.relay.process_server_flask import PubKeyDict
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.queues import RelayQueue


# Each profile server owns one token catalog and one pipe shared by its HTTP threads.
_url_token_lock = Lock()


class URLTokenUpdateReceiver(Protocol):
    """Receive profile-scoped URL-token updates from the Onion Service."""

    def poll(self) -> bool:
        """Return whether one token update is ready to receive."""
        ...

    def recv(self) -> 'tuple[OnionPublicKeyContact, O[str]]':
        """Return one contact and its replacement URL token."""
        ...


def validate_url_token(purp_url_token         : StrURLToken,
                       queues                 : 'RelayQueue',
                       pub_key_dict           : 'PubKeyDict',
                       profile_token_receiver : O[URLTokenUpdateReceiver] = None,
                       ) -> bool:
    """Serialize token updates and validate using constant time comparison."""
    # This context manager hides the duration of URL_TOKEN_QUEUE check as
    # well as the number of addresses in pub_key_dict when iterating over keys.
    with HideRunTime(duration=FloatTMDelay(0.01)), _url_token_lock:

        # Check if the client has derived new URL token for contact(s).
        # If yes, add the url tokens to pub_key_dict to have up-to-date
        # information about whether the purported URL tokens are valid.
        updates = []
        if profile_token_receiver is None:
            while queues.from_cli_to_srv_url_tokens.qsize() > 0:
                updates.append(queues.from_cli_to_srv_url_tokens.get())
        else:
            while profile_token_receiver.poll():
                updates.append(profile_token_receiver.recv())

        for onion_pub_key, url_token in updates:

            # To keep dictionary compact, delete old key when new
            # one with matching value (onion_pub_key) is received.
            for ut in list(pub_key_dict.keys()):
                if pub_key_dict[ut] == onion_pub_key:
                    del pub_key_dict[ut]

            if url_token is not None:
                pub_key_dict[url_token] = onion_pub_key

        # Here we OR the result of constant time comparison with initial
        # False. ORing is also a constant time operation that returns
        # True if a matching shared secret was found in pub_key_dict.
        valid_url_token = False

        for url_token in pub_key_dict:
            try:
                valid_url_token |= secrets.compare_digest(purp_url_token, url_token)
            except TypeError:
                valid_url_token |= False

        return valid_url_token
