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

import difflib
import os
import sys
import time

from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import ignored
from src.common.statics import RemoteInputLiterals
from src.common.types_custom import BoolUnitTesting, IntStdInFD

if TYPE_CHECKING:
    from src.common.queues import RelayQueue


def process_address_diff_checker(queues       : 'RelayQueue',
                                 stdin_fd     : IntStdInFD,
                                 unit_testing : BoolUnitTesting = BoolUnitTesting(False)
                                 ) -> None:
    """\
    Display diffs between received TFC addresses and addresses
    manually imported to Source Computer."""
    if not unit_testing:  # pragma: no cover
        sys.stdin = os.fdopen(stdin_fd)

    onion_pub_keys_by_profile : dict[OnionPublicKeyProfile, set[OnionPublicKeyContact]] = {}
    user_keys_by_profile      : dict[OnionPublicKeyProfile, OnionPublicKeyProfile]      = {}

    cache_queue = queues.from_crm_to_diff_comp_received_addresses
    purp_queue  = queues.from_rec_to_diff_comp_purported_addresses

    user_key_queue = queues.from_rec_to_diff_comp_public_keys
    while user_key_queue.qsize() == 0:
        time.sleep(0.01)

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            while user_key_queue.qsize() != 0:
                onion_pub_key_user = user_key_queue.get()  # type: OnionPublicKeyProfile
                user_keys_by_profile[onion_pub_key_user] = onion_pub_key_user

            # Cache received contact requests' addresses
            if cache_queue.qsize() != 0:
                profile_pub_key, pub_key = cache_queue.get()
                onion_pub_keys_by_profile.setdefault(profile_pub_key, set()).add(pub_key)
                continue

            if purp_queue.qsize() != 0:
                profile_pub_key, purported_address = purp_queue.get()
                purp_pub_key = OnionPublicKeyContact.from_onion_address(purported_address, DO_NOT_VALIDATE=True)
                onion_pub_keys = onion_pub_keys_by_profile.get(profile_pub_key, set())

                real_pub_key : OnionPublicKeyContact

                # Determine correct address pub key
                for real_pub_key in onion_pub_keys:

                    # Check if addresses are similar enough:
                    ratio = difflib.SequenceMatcher(a=purp_pub_key.public_bytes_raw,
                                                    b=real_pub_key.public_bytes_raw).ratio()
                    if ratio >= RemoteInputLiterals.ACCOUNT_SIMILARITY_MIN_PERCENTAGE / 100.0:
                        break

                else:
                    # We ask user to input the correct public key from terminal backlog.
                    profile_user_key = user_keys_by_profile.get(profile_pub_key)
                    if profile_user_key is None:
                        continue
                    pub_key_from_user = get_address_from_user(queues, onion_pub_keys, profile_user_key)

                    if pub_key_from_user is None:
                        continue

                continue
            time.sleep(0.01)

            if unit_testing:
                break


def get_address_from_user(queues             : 'RelayQueue',
                          addresses          : set[OnionPublicKeyContact],
                          onion_pub_key_user : OnionPublicKeyProfile,
                          ) -> O[OnionPublicKeyContact]:
    """Get address from user."""
    _ = (queues, addresses, onion_pub_key_user)

    return None
