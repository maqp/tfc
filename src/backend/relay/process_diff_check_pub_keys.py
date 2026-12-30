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

from typing import TYPE_CHECKING

from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import ignored
from src.common.types_custom import BoolLocalTest, BoolUnitTesting

if TYPE_CHECKING:
    from src.common.queues import RelayQueue


def process_pub_key_diff_checker(queues     : 'RelayQueue',
                                 local_test : BoolLocalTest,
                                 unit_test  : BoolUnitTesting = BoolUnitTesting(False)
                                 ) -> None:
    """\
    Display diffs between received X448 public keys and
    public keys manually imported to Source Computer.
    """
    _ = local_test

    queue_purp_public_keys = queues.from_rec_to_diff_comp_user_input_x448_public_keys
    queue_real_public_keys = queues.from_cli_to_diff_comp_received_x448_public_keys

    pub_key_dictionary : dict[tuple[OnionPublicKeyProfile, OnionPublicKeyContact], X448PubKey] = {}

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            if queue_real_public_keys.qsize() != 0:
                address, pub_key, profile_pub_key = queue_real_public_keys.get()

                identity                     = _public_key_identity(address, profile_pub_key)
                pub_key_dictionary[identity] = pub_key
                continue

            if queue_purp_public_keys.qsize() != 0:
                address, _purp_pub_key, profile_pub_key = queue_purp_public_keys.get()
                identity = _public_key_identity(address, profile_pub_key)

                if identity in pub_key_dictionary:
                    pub_key_dictionary.pop(identity, None)

            time.sleep(0.01)

            if unit_test:
                break


def _public_key_identity(pub_key_contact : 'OnionPublicKeyContact',
                         pub_key_profile : OnionPublicKeyProfile,
                         ) -> tuple[OnionPublicKeyProfile, OnionPublicKeyContact]:
    """Identify a contact's public-key cache entry within its owning profile."""
    return pub_key_profile, pub_key_contact
