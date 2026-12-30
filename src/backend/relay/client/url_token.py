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

from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey
from requests import Session

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.algorithms.x448 import X448
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.exceptions import SoftError
from src.common.statics import CryptoVarLength, Delay, DomainSeparator, KeyLength
from src.common.types_custom import StrURLToken

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.queues import RelayQueue


def load_url_token_public_key(session               : Session,
                              onion_pub_key_contact : 'OnionPublicKeyContact',
                              ) -> O[X448PubKey]:
    """Load the contact's URL-token public key under byte and time limits."""
    try:
        # HTTPS check disabled as Tor Onion Services always use its
        # own end-to-end encryption layer instead of certificates.

        # noinspection HttpUrlsUsage
        response = session.get(f'http://{onion_pub_key_contact.onion_address}.onion/',
                               stream          = True,
                               timeout         = (Delay.RELAY_CLIENT_CONNECT_TIMEOUT.value, 5),
                               allow_redirects = False)

        try:
            # Connection establishment must not consume the response-body budget.
            deadline      = time.monotonic() + 5
            ut_pubkey_hex = b''
            # Single-byte reads let the deadline stop a peer trickling data.
            for chunk in response.iter_content():
                ut_pubkey_hex += chunk
                if time.monotonic() >= deadline or len(ut_pubkey_hex) > 2 * CryptoVarLength.X448_PUBLIC_KEY:
                    return None
        finally:
            response.close()
    except requests.exceptions.RequestException:
        return None

    if time.monotonic() >= deadline or len(ut_pubkey_hex) != 2 * CryptoVarLength.X448_PUBLIC_KEY:
        return None

    try:
        public_bytes = bytes.fromhex(ut_pubkey_hex.decode('ascii'))
    except ValueError:
        return None

    if all(byte == 0 for byte in public_bytes):
        return None

    try:
        return X448PubKey(X448PublicKey.from_public_bytes(public_bytes))
    except ValueError:
        return None


def update_url_token(queues                : 'RelayQueue',
                     url_token_private_key : X448PrivKey,
                     url_token_public_key  : X448PubKey,
                     cached_pub_key        : O[X448PubKey],
                     cached_url_token      : O[StrURLToken],
                     onion_pub_key_contact : 'OnionPublicKeyContact',
                     local_profile_id      : 'OnionPublicKeyProfile',
                     ) -> tuple[StrURLToken, X448PubKey]:
    """Update URL token for contact.

    Bind the shared key to both Onion identities, ordered so both
    peers derive the same token. Copying another contact's public X448 key
    must not disclose that contact's token.
    """
    if cached_pub_key is not None and cached_url_token is not None and url_token_public_key == cached_pub_key:
        return StrURLToken(cached_url_token), url_token_public_key

    try:
        shared_key = X448.shared_key(url_token_private_key.x448_private_key,
                                     url_token_public_key.x448_public_key)
        smaller_key, larger_key = sorted((local_profile_id.public_bytes_raw,
                                          onion_pub_key_contact.public_bytes_raw))
        url_token_hex = blake2b(smaller_key + larger_key,
                                key         = shared_key.raw_bytes,
                                person      = DomainSeparator.RELAY_URL_TOKEN,
                                digest_size = KeyLength.SYMMETRIC_KEY).hex()

        queues.from_cli_to_onion_url_tokens.put((local_profile_id,
                                                 onion_pub_key_contact,
                                                 url_token_hex))

        return StrURLToken(url_token_hex), url_token_public_key

    except (TypeError, ValueError) as error:
        raise SoftError('URL token derivation failed.', output=False) from error
