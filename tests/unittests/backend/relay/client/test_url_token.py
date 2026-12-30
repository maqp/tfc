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

import queue
import unittest

from unittest import mock
from unittest.mock import MagicMock

import requests

from src.backend.relay.client.url_token import load_url_token_public_key, update_url_token
from src.common.crypto.algorithms.x448 import X448
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.exceptions import SoftError
from src.common.queues import RelayQueue
from src.common.statics import CryptoVarLength, Delay
from src.common.types_custom import StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

PUBLIC_BYTES = b'\x01' * CryptoVarLength.X448_PUBLIC_KEY
URL_TOKEN    = StrURLToken('bfc1c947d111b1727846227c02b45c7ebdf3944305639ff8e2854e920f3828db')


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestLoadURLTokenPublicKey(unittest.TestCase):
    """Test URL-token public-key retrieval and validation."""

    def setUp(self) -> None:
        """Create a deterministic contact and mocked HTTP session."""
        self.contact = nick_to_contact_pub_key('Alice')
        self.session = MagicMock()

    def test_loads_valid_public_key_and_closes_response(self) -> None:
        """Return a typed nonzero X448 key from the contact root endpoint."""
        response = MagicMock(text=PUBLIC_BYTES.hex())
        response.iter_content.return_value = [PUBLIC_BYTES.hex().encode('ascii')]
        self.session.get.return_value = response

        result = load_url_token_public_key(self.session, self.contact)

        # noinspection HttpUrlsUsage
        self.session.get.assert_called_once_with(f'http://{self.contact.onion_address}.onion/',
                                                stream=True, timeout=(Delay.RELAY_CLIENT_CONNECT_TIMEOUT.value, 5),
                                                allow_redirects=False)
        self.assertIsInstance(result, X448PubKey)
        self.assertEqual(result.x448_public_key.public_bytes_raw(), PUBLIC_BYTES)
        response.close.assert_called_once_with()

    def test_request_failure_returns_none(self) -> None:
        """Treat an unavailable contact as a normal failed polling attempt."""
        self.session.get.side_effect = requests.exceptions.ConnectionError

        self.assertIsNone(load_url_token_public_key(self.session, self.contact))

    def test_rejects_wrong_length_nonhex_and_all_zero_keys(self) -> None:
        """Reject malformed public-key text before cryptographic construction."""
        values = ('00',
                  'g' * (2 * CryptoVarLength.X448_PUBLIC_KEY),
                  bytes(CryptoVarLength.X448_PUBLIC_KEY).hex())
        for value in values:
            with self.subTest(value=value[:8]):
                response = MagicMock(text=value)
                response.iter_content.return_value = [value.encode('ascii')]
                session  = MagicMock()
                session.get.return_value = response

                self.assertIsNone(load_url_token_public_key(session, self.contact))
                response.close.assert_called_once_with()

    def test_rejects_oversized_or_slow_stream_and_closes_response(self) -> None:
        """Stop reading when the byte cap or the five-second deadline is reached."""
        for chunks, times in (([PUBLIC_BYTES.hex().encode('ascii') + b'0'], [0, 1]),
                              ([b'0'], [0, 5])):
            with self.subTest(chunks=chunks, times=times):
                response = MagicMock()
                response.iter_content.return_value = chunks
                self.session.get.return_value = response
                with mock.patch('src.backend.relay.client.url_token.time.monotonic', side_effect=times):
                    self.assertIsNone(load_url_token_public_key(self.session, self.contact))
                response.close.assert_called_once_with()

    def test_rejects_public_key_constructor_failure(self) -> None:
        """Map a cryptography key-construction failure to an unavailable token key."""
        response = MagicMock(text=PUBLIC_BYTES.hex())
        response.iter_content.return_value = [PUBLIC_BYTES.hex().encode('ascii')]
        self.session.get.return_value = response

        with mock.patch('src.backend.relay.client.url_token.X448PublicKey.from_public_bytes', side_effect=ValueError):
            self.assertIsNone(load_url_token_public_key(self.session, self.contact))

        response.close.assert_called_once_with()


class TestUpdateURLToken(unittest.TestCase):
    """Test URL-token reuse, derivation, and profile-specific publication."""

    def setUp(self) -> None:
        """Create typed X448 keys, identities, and synchronous Relay queues."""
        self.queues      = relay_queues()
        self.private_key = X448PrivKey(X448.generate_private_key())
        self.public_key  = X448PubKey(X448.generate_private_key().public_key())
        self.contact     = nick_to_contact_pub_key('Alice')
        self.profile     = nick_to_profile_pub_key('Work')

    def test_reuses_cached_token_when_public_key_is_unchanged(self) -> None:
        """Avoid deriving or republishing an unchanged contact route."""
        cached_token = StrURLToken('cached-token')

        with mock.patch('src.backend.relay.client.url_token.X448.shared_key') as shared_key:
            result = update_url_token(self.queues,
                                      self.private_key,
                                      self.public_key,
                                      self.public_key,
                                      cached_token,
                                      self.contact,
                                      self.profile)

        self.assertEqual(result, (cached_token, self.public_key))
        shared_key.assert_not_called()
        self.assertTrue(self.queues.from_cli_to_srv_url_tokens.empty())
        self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())

    def test_missing_cached_token_forces_fresh_derivation(self) -> None:
        """Derive again when only the matching public key was cached."""
        shared = MagicMock()
        shared.raw_bytes = b'\x01' * 32

        with mock.patch('src.backend.relay.client.url_token.X448.shared_key', return_value=shared) as shared_key:
            result = update_url_token(self.queues,
                                      self.private_key,
                                      self.public_key,
                                      self.public_key,
                                      None,
                                      self.contact,
                                      self.profile)

        shared_key.assert_called_once()
        private_arg, public_arg = shared_key.call_args.args

        self.assertEqual(private_arg.private_bytes_raw(), self.private_key.x448_private_key.private_bytes_raw())
        self.assertEqual(public_arg.public_bytes_raw(),   self.public_key.x448_public_key.public_bytes_raw())
        self.assertEqual(result, (URL_TOKEN, self.public_key))
        self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(),
                         (self.profile, self.contact, URL_TOKEN))
        self.assertTrue(self.queues.from_cli_to_srv_url_tokens.empty())

    def test_changed_key_publishes_profile_scoped_token(self) -> None:
        """Publish a changed route only to the matching local Onion Service."""
        cached_key = X448PubKey(X448.generate_private_key().public_key())
        shared     = MagicMock()
        shared.raw_bytes = b'\x01' * 32

        with mock.patch('src.backend.relay.client.url_token.X448.shared_key', return_value=shared):
            result = update_url_token(self.queues,
                                      self.private_key,
                                      self.public_key,
                                      cached_key,
                                      StrURLToken('old-token'),
                                      self.contact,
                                      self.profile)

        self.assertEqual(result, (URL_TOKEN, self.public_key))
        self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(),
                         (self.profile, self.contact, URL_TOKEN))
        self.assertTrue(self.queues.from_cli_to_srv_url_tokens.empty())

    def test_derivation_failures_raise_soft_error_without_publishing(self) -> None:
        """Prevent route publication when shared-key derivation is invalid."""
        for error in (TypeError('invalid key'), ValueError('invalid key')):
            with self.subTest(error=type(error)):
                with mock.patch('src.backend.relay.client.url_token.X448.shared_key', side_effect=error):
                    with self.assertRaises(SoftError) as raised:
                        update_url_token(self.queues,
                                         self.private_key,
                                         self.public_key,
                                         None,
                                         None,
                                         self.contact,
                                         self.profile)

                self.assertEqual(raised.exception.message, 'URL token derivation failed.')
                self.assertFalse(raised.exception.output)

                self.assertTrue(self.queues.from_cli_to_srv_url_tokens.empty())
                self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
