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

from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest import mock

from src.backend.relay.server.url_token import validate_url_token
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.types_custom import FloatTMDelay, StrURLToken
from tests.factories import nick_to_contact_pub_key


def queues() -> Any:
    """Create the queue surface used by shared-server token updates."""
    return SimpleNamespace(from_cli_to_srv_url_tokens=queue.Queue())


class TokenReceiver:
    """Deterministic profile-scoped token update receiver."""

    def __init__(self, *updates: tuple[Any, O[str]]) -> None:
        self.updates    = list(updates)
        self.poll_count = 0
        self.recv_count = 0

    def poll(self) -> bool:
        """Report whether another update is available."""
        self.poll_count += 1
        return bool(self.updates)

    def recv(self) -> tuple[Any, O[str]]:
        """Return and consume the next update."""
        self.recv_count += 1
        return self.updates.pop(0)


class TestValidateURLToken(unittest.TestCase):
    """Test token updates, profile isolation, and exhaustive constant-time comparison."""

    def setUp(self) -> None:
        """Create two stable contact identities and a shared update queue."""
        self.alice  = nick_to_contact_pub_key('Alice')
        self.bob    = nick_to_contact_pub_key('Bob')
        self.queues = queues()

    def test_empty_catalog_rejects_token_inside_fixed_runtime_boundary(self) -> None:
        """Reject when no token exists while entering and leaving the timing guard."""
        runtime = mock.MagicMock()
        with mock.patch('src.backend.relay.server.url_token.HideRunTime', return_value=runtime) as hide, \
             mock.patch('src.backend.relay.server.url_token.secrets.compare_digest') as compare:
            valid = validate_url_token(StrURLToken('unknown'), self.queues, {})

        self.assertFalse(valid)
        hide.assert_called_once_with(duration=FloatTMDelay(0.01))
        runtime.__enter__.assert_called_once_with()
        runtime.__exit__.assert_called_once()
        compare.assert_not_called()

    def test_shared_queue_rotates_tokens_and_removes_every_old_alias(self) -> None:
        """Compact all aliases for updated contacts before installing replacements."""
        keys = {'alice-old-1' : self.alice,
                'alice-old-2' : self.alice,
                'bob-old'     : self.bob}
        self.queues.from_cli_to_srv_url_tokens.put((self.alice, 'alice-new'))
        self.queues.from_cli_to_srv_url_tokens.put((self.bob, None))

        with mock.patch('src.backend.relay.server.url_token.HideRunTime'):
            valid = validate_url_token(StrURLToken('alice-new'), self.queues, keys)

        self.assertTrue(valid)
        self.assertEqual(keys, {'alice-new': self.alice})
        self.assertTrue(self.queues.from_cli_to_srv_url_tokens.empty())

    def test_multiple_updates_for_same_contact_leave_only_latest_token(self) -> None:
        """Apply one drained batch in order so subsequent rotation replaces the first."""
        keys = {'old': self.alice}
        self.queues.from_cli_to_srv_url_tokens.put((self.alice, 'intermediate'))
        self.queues.from_cli_to_srv_url_tokens.put((self.alice, 'latest'))

        with mock.patch('src.backend.relay.server.url_token.HideRunTime'):
            self.assertTrue(validate_url_token(StrURLToken('latest'), self.queues, keys))

        self.assertEqual(keys, {'latest': self.alice})

    def test_profile_receiver_isolated_from_shared_queue(self) -> None:
        """Consume only the supplied profile channel when one is configured."""
        self.queues.from_cli_to_srv_url_tokens.put((self.bob, 'shared-bob'))
        receiver = TokenReceiver((self.alice, 'profile-alice'))
        keys: dict[str, Any] = {}

        with mock.patch('src.backend.relay.server.url_token.HideRunTime'):
            valid = validate_url_token(StrURLToken('profile-alice'),
                                       self.queues,
                                       keys,
                                       receiver)

        self.assertTrue(valid)
        self.assertEqual(keys, {'profile-alice': self.alice})
        self.assertEqual((receiver.recv_count, receiver.poll_count), (1, 2))
        self.assertEqual(self.queues.from_cli_to_srv_url_tokens.get_nowait(),
                         (self.bob, 'shared-bob'))

    def test_receiver_can_revoke_token_without_replacement(self) -> None:
        """Delete a profile contact's existing token when its client is removed."""
        receiver = TokenReceiver((self.alice, None))
        keys     = {'alice': self.alice, 'bob': self.bob}

        with mock.patch('src.backend.relay.server.url_token.HideRunTime'):
            valid = validate_url_token(StrURLToken('alice'), self.queues, keys, receiver)

        self.assertFalse(valid)
        self.assertEqual(keys, {'bob': self.bob})

    def test_comparison_visits_every_catalog_token_even_after_match(self) -> None:
        """Accumulate all comparisons without an early return on the matching token."""
        keys    = {'first': self.alice, 'match': self.bob, 'last': self.alice}
        results = {'first': False,     'match': True,      'last': False}

        def compare(left: str, right: str) -> bool:
            """Return the configured equality result for each visited token."""
            self.assertEqual(left, 'match')
            return results[right]

        with mock.patch('src.backend.relay.server.url_token.HideRunTime'), \
             mock.patch('src.backend.relay.server.url_token.secrets.compare_digest',
                        side_effect=compare) as compare_digest:
            valid = validate_url_token(StrURLToken('match'), self.queues, keys)

        self.assertTrue(valid)
        self.assertEqual(compare_digest.call_args_list,
                         [mock.call('match', 'first'), mock.call('match', 'match'), mock.call('match', 'last')])

    def test_incompatible_catalog_key_is_ignored_without_skipping_later_tokens(self) -> None:
        """Treat compare-digest type errors as nonmatches and continue scanning."""
        keys = cast(dict[str, OnionPublicKeyContact], cast(object, {b'incompatible': self.alice, 'valid': self.bob}))
        with mock.patch('src.backend.relay.server.url_token.HideRunTime'), \
             mock.patch('src.backend.relay.server.url_token.secrets.compare_digest',
                        side_effect=[TypeError('mixed types'), True]) as compare:
            valid = validate_url_token(StrURLToken('valid'), self.queues, keys)

        self.assertTrue(valid)
        self.assertEqual(compare.call_count, 2)
