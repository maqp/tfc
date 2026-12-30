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

import unittest

from typing import cast
from unittest import mock

from flask import Response

from src.backend.relay.server.group_member_list import load_group_member_list
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import ProgramID
from src.common.types_custom import StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


class TestLoadGroupMemberList(unittest.TestCase):
    """Test authorization, durable group lookup, and response projection."""

    def setUp(self) -> None:
        """Create typed identities and opaque request dependencies."""
        self.token      = StrURLToken('token')
        self.contact    = nick_to_contact_pub_key('Alice')
        self.profile    = nick_to_profile_pub_key('Work')
        self.buffer_key = BufferKey(nick_to_key('buffer'))
        self.queues     = mock.Mock()
        self.receiver   = mock.Mock()

        self.pub_keys: dict[str, OnionPublicKeyContact] = {self.token: self.contact}

    def test_invalid_token_stops_before_identity_or_database_lookup(self) -> None:
        """Reject unauthenticated requests without reading profile state."""
        guarded_keys = mock.MagicMock()
        with mock.patch('src.backend.relay.server.group_member_list.validate_url_token', return_value=False) as validate, \
             mock.patch('src.backend.relay.server.group_member_list.RelayGroupStructures') as groups:
            response = load_group_member_list(self.token,
                                              'group',
                                              self.queues,
                                              guarded_keys,
                                              self.buffer_key,
                                              self.profile,
                                              self.receiver)

        self.assertEqual(response, ('', 403))
        validate.assert_called_once_with(self.token, self.queues, guarded_keys, self.receiver)
        guarded_keys.__getitem__.assert_not_called()
        groups.assert_not_called()

    def test_nonmember_is_forbidden_without_reading_or_logging_members(self) -> None:
        """Require the authenticated contact to belong to the requested local group."""
        group_cache = mock.Mock()
        group_cache.requester_is_local_group_member.return_value = False
        with mock.patch('src.backend.relay.server.group_member_list.validate_url_token', return_value=True), \
             mock.patch('src.backend.relay.server.group_member_list.RelayGroupStructures', return_value=group_cache) as groups, \
             mock.patch('src.backend.relay.server.group_member_list.queue_relay_gui_log') as gui_log:
            response = load_group_member_list(self.token,
                                              'group',
                                              self.queues,
                                              self.pub_keys,
                                              self.buffer_key,
                                              self.profile)

        self.assertEqual(response, ('', 403))
        groups.assert_called_once_with(self.buffer_key,
                                       ProgramID.RP,
                                       create=False,
                                       profile_pub_key=self.profile)
        group_cache.local_members.assert_not_called()
        gui_log.assert_not_called()

    def test_database_and_validation_failures_are_reported_as_not_found(self) -> None:
        """Hide cache corruption and malformed group identifiers behind HTTP 404."""
        failures = (CheckInputError('bad input'),
                    OSError('disk'),
                    ValueError('value'),
                    ValidationError('invalid'))

        for failure in failures:
            with self.subTest(failure=type(failure).__name__), \
                 mock.patch('src.backend.relay.server.group_member_list.validate_url_token', return_value=True), \
                 mock.patch('src.backend.relay.server.group_member_list.RelayGroupStructures', side_effect=failure), \
                 mock.patch('src.backend.relay.server.group_member_list.queue_relay_gui_log') as gui_log:
                response = load_group_member_list(self.token,
                                                  'group',
                                                  self.queues,
                                                  self.pub_keys,
                                                  self.buffer_key,
                                                  self.profile)

            self.assertEqual(response, ('', 404))
            gui_log.assert_not_called()

    def test_member_receives_ordered_plaintext_list_and_exact_audit_log(self) -> None:
        """Return cache order and record only the short requester and group ID."""
        group_cache = mock.Mock()
        group_cache.requester_is_local_group_member.return_value = True
        group_cache.local_members.return_value = ['bob.example', 'carol.example']
        with mock.patch('src.backend.relay.server.group_member_list.validate_url_token', return_value=True), \
             mock.patch('src.backend.relay.server.group_member_list.RelayGroupStructures', return_value=group_cache), \
             mock.patch('src.backend.relay.server.group_member_list.queue_relay_gui_log') as gui_log:
            response = load_group_member_list(self.token,
                                              'group-id',
                                              self.queues,
                                              self.pub_keys,
                                              self.buffer_key,
                                              self.profile)

        flask_response = cast(Response, response)
        self.assertEqual(flask_response.get_data(as_text=True), 'bob.example\ncarol.example')
        self.assertEqual(flask_response.mimetype, 'text/plain')
        group_cache.requester_is_local_group_member.assert_called_once_with('group-id',
                                                                            self.contact.onion_address)
        group_cache.local_members.assert_called_once_with('group-id')
        gui_log.assert_called_once_with(
            self.queues,
            f'{self.contact.short_address} fetched members for common group group-id')
