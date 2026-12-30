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

from datetime import datetime
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest import mock

from src.backend.relay.entities import RelayMigrationRequest

# noinspection PyProtectedMember
from src.backend.relay.process_server_proxy import (
    _buffer_key_for_datagram,
    handle_outgoing_contact_card_datagram,
    handle_outgoing_group_mgmt_datagram,
    handle_outgoing_mc_file_datagram,
    handle_outgoing_message_datagram,
    handle_outgoing_public_key_datagram,
    process_server_proxy,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import SoftError
from src.common.queues import RelayQueue
from src.common.types_custom import BoolUnitTesting
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from tests.factories import nick_to_contact_pub_key


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def profile(seed: int) -> OnionPublicKeyProfile:
    """Derive a stable local profile public key."""
    return OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(bytes([seed]) * 32))


def datagram(name          : str,
             contact       : OnionPublicKeyContact,
             local_profile : O[OnionPublicKeyProfile],
             ) -> Any:
    """Create the projection needed by proxy scheduling tests."""
    return SimpleNamespace(name            = name,
                           pub_key_contact = contact,
                           profile_pub_key = local_profile)


class TestBufferKeySelection(unittest.TestCase):
    """Test strict profile ownership of encrypted server buffers."""

    def test_selects_profile_key_and_rejects_unscoped_datagram(self) -> None:
        """Use the owning profile key and reject datagrams without an owner."""
        work        = profile(0x21)
        profile_key = BufferKey(b'\x32' * 32)
        alice       = nick_to_contact_pub_key('Alice')

        selected = _buffer_key_for_datagram(datagram('profiled', alice, work), {work: profile_key})

        self.assertIs(selected, profile_key)
        with self.assertRaisesRegex(ValueError, 'has no profile'):
            _buffer_key_for_datagram(datagram('unscoped', alice, None), {work: profile_key})

    def test_rejects_unknown_profile_without_falling_back(self) -> None:
        """Prevent a profiled datagram from entering the shared buffer."""
        unknown = profile(0x41)
        item    = datagram('unknown', nick_to_contact_pub_key('Alice'), unknown)

        with self.assertRaisesRegex(ValueError,
                                    'Outgoing Relay datagram referenced an unknown profile'):
            _buffer_key_for_datagram(item, {})


class TestServerProxy(unittest.TestCase):
    """Test proxy priority, key refresh, and loop behavior."""

    def setUp(self) -> None:
        """Create deterministic queues and distinct profile encryption keys."""
        self.queues      = relay_queues()
        self.work        = profile(0x61)
        self.cypherpunks = profile(0x62)
        self.work_key    = BufferKey(b'\x72' * 32)
        self.cypher_key  = BufferKey(b'\x73' * 32)
        self.alice       = nick_to_contact_pub_key('Alice')

    def test_routes_all_families_in_priority_order_with_latest_profile_keys(self) -> None:
        """Drain every family by priority and use the newest profile-key snapshot."""
        old_work_key = BufferKey(b'\x74' * 32)
        self.queues.from_onion_to_sxy_profile_buffer_keys.put({self.work: old_work_key})
        self.queues.from_onion_to_sxy_profile_buffer_keys.put(
            {self.work: self.work_key, self.cypherpunks: self.cypher_key})

        queue_items = (
            (self.queues.from_txp_to_sxy_outgoing_x448_public_keys,  datagram('public-key',   self.alice, self.work)),
            (self.queues.from_txp_to_srv_datagram_group_mgmt_invite, datagram('invite',       self.alice, self.cypherpunks)),
            (self.queues.from_txp_to_srv_datagram_group_mgmt_join,   datagram('join',         self.alice, self.work)),
            (self.queues.from_txp_to_srv_datagram_group_mgmt_add,    datagram('add',          self.alice, self.work)),
            (self.queues.from_txp_to_srv_datagram_group_mgmt_rem,    datagram('remove',       self.alice, self.cypherpunks)),
            (self.queues.from_txp_to_srv_datagram_group_mgmt_exit,   datagram('exit',         self.alice, self.work)),
            (self.queues.from_txp_to_srv_datagram_contact_cards,     datagram('contact-card', self.alice, self.cypherpunks)),
            (self.queues.from_txp_to_sxy_datagram_messages,          datagram('message',      self.alice, self.work)),
            (self.queues.from_txp_to_sxy_datagram_file_mcast,        datagram('file',         self.alice, self.cypherpunks)),
        )
        for target_queue, queued_datagram in reversed(queue_items):
            target_queue.put(queued_datagram)

        routed: list[tuple[str, BufferKey]] = []

        def capture(buffer_key: BufferKey, routed_datagram: Any, _queues: RelayQueue) -> None:
            """Record the selected key and routed datagram."""
            routed.append((routed_datagram.name, buffer_key))

        with mock.patch('src.backend.relay.process_server_proxy.handle_outgoing_public_key_datagram',   side_effect=capture), \
             mock.patch('src.backend.relay.process_server_proxy.handle_outgoing_group_mgmt_datagram',   side_effect=capture), \
             mock.patch('src.backend.relay.process_server_proxy.handle_outgoing_contact_card_datagram', side_effect=capture), \
             mock.patch('src.backend.relay.process_server_proxy.handle_outgoing_message_datagram',      side_effect=capture), \
             mock.patch('src.backend.relay.process_server_proxy.handle_outgoing_mc_file_datagram',      side_effect=capture), \
             mock.patch('src.backend.relay.process_server_proxy.time.sleep') as sleep:
            process_server_proxy(self.queues, BoolUnitTesting(True))

        self.assertEqual([name for name, _key in routed],
                         ['public-key', 'invite', 'join', 'add', 'remove', 'exit',
                          'contact-card', 'message', 'file'])
        self.assertEqual([key for _name, key in routed],
                         [self.work_key, self.cypher_key, self.work_key, self.work_key,
                          self.cypher_key, self.work_key, self.cypher_key, self.work_key,
                          self.cypher_key])
        sleep.assert_called_once_with(0.01)
        self.assertTrue(all(target.empty() for target, _item in queue_items))

    def test_unknown_profile_stops_before_write(self) -> None:
        """Reject an unknown profile before invoking a storage handler."""
        self.queues.from_onion_to_sxy_profile_buffer_keys.put({self.work: self.work_key})
        item = datagram('message', self.alice, profile(0x63))
        self.queues.from_txp_to_sxy_datagram_messages.put(item)

        with mock.patch('src.backend.relay.process_server_proxy.handle_outgoing_message_datagram') as handle:
            with self.assertRaisesRegex(ValueError, 'unknown profile'):
                process_server_proxy(self.queues, BoolUnitTesting(True))
        handle.assert_not_called()

    def test_interrupt_is_retried_and_production_mode_keeps_polling(self) -> None:
        """Ignore terminal interrupts and reserve idle exit for unit-test mode."""
        with mock.patch('src.backend.relay.process_server_proxy.time.sleep',
                        side_effect=(KeyboardInterrupt, None)) as sleep:
            process_server_proxy(self.queues, BoolUnitTesting(True))
        self.assertEqual(sleep.call_count, 2)

        for keys_ready in (False, True):
            queues = relay_queues()
            if keys_ready:
                queues.from_onion_to_sxy_profile_buffer_keys.put({})
            with self.subTest(keys_ready=keys_ready), \
                 mock.patch('src.backend.relay.process_server_proxy.time.sleep',
                            side_effect=(None, RuntimeError('stop'))):
                with self.assertRaisesRegex(RuntimeError, 'stop'):
                    process_server_proxy(queues, BoolUnitTesting(False))

    def test_migrations_use_owner_keys_and_precede_messages(self) -> None:
        """Buffer migrations in request-response order using their source profile keys."""
        destination = profile(0x63)
        record      = MigrationRequestRecord(self.work, destination, (self.alice,))

        request  = DatagramMigrationRequest(record, self.alice)
        response = DatagramMigrationResponse(self.cypherpunks, self.alice, nick_to_contact_pub_key('New Alice'),
                                              self.alice)
        message  = datagram('message', self.alice, self.work)
        self.queues.from_onion_to_sxy_profile_buffer_keys.put({self.work: self.work_key,
                                                              self.cypherpunks: self.cypher_key})
        self.queues.from_txp_to_sxy_datagram_messages.put(message)
        self.queues.from_txp_to_srv_datagram_migration_responses.put(response)
        self.queues.from_txp_to_srv_datagram_migration_requests.put(request)

        with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file') as write, \
             mock.patch('src.backend.relay.process_server_proxy.time.sleep'):
            process_server_proxy(self.queues, BoolUnitTesting(True))

        self.assertEqual(write.call_args_list,
                         [mock.call(request, self.alice, self.work_key, self.queues),
                          mock.call(response, self.alice, self.cypher_key, self.queues),
                          mock.call(message, self.alice, self.work_key, self.queues)])
        self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_requests.empty())
        self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_responses.empty())
        self.assertIs(self.queues.from_sxy_to_rxp_datagram_messages.get_nowait(), message)
        self.assertTrue(self.queues.from_sxy_to_rxp_datagram_messages.empty())

    def test_unknown_migration_profile_cannot_use_another_profiles_buffer_key(self) -> None:
        """Reject request and response routes before writing to a different profile's cache."""
        unknown = profile(0x63)
        record  = MigrationRequestRecord(unknown, self.work, (self.alice,))

        request  = DatagramMigrationRequest(record, self.alice)
        response = DatagramMigrationResponse(unknown, self.alice, nick_to_contact_pub_key('New Alice'), self.alice)

        for item in (request, response):
            with self.subTest(item=type(item).__name__):
                self.queues.from_onion_to_sxy_profile_buffer_keys.put({self.work: self.work_key})
                if isinstance(item, DatagramMigrationRequest):
                    self.queues.from_txp_to_srv_datagram_migration_requests.put(item)
                else:
                    self.queues.from_txp_to_srv_datagram_migration_responses.put(item)
                with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file') as write:
                    with self.assertRaisesRegex(ValueError, 'unknown profile'):
                        process_server_proxy(self.queues, BoolUnitTesting(True))
                write.assert_not_called()
                self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_requests.empty())
                self.assertTrue(self.queues.from_txp_to_srv_datagram_migration_responses.empty())

    def test_only_stored_destination_copy_with_code_acknowledges_migration_response(self) -> None:
        """Queue a local acknowledgement only for the successfully stored, coded destination copy."""
        destination = nick_to_contact_pub_key('New Alice')
        timestamp   = datetime(2026, 9, 20, 12)
        code        = ConfirmationCode.from_hex('ab')
        cases       = ((self.alice, code), (destination, None), (destination, code))

        for recipient, confirmation_code in cases:
            self.queues.from_txp_to_srv_datagram_migration_responses.put(
                DatagramMigrationResponse(self.work, self.alice, destination, recipient, timestamp, confirmation_code))
        self.queues.from_onion_to_sxy_profile_buffer_keys.put({self.work: self.work_key})

        def write_response(*_args: object) -> None:
            """Check the GUI queue while the response is still being stored."""
            self.assertTrue(self.queues.relay_gui_migration_requests.empty())

        with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file',
                        side_effect=write_response) as write, \
             mock.patch('src.backend.relay.process_server_proxy.time.sleep'):
            process_server_proxy(self.queues, BoolUnitTesting(True))

        self.assertEqual([(call.args[1], call.args[0].confirmation_code) for call in write.call_args_list], list(cases))
        self.assertEqual(self.queues.relay_gui_migration_requests.get_nowait(),
                         RelayMigrationRequest(timestamp, self.alice.onion_address, destination.onion_address,
                                               self.work.onion_address, code))
        self.assertTrue(self.queues.relay_gui_migration_requests.empty())

    def test_migration_response_storage_failure_withholds_confirmation_and_logs_error(self) -> None:
        """Leave the confirmation hidden after either kind of recoverable write failure."""
        destination = nick_to_contact_pub_key('New Alice')
        response    = DatagramMigrationResponse(self.work, self.alice, destination, destination,
                                                confirmation_code=ConfirmationCode.from_hex('ab'))

        for error in (OSError('disk write'), SoftError('buffer write')):
            with self.subTest(error=type(error).__name__):
                self.queues.from_onion_to_sxy_profile_buffer_keys.put({self.work: self.work_key})
                self.queues.from_txp_to_srv_datagram_migration_responses.put(response)
                with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file',
                                side_effect=error) as write, \
                     mock.patch('src.backend.relay.process_server_proxy.time.sleep'):
                    process_server_proxy(self.queues, BoolUnitTesting(True))

                write.assert_called_once_with(response, destination, self.work_key, self.queues)
                self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                                 'Could not save outgoing migration response.')
                self.assertTrue(self.queues.relay_gui_migration_requests.empty())


class TestOutgoingHandlers(unittest.TestCase):
    """Test exact storage destinations and Receiver forwarding."""

    def setUp(self) -> None:
        """Create shared handler dependencies."""
        self.queues     = relay_queues()
        self.buffer_key = BufferKey(b'\x81' * 32)
        self.alice      = nick_to_contact_pub_key('Alice')

    def test_single_recipient_handlers_write_for_the_contact(self) -> None:
        """Store public keys, group messages, and cards for their contact."""
        handlers = (handle_outgoing_public_key_datagram,
                    handle_outgoing_group_mgmt_datagram,
                    handle_outgoing_contact_card_datagram)
        for handler in handlers:
            with self.subTest(handler=handler.__name__), \
                 mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file') as write:
                item = datagram(handler.__name__, self.alice, None)
                handler(self.buffer_key, item, self.queues)
                write.assert_called_once_with(item, self.alice, self.buffer_key, self.queues)

    def test_message_is_stored_then_forwarded_unchanged_to_receiver(self) -> None:
        """Write the server copy and preserve the same datagram for Receiver."""
        item = datagram('message', self.alice, None)
        with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file') as write:
            handle_outgoing_message_datagram(self.buffer_key, item, self.queues)

        write.assert_called_once_with(item, self.alice, self.buffer_key, self.queues)
        self.assertIs(self.queues.from_sxy_to_rxp_datagram_messages.get_nowait(), item)
        self.assertTrue(self.queues.from_sxy_to_rxp_datagram_messages.empty())

    def test_message_storage_failure_prevents_receiver_forwarding(self) -> None:
        """Do not deliver a local copy when durable server buffering fails."""
        item = datagram('message', self.alice, None)
        with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file',
                        side_effect=OSError('disk error')):
            with self.assertRaisesRegex(OSError, 'disk error'):
                handle_outgoing_message_datagram(self.buffer_key, item, self.queues)

        self.assertTrue(self.queues.from_sxy_to_rxp_datagram_messages.empty())

    def test_multicast_file_is_stored_once_for_each_recipient(self) -> None:
        """Write one encrypted buffer entry per intended file recipient."""
        bob  = nick_to_contact_pub_key('Bob')
        item = SimpleNamespace(recipient_pub_keys=(self.alice, bob))
        with mock.patch('src.backend.relay.process_server_proxy.write_to_server_buffer_file') as write:
            handle_outgoing_mc_file_datagram(self.buffer_key, cast(DatagramFileMulticast, cast(object, item)), self.queues)

        self.assertEqual(write.call_args_list,
                         [mock.call(item, self.alice, self.buffer_key, self.queues),
                          mock.call(item, bob, self.buffer_key, self.queues)])


if __name__ == '__main__':
    unittest.main()
