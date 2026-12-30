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

from types import SimpleNamespace
from typing import Any, Callable
from unittest import mock

import stem

from src.backend.relay.onion_service_manager import MultiOnionServiceManager, OnionServiceSpec, OnionServiceState
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.exceptions import ValidationError
from src.common.types_custom import IntPortNumberFlask
from tests.factories import nick_to_key


def service_spec(nick: str, port: int) -> OnionServiceSpec:
    """Create a deterministic valid service specification."""
    return OnionServiceSpec(OnionServicePrivateKey(nick_to_key(nick)), IntPortNumberFlask(port))


def controller_for(*service_ids: str) -> mock.Mock:
    """Create a controller that publishes the requested service IDs in order."""
    controller = mock.Mock()
    controller.create_ephemeral_hidden_service.side_effect = [SimpleNamespace(service_id=item)
                                                                for item in service_ids]
    return controller


class TestOnionServiceSpec(unittest.TestCase):
    """Test validated Onion Service configuration."""

    def test_derives_stable_address_and_accepts_port_boundaries(self) -> None:
        """Expose the private key's account and accept both valid port limits."""
        low  = service_spec('low', 1)
        high = service_spec('high', 65535)

        self.assertEqual(low.onion_address, low.private_key.onion_addr)
        self.assertEqual(high.target_port, 65535)

    def test_rejects_non_integer_and_out_of_range_ports(self) -> None:
        """Reject booleans, foreign types, and ports outside the TCP range."""
        key = OnionServicePrivateKey(nick_to_key('Alice'))
        for port, message in ((True,  'must be an integer'),
                              ('80',  'must be an integer'),
                              (0,     'between 1 and 65535'),
                              (65536, 'between 1 and 65535')):
            with self.subTest(port=port), self.assertRaisesRegex(ValidationError, message):
                OnionServiceSpec(key, port)  # type: ignore[arg-type]


class TestMultiOnionServiceManager(unittest.TestCase):
    """Test independent registration, publication, and teardown."""

    def setUp(self) -> None:
        """Create two deterministic services and a passive controller."""
        self.alice = service_spec('Alice', 8080)
        self.bob   = service_spec('Bob', 8081)

        self.controller = mock.Mock()
        self.manager    = MultiOnionServiceManager(self.controller)

    def test_registration_preserves_order_and_rejects_identity_or_port_reuse(self) -> None:
        """Reserve each account and inbound port exactly once."""
        self.manager.register(self.alice)
        self.manager.register(self.bob)

        self.assertEqual(self.manager.statuses(),
                         (self.manager.status(self.alice.onion_address),
                          self.manager.status(self.bob.onion_address)))

        self.assertEqual([status.state for status in self.manager.statuses()],
                         [OnionServiceState.OFFLINE, OnionServiceState.OFFLINE])

        with self.assertRaisesRegex(ValidationError, 'already registered'):
            self.manager.register(self.alice)
        with self.assertRaisesRegex(ValidationError, '8080 is already reserved'):
            self.manager.register(service_spec('Carol', 8080))

    def test_unknown_service_is_rejected_by_public_operations(self) -> None:
        """Fail with a bounded account discriminator for every unknown lookup."""
        address = self.alice.onion_address
        operations: tuple[Callable[[str], Any], ...] = (self.manager.status,
                                                        self.manager.bring_online,
                                                        self.manager.take_offline,
                                                        self.manager.unregister)
        for operation in operations:
            with self.subTest(operation=operation.__name__), \
                 self.assertRaisesRegex(ValidationError, f'Unknown Onion Service U:{address[:5]}'):
                operation(address)

    def test_publication_uses_exact_key_and_reuses_the_online_service(self) -> None:
        """Publish with the configured port/key and avoid duplicate Tor services."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=address)

        first = self.manager.bring_online(address)
        second = self.manager.bring_online(address)

        self.assertEqual(first.state, OnionServiceState.ONLINE)
        self.assertEqual(first.generation, 1)
        self.assertEqual(second, first)
        self.controller.create_ephemeral_hidden_service.assert_called_once_with(
            ports             = {80: self.alice.target_port},
            key_type          = 'ED25519-V3',
            key_content       = self.alice.private_key.stem_compatible_expanded_private_key,
            await_publication = True)

    def test_publication_failure_records_failed_state_without_generation(self) -> None:
        """Expose publication failure without claiming a successful generation."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.side_effect = RuntimeError('Tor failed')

        with self.assertRaisesRegex(RuntimeError, 'Tor failed'):
            self.manager.bring_online(address)

        self.assertEqual(self.manager.status(address).state, OnionServiceState.FAILED)
        self.assertEqual(self.manager.status(address).generation, 0)

    def test_mismatched_service_id_is_removed_and_rejected(self) -> None:
        """Remove a Tor publication that is not bound to the supplied private key."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id='unexpected')

        with self.assertRaisesRegex(ValidationError, 'did not match its private key'):
            self.manager.bring_online(address)

        self.controller.remove_ephemeral_hidden_service.assert_called_once_with('unexpected')
        self.assertEqual(self.manager.status(address).state, OnionServiceState.FAILED)

    def test_offline_transitions_only_advance_generation_when_state_changes(self) -> None:
        """Advance the generation once per state change, even after repeated stops."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=address)

        self.assertEqual(self.manager.take_offline(address).generation, 0)
        self.manager.bring_online(address)
        stopped       = self.manager.take_offline(address)
        stopped_again = self.manager.take_offline(address)

        self.assertEqual((stopped.state, stopped.generation), (OnionServiceState.OFFLINE, 2))
        self.assertEqual(stopped_again.generation, 2)
        self.controller.remove_ephemeral_hidden_service.assert_called_once_with(address)

    def test_failed_removal_retains_service_for_retry_before_republication(self) -> None:
        """Report a failed stop and confirm removal before retrying publication."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=address)
        self.manager.bring_online(address)
        self.controller.remove_ephemeral_hidden_service.side_effect = [stem.ControllerError('remove failed'), None]

        with self.assertRaisesRegex(stem.ControllerError, 'remove failed'):
            self.manager.take_offline(address)

        failed = self.manager.status(address)
        self.assertEqual((failed.state, failed.generation), (OnionServiceState.FAILED, 1))
        self.controller.create_ephemeral_hidden_service.assert_called_once()

        self.controller.reset_mock()
        online = self.manager.bring_online(address)

        self.assertEqual((online.state, online.generation), (OnionServiceState.ONLINE, 3))
        self.controller.remove_ephemeral_hidden_service.assert_called_once_with(address)
        self.controller.create_ephemeral_hidden_service.assert_called_once()
        self.assertEqual([call[0] for call in self.controller.mock_calls],
                         ['remove_ephemeral_hidden_service', 'create_ephemeral_hidden_service'])

    def test_unregister_returns_final_status_then_forgets_service(self) -> None:
        """Take an active service offline before releasing its account and port."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=address)
        self.manager.bring_online(address)

        final_status = self.manager.unregister(address)

        self.assertEqual((final_status.state, final_status.generation), (OnionServiceState.OFFLINE, 2))
        with self.assertRaises(ValidationError):
            self.manager.status(address)
        self.assertEqual(self.manager.register(self.alice), address)

    def test_prepare_reconnect_advances_only_desired_services(self) -> None:
        """Mark active profiles reconnecting before a shared-controller outage is emitted."""
        alice_address = self.manager.register(self.alice)
        bob_address   = self.manager.register(self.bob)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=alice_address)
        self.manager.bring_online(alice_address)

        statuses = self.manager.prepare_reconnect()

        self.assertEqual([(item.onion_address, item.state, item.generation) for item in statuses],
                         [(alice_address, OnionServiceState.RECONNECTING, 2)])
        self.assertEqual(self.manager.status(bob_address).state, OnionServiceState.OFFLINE)

    def test_reconnect_replaces_controller_and_republishes_desired_services_in_order(self) -> None:
        """Remove stale publications and restore only profiles requested online."""
        alice_address = self.manager.register(self.alice)
        bob_address   = self.manager.register(self.bob)

        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=alice_address)
        self.manager.bring_online(alice_address)

        fresh    = controller_for(alice_address)
        statuses = self.manager.reconnect(fresh)

        self.controller.remove_ephemeral_hidden_service.assert_called_once_with(alice_address)
        self.assertEqual([(item.onion_address, item.state, item.generation) for item in statuses],
                         [(alice_address, OnionServiceState.ONLINE, 2)])
        self.assertEqual(self.manager.status(bob_address).state, OnionServiceState.OFFLINE)
        fresh.create_ephemeral_hidden_service.assert_called_once()

    def test_reconnect_failure_rolls_back_services_published_in_that_attempt(self) -> None:
        """Remove partial new-controller publications and leave desired profiles reconnecting."""
        alice_address = self.manager.register(self.alice)
        bob_address   = self.manager.register(self.bob)

        self.controller.create_ephemeral_hidden_service.side_effect = [SimpleNamespace(service_id=alice_address),
                                                                       SimpleNamespace(service_id=bob_address)]
        self.manager.bring_online(alice_address)
        self.manager.bring_online(bob_address)

        fresh = mock.Mock()
        fresh.create_ephemeral_hidden_service.side_effect = [SimpleNamespace(service_id=alice_address),
                                                             RuntimeError('publish failed')]

        with self.assertRaisesRegex(RuntimeError, 'publish failed'):
            self.manager.reconnect(fresh)

        fresh.remove_ephemeral_hidden_service.assert_called_once_with(alice_address)
        self.assertEqual(self.manager.status(alice_address).state, OnionServiceState.RECONNECTING)
        self.assertEqual(self.manager.status(bob_address).state,   OnionServiceState.FAILED)

    def test_reconnect_without_desired_services_still_replaces_controller(self) -> None:
        """Accept a fresh controller when no profile currently requests publication."""
        self.manager.register(self.alice)
        fresh = mock.Mock()

        self.assertEqual(self.manager.reconnect(fresh), ())
        fresh.create_ephemeral_hidden_service.assert_not_called()

    def test_shutdown_removes_active_services_but_preserves_registrations(self) -> None:
        """Clear every publication and desired flag while keeping stable service specs."""
        alice_address = self.manager.register(self.alice)
        bob_address   = self.manager.register(self.bob)

        self.controller.create_ephemeral_hidden_service.side_effect = [SimpleNamespace(service_id=alice_address),
                                                                       SimpleNamespace(service_id=bob_address)]

        self.manager.bring_online(alice_address)
        self.manager.bring_online(bob_address)

        self.manager.shutdown()

        self.assertEqual([status.state for status in self.manager.statuses()],
                         [OnionServiceState.OFFLINE, OnionServiceState.OFFLINE])
        self.assertEqual(self.controller.remove_ephemeral_hidden_service.call_args_list,
                         [mock.call(alice_address), mock.call(bob_address)])
        self.assertEqual(self.manager.prepare_reconnect(), ())

    def test_closed_control_socket_during_removal_is_tolerated(self) -> None:
        """Mark the service offline when the Tor control socket has already closed."""
        address = self.manager.register(self.alice)
        self.controller.create_ephemeral_hidden_service.return_value = SimpleNamespace(service_id=address)
        self.manager.bring_online(address)
        self.controller.remove_ephemeral_hidden_service.side_effect = stem.SocketClosed()

        status = self.manager.take_offline(address)
        self.assertEqual(status.state, OnionServiceState.OFFLINE)
