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

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest import mock

import stem

from stem.control import Controller

from src.backend.relay.entities import RelayCircuitHop, RelayOnionCircuit
# noinspection PyProtectedMember
from src.backend.relay.onion_service_circuits import (
    _built_circuits,
    _circuit_priority,
    _contact_circuit_priority,
    _created_timestamp,
    _display_circuit,
    _created_at_utc,
    _onion_address_from_hostname,
    _numeric_circuit_id,
    _raw_circuit_rank,
    _relay_hop,
    collect_contact_circuits,
    collect_onion_service_circuits,
    replace_socks_auth_identity,
)


PROFILE = 'a' * 56
CONTACT = 'c' * 56
OTHER_PROFILE = 'b' * 56
OTHER_CONTACT = 'd' * 56
UTC_CREATED = datetime(2026, 1, 1, tzinfo=timezone.utc)
UNSET = object()


def circuit(circuit_id: str,
            purpose: str,
            hs_state: O[str]                     = None,
            *,
            address: O[str]                      = None,
            created: object                      = UNSET,
            status: str                          = stem.CircStatus.BUILT,
            socks_username: str                  = '',
            path: tuple[tuple[str, O[str]], ...] = (('fingerprint1', 'Node1'),),
            ) -> Any:
    """Create the exact Stem circuit surface consumed by the module."""
    return SimpleNamespace(id=circuit_id,
                           status=status,
                           purpose=purpose,
                           hs_state='' if hs_state is None else hs_state,
                           rend_query=PROFILE if address is None else address,
                           created=UTC_CREATED if created is UNSET else created,
                           path=path,
                           socks_username=socks_username)


class FakeController:
    """Provide deterministic Controller operations without a control socket.

    Cast through object at typed call sites to mark this deliberate test-double
    substitution while retaining lookup records on the concrete fake.
    """

    def __init__(self, circuits: list[Any]) -> None:
        self.circuits = circuits
        self.network_status_calls: list[str] = []
        self.info_calls: list[str] = []

    def get_circuits(self) -> list[Any]:
        """Return the configured circuit snapshot."""
        return self.circuits

    def get_network_status(self, fingerprint: str, _default: Any = None) -> Any:
        """Return stable relay metadata."""
        self.network_status_calls.append(fingerprint)
        return SimpleNamespace(nickname=f'Relay-{fingerprint}', address='192.0.2.1')

    def get_info(self, key: str, _default: str = '') -> str:
        """Return a stable two-letter country code."""
        self.info_calls.append(key)
        return 'FI'


class TestOnionServiceCircuitCollection(unittest.TestCase):
    """Test service-circuit filtering, ranking, projection, and output order."""

    def test_empty_address_catalog_avoids_controller_access(self) -> None:
        """Return immediately when no local Onion Service is known."""
        controller = mock.Mock()
        self.assertEqual(collect_onion_service_circuits(controller, ()), ())
        controller.get_circuits.assert_not_called()

    def test_selects_best_supported_route_per_onion_address_in_input_order(self) -> None:
        """Prefer joined rendezvous, then established intro, while filtering unrelated circuits."""
        second = OTHER_PROFILE
        controller = FakeController([
            circuit('1', stem.CircPurpose.GENERAL),
            circuit('2', stem.CircPurpose.HS_SERVICE_REND,
                    stem.HiddenServiceState.HSSR_JOINED, address='x' * 56),
            circuit('3', stem.CircPurpose.HS_SERVICE_REND,
                    stem.HiddenServiceState.HSSR_JOINED, path=()),
            circuit('20', stem.CircPurpose.HS_SERVICE_INTRO,
                    stem.HiddenServiceState.HSSI_ESTABLISHED,
                    address=PROFILE.upper() + '.onion', created=UTC_CREATED + timedelta(seconds=20)),
            circuit('4', stem.CircPurpose.HS_SERVICE_REND,
                    stem.HiddenServiceState.HSSR_JOINED,
                    address=PROFILE, created=UTC_CREATED + timedelta(seconds=4),
                    path=(('fingerprint1', 'Node1'), ('fingerprint2', None))),
            circuit('5', stem.CircPurpose.HS_SERVICE_REND,
                    '', address=PROFILE, created=UTC_CREATED + timedelta(seconds=50)),
            circuit('8', stem.CircPurpose.HS_SERVICE_INTRO,
                    stem.HiddenServiceState.HSSI_ESTABLISHED, address=second),
            circuit('7', stem.CircPurpose.HS_SERVICE_INTRO,
                    '', address=second, created=UTC_CREATED + timedelta(seconds=30)),
        ])

        result = collect_onion_service_circuits(cast(Controller, cast(object, controller)),
                                                (second.upper() + '.onion', PROFILE.upper()))

        self.assertEqual([item.onion_address for item in result], [second, PROFILE])
        self.assertEqual([item.circuit_id for item in result], ['8', '4'])
        self.assertEqual(result[1].purpose, stem.CircPurpose.HS_SERVICE_REND)
        self.assertEqual(result[1].created_at, UTC_CREATED + timedelta(seconds=4))
        self.assertEqual(result[1].hops[0],
                         RelayCircuitHop('fingerprint1', 'Node1', '192.0.2.1', 'fi'))
        self.assertEqual(result[1].hops[1].nickname, 'Relay-fingerprint2')

    def test_numeric_id_breaks_equal_priority_and_time_ties(self) -> None:
        """Choose the larger ordinary Tor circuit ID when other rank fields match."""
        controller = FakeController([
            circuit('9', stem.CircPurpose.HS_SERVICE_REND, stem.HiddenServiceState.HSSR_JOINED),
            circuit('10', stem.CircPurpose.HS_SERVICE_REND, stem.HiddenServiceState.HSSR_JOINED),
        ])
        result = collect_onion_service_circuits(cast(Controller, cast(object, controller)), (PROFILE,))
        self.assertEqual(result[0].circuit_id, '10')

    def test_shared_relay_cache_avoids_repeated_descriptor_queries(self) -> None:
        """Reuse immutable hop projections across polling snapshots."""
        path: tuple[tuple[str, O[str]], ...] = (('fingerprint1', 'Node1'), ('fingerprint2', 'Node2'))

        controller = FakeController([
            circuit('3', stem.CircPurpose.HS_SERVICE_INTRO,
                    stem.HiddenServiceState.HSSI_ESTABLISHED,
                    path=path),
        ])
        cache: dict[str, RelayCircuitHop] = {}

        collect_onion_service_circuits(cast(Controller, cast(object, controller)), (PROFILE,), cache)
        collect_onion_service_circuits(cast(Controller, cast(object, controller)), (PROFILE,), cache)

        self.assertEqual(controller.network_status_calls, ['fingerprint1', 'fingerprint2'])
        self.assertEqual(set(cache), {'fingerprint1', 'fingerprint2'})


class TestContactCircuitCollection(unittest.TestCase):
    """Test exact outgoing SOCKS attribution and conservative incoming correlation."""

    def test_pairs_exact_client_and_correlated_service_routes(self) -> None:
        """Return one directional pair using SOCKS identity and authenticated inbound activity."""
        controller = FakeController([
            circuit('20', stem.CircPurpose.HS_CLIENT_REND,
                    stem.HiddenServiceState.HSCR_JOINED,
                    address=CONTACT, socks_username='profile-contact'),
            circuit('21', stem.CircPurpose.HS_SERVICE_REND,
                    stem.HiddenServiceState.HSSR_JOINED,
                    address=PROFILE, created=UTC_CREATED + timedelta(seconds=1)),
        ])
        incoming: dict[str, tuple[str, str]] = {}

        pairs = collect_contact_circuits(cast(Controller, cast(object, controller)),
                                         ((PROFILE.upper(), CONTACT.upper()),
                                          (PROFILE, CONTACT)),
                                         {'profile-contact': (PROFILE.upper(), CONTACT.upper())},
                                         incoming,
                                         ((PROFILE, CONTACT),))

        self.assertEqual(len(pairs), 1)
        self.assertEqual((pairs[0].profile_address, pairs[0].contact_address), (PROFILE, CONTACT))
        self.assertIsNotNone(pairs[0].outgoing)
        self.assertIsNotNone(pairs[0].incoming)
        self.assertEqual(cast(RelayOnionCircuit, pairs[0].outgoing).circuit_id, '20')
        self.assertEqual(cast(RelayOnionCircuit, pairs[0].incoming).circuit_id, '21')
        self.assertEqual(incoming, {'21': (PROFILE, CONTACT)})

    def test_prunes_stale_or_unknown_incoming_attributions(self) -> None:
        """Retain only active service IDs attributed to a currently known identity."""
        controller = FakeController([
            circuit('21', stem.CircPurpose.HS_SERVICE_REND,
                    stem.HiddenServiceState.HSSR_JOINED, address=PROFILE),
            circuit('22', stem.CircPurpose.HS_SERVICE_REND,
                    stem.HiddenServiceState.HSSR_JOINED, address=PROFILE),
        ])
        incoming = {'gone': (PROFILE, CONTACT),
                    '21': (OTHER_PROFILE, OTHER_CONTACT),
                    '22': (PROFILE, CONTACT)}

        collect_contact_circuits(cast(Controller, cast(object, controller)), ((PROFILE, CONTACT),), {}, incoming)

        self.assertEqual(incoming, {'22': (PROFILE, CONTACT)})

    def test_activity_ignores_unknown_identity_or_profile_without_joined_candidate(self) -> None:
        """Avoid attribution when the activity cannot match a known joined service route."""
        controller = FakeController([
            circuit('21', stem.CircPurpose.HS_SERVICE_REND, '', address=PROFILE),
        ])
        incoming: dict[str, tuple[str, str]] = {}

        pairs = collect_contact_circuits(cast(Controller, cast(object, controller)),
                                         ((PROFILE, CONTACT),),
                                         {},
                                         incoming,
                                         ((OTHER_PROFILE, OTHER_CONTACT), (PROFILE, CONTACT)))

        self.assertEqual(incoming, {})
        self.assertIsNone(pairs[0].incoming)

    def test_new_activity_replaces_older_attribution_but_never_steals_claimed_route(self) -> None:
        """Select a newer unclaimed circuit and preserve circuits owned by another contact."""
        old = circuit('21', stem.CircPurpose.HS_SERVICE_REND,
                      stem.HiddenServiceState.HSSR_JOINED,
                      address=PROFILE, created=UTC_CREATED)
        newer = circuit('22', stem.CircPurpose.HS_SERVICE_REND,
                        stem.HiddenServiceState.HSSR_JOINED,
                        address=PROFILE, created=UTC_CREATED + timedelta(seconds=1))
        claimed = circuit('23', stem.CircPurpose.HS_SERVICE_REND,
                          stem.HiddenServiceState.HSSR_JOINED,
                          address=PROFILE, created=UTC_CREATED + timedelta(seconds=2))
        incoming = {'21': (PROFILE, CONTACT), '23': (PROFILE, OTHER_CONTACT)}
        controller = FakeController([old, newer, claimed])

        pairs = collect_contact_circuits(cast(Controller, cast(object, controller)),
                                         ((PROFILE, CONTACT), (PROFILE, OTHER_CONTACT)),
                                         {}, incoming,
                                         ((PROFILE, CONTACT), (PROFILE, OTHER_CONTACT)))

        self.assertEqual(cast(RelayOnionCircuit, pairs[0].incoming).circuit_id, '22')
        self.assertEqual(cast(RelayOnionCircuit, pairs[1].incoming).circuit_id, '23')
        self.assertEqual(incoming, {'22': (PROFILE, CONTACT), '23': (PROFILE, OTHER_CONTACT)})

    def test_previous_attribution_wins_when_only_unclaimed_candidate_is_older(self) -> None:
        """Keep the stable prior route instead of moving backward to an older circuit."""
        previous = circuit('22', stem.CircPurpose.HS_SERVICE_REND,
                           stem.HiddenServiceState.HSSR_JOINED,
                           address=PROFILE, created=UTC_CREATED + timedelta(seconds=2))
        older = circuit('21', stem.CircPurpose.HS_SERVICE_REND,
                        stem.HiddenServiceState.HSSR_JOINED,
                        address=PROFILE, created=UTC_CREATED)
        incoming = {'22': (PROFILE, CONTACT)}

        pairs = collect_contact_circuits(cast(Controller, cast(object, FakeController([previous, older]))),
                                         ((PROFILE, CONTACT),), {}, incoming,
                                         ((PROFILE, CONTACT),))

        self.assertEqual(cast(RelayOnionCircuit, pairs[0].incoming).circuit_id, '22')
        self.assertEqual(incoming, {'22': (PROFILE, CONTACT)})

    def test_activity_never_steals_when_every_candidate_is_claimed_by_another_contact(self) -> None:
        """Leave the new activity unattributed when no service circuit is safely available."""
        claimed = circuit('23', stem.CircPurpose.HS_SERVICE_REND,
                          stem.HiddenServiceState.HSSR_JOINED,
                          address=PROFILE)
        incoming = {'23': (PROFILE, OTHER_CONTACT)}

        pairs = collect_contact_circuits(cast(Controller, cast(object, FakeController([claimed]))),
                                         ((PROFILE, CONTACT), (PROFILE, OTHER_CONTACT)),
                                         {}, incoming,
                                         ((PROFILE, CONTACT),))

        self.assertIsNone(pairs[0].incoming)
        self.assertEqual(cast(RelayOnionCircuit, pairs[1].incoming).circuit_id, '23')
        self.assertEqual(incoming, {'23': (PROFILE, OTHER_CONTACT)})

    def test_outgoing_filters_unattributed_unknown_mismatched_and_empty_path_circuits(self) -> None:
        """Project only exact known SOCKS identities whose destination agrees when supplied."""
        controller = FakeController([
            circuit('1', stem.CircPurpose.GENERAL),
            circuit('2', stem.CircPurpose.HS_CLIENT_REND, socks_username='missing', address=CONTACT),
            circuit('3', stem.CircPurpose.HS_CLIENT_REND, socks_username='unknown', address=CONTACT),
            circuit('4', stem.CircPurpose.HS_CLIENT_REND, socks_username='valid', address=OTHER_CONTACT),
            circuit('5', stem.CircPurpose.HS_CLIENT_REND, socks_username='valid', address=CONTACT, path=()),
            circuit('6', stem.CircPurpose.HS_CLIENT_REND, stem.HiddenServiceState.HSCR_JOINED,
                    socks_username='valid', address='', created=UTC_CREATED),
            circuit('7', stem.CircPurpose.HS_CLIENT_REND, '',
                    socks_username='valid', address=CONTACT, created=UTC_CREATED + timedelta(seconds=10)),
        ])
        socks = {'unknown': (OTHER_PROFILE, OTHER_CONTACT), 'valid': (PROFILE, CONTACT)}

        pair = collect_contact_circuits(cast(Controller, cast(object, controller)), ((PROFILE, CONTACT),), socks, {})[0]

        self.assertEqual(cast(RelayOnionCircuit, pair.outgoing).circuit_id, '6')

    def test_incoming_filters_missing_unknown_and_empty_path_attributions(self) -> None:
        """Ignore service circuits without a known exact identity or visible route."""
        controller = FakeController([
            circuit('1', stem.CircPurpose.HS_SERVICE_REND, address=PROFILE),
            circuit('2', stem.CircPurpose.HS_SERVICE_REND, address=PROFILE),
            circuit('3', stem.CircPurpose.HS_SERVICE_REND, address=PROFILE, path=()),
        ])
        incoming = {'2': (OTHER_PROFILE, OTHER_CONTACT), '3': (PROFILE, CONTACT)}

        pair = collect_contact_circuits(cast(Controller, cast(object, controller)), ((PROFILE, CONTACT),), {}, incoming)[0]

        self.assertIsNone(pair.incoming)

    def test_replacing_socks_identity_is_case_insensitive_and_preserves_other_contacts(self) -> None:
        """Remove every prior credential for one identity before adding its replacement."""
        identities = {'old-one': (PROFILE, CONTACT),
                      'old-two': (PROFILE.upper(), CONTACT.upper()),
                      'other': (OTHER_PROFILE, OTHER_CONTACT)}

        replace_socks_auth_identity(identities, 'new', PROFILE.upper(), CONTACT.upper())

        self.assertEqual(identities,
                         {'other': (OTHER_PROFILE, OTHER_CONTACT),
                          'new': (PROFILE.upper(), CONTACT.upper())})


class TestCircuitHelpers(unittest.TestCase):
    """Test Stem access, hostname and time conversion, ranking, and hop caching."""

    def test_built_circuits_filters_status_and_handles_controller_failures(self) -> None:
        """Return built circuits, tolerate ordinary controller errors, and raise SocketClosed."""
        built = circuit('1', stem.CircPurpose.GENERAL)
        failed = circuit('2', stem.CircPurpose.GENERAL, status=stem.CircStatus.FAILED)
        self.assertEqual(_built_circuits(cast(Controller, cast(object, FakeController([built, failed])))), (built,))
        for error in (AttributeError(), stem.ControllerError()):
            controller = mock.Mock()
            controller.get_circuits.side_effect = error
            self.assertEqual(_built_circuits(controller), ())
        controller = mock.Mock()
        controller.get_circuits.side_effect = stem.SocketClosed()
        with self.assertRaises(stem.SocketClosed):
            _built_circuits(controller)

    def test_display_requires_path_and_uses_utc_creation_time(self) -> None:
        """Reject empty routes and project naive timestamps as UTC."""
        controller = FakeController([])
        self.assertIsNone(_display_circuit(cast(Controller, cast(object, controller)),
                                           circuit('1', stem.CircPurpose.GENERAL, path=()),
                                           PROFILE,
                                           {}))
        naive = datetime(2026, 1, 1)
        display = _display_circuit(cast(Controller, cast(object, controller)),
                                   circuit('2', stem.CircPurpose.GENERAL, created=naive),
                                   PROFILE,
                                   {})
        self.assertIsNotNone(display)
        self.assertEqual(cast(RelayOnionCircuit, display).created_at, naive.replace(tzinfo=timezone.utc))

    def test_hostname_time_and_rank_helpers_handle_missing_and_invalid_values(self) -> None:
        """Check stable address text, UTC timestamps, and numeric tie breakers."""
        aware = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2)))
        raw = circuit('invalid', stem.CircPurpose.GENERAL, created=None)
        self.assertEqual(_onion_address_from_hostname('ABC.onion'), 'abc')
        self.assertEqual(_onion_address_from_hostname(None), '')
        self.assertEqual(_created_timestamp(None), 0.0)
        self.assertEqual(_created_timestamp(UTC_CREATED), UTC_CREATED.timestamp())
        self.assertIsNone(_created_at_utc('not a date'))
        self.assertEqual(_created_at_utc(aware), aware.astimezone(timezone.utc))
        self.assertEqual(_numeric_circuit_id('12'), 12)
        self.assertEqual(_numeric_circuit_id('invalid'), 0)
        self.assertEqual(_raw_circuit_rank(raw), (0.0, 0))

    def test_priority_helpers_cover_joined_established_and_fallback_states(self) -> None:
        """Rank active rendezvous above intro and incomplete routes."""
        self.assertEqual(_contact_circuit_priority(stem.CircPurpose.HS_CLIENT_REND,
                                                   stem.HiddenServiceState.HSCR_JOINED), 3)
        self.assertEqual(_contact_circuit_priority(stem.CircPurpose.HS_SERVICE_REND,
                                                   stem.HiddenServiceState.HSSR_JOINED), 3)
        self.assertEqual(_contact_circuit_priority(stem.CircPurpose.HS_CLIENT_REND, ''), 1)
        self.assertEqual(_circuit_priority(stem.CircPurpose.HS_SERVICE_REND,
                                           stem.HiddenServiceState.HSSR_JOINED), 4)
        self.assertEqual(_circuit_priority(stem.CircPurpose.HS_SERVICE_INTRO,
                                           stem.HiddenServiceState.HSSI_ESTABLISHED), 3)
        self.assertEqual(_circuit_priority(stem.CircPurpose.HS_SERVICE_REND, ''), 2)
        self.assertEqual(_circuit_priority(stem.CircPurpose.HS_SERVICE_INTRO, ''), 1)

    def test_relay_hop_uses_cache_descriptor_fallbacks_and_valid_country_code(self) -> None:
        """Resolve one descriptor once and use its nickname when the path omits it."""
        controller = FakeController([])
        cache: dict[str, RelayCircuitHop] = {}
        first = _relay_hop(cast(Controller, cast(object, controller)), 'fingerprint', '', cache)
        second = _relay_hop(cast(Controller, cast(object, controller)), 'fingerprint', 'ignored', cache)

        self.assertIs(first, second)
        self.assertEqual(first, RelayCircuitHop('fingerprint', 'Relay-fingerprint', '192.0.2.1', 'fi'))
        self.assertEqual(controller.network_status_calls, ['fingerprint'])

    def test_relay_hop_tolerates_missing_descriptor_and_control_errors(self) -> None:
        """Return bounded empty metadata for unavailable descriptor and country lookups."""
        for error in (AttributeError(), stem.ControllerError()):
            with self.subTest(error=type(error).__name__):
                controller = mock.Mock()
                controller.get_network_status.side_effect = error
                hop = _relay_hop(controller, 'fingerprint', 'PathName', {})
                self.assertEqual(hop, RelayCircuitHop('fingerprint', 'PathName', '', ''))

        for error in (AttributeError(), stem.ControllerError()):
            with self.subTest(info_error=type(error).__name__):
                controller = mock.Mock()
                controller.get_network_status.return_value = SimpleNamespace(nickname='Relay',
                                                                              address='192.0.2.1')
                controller.get_info.side_effect = error
                self.assertEqual(_relay_hop(controller, 'fingerprint', '', {}).country_code, '')

    def test_relay_hop_raises_socket_closed_from_descriptor_or_country_lookup(self) -> None:
        """Let callers reconnect when either control-port operation reports closure."""
        controller = mock.Mock()
        controller.get_network_status.side_effect = stem.SocketClosed()
        with self.assertRaises(stem.SocketClosed):
            _relay_hop(controller, 'fingerprint', '', {})

        controller = mock.Mock()
        controller.get_network_status.return_value = SimpleNamespace(nickname='Relay', address='192.0.2.1')
        controller.get_info.side_effect = stem.SocketClosed()
        with self.assertRaises(stem.SocketClosed):
            _relay_hop(controller, 'fingerprint', '', {})

    def test_relay_hop_rejects_unknown_placeholder_and_non_two_letter_country_codes(self) -> None:
        """Return only valid two-letter country codes."""
        for country in ('??', '--', 'FIN'):
            with self.subTest(country=country):
                controller = mock.Mock()
                controller.get_network_status.return_value = SimpleNamespace(nickname=None,
                                                                              address='192.0.2.1')
                controller.get_info.return_value = country
                hop = _relay_hop(controller, 'fingerprint', '', {})
                self.assertEqual((hop.nickname, hop.country_code), ('', ''))
