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

from datetime import datetime, timezone
from typing import Optional as O, Protocol, TYPE_CHECKING

import stem

from src.backend.relay.entities import RelayCircuitHop, RelayContactCircuits, RelayOnionCircuit

if TYPE_CHECKING:
    from stem.control import Controller


SERVICE_CIRCUIT_PURPOSES = {
    stem.CircPurpose.HS_SERVICE_INTRO,
    stem.CircPurpose.HS_SERVICE_REND,
}
CONTACT_CIRCUIT_PURPOSES = {
    stem.CircPurpose.HS_CLIENT_REND,
    stem.CircPurpose.HS_SERVICE_REND,
}


class CircuitSnapshot(Protocol):
    """Stem circuit fields consumed by the relay circuit display."""

    id             : str
    status         : str
    path           : tuple[tuple[O[str], O[str]], ...]
    purpose        : O[str]
    hs_state       : O[str]
    rend_query     : O[str]
    created        : O[datetime]
    socks_username : O[str]


class RelayDescriptor(Protocol):
    """Stem relay descriptor fields consumed by the relay circuit display."""

    nickname : O[str]
    address  : O[str]


def collect_contact_circuits(controller            : 'Controller',
                             contact_identities    : tuple[    tuple[str, str], ...],
                             socks_auth_identities : dict[str, tuple[str, str]],
                             incoming_identities   : dict[str, tuple[str, str]],
                             inbound_activity      : tuple[    tuple[str, str], ...] = (),
                             relay_cache           : O[dict[str, RelayCircuitHop]]   = None,
                             ) -> tuple[RelayContactCircuits, ...]:
    """Return current client- and service-side routes for each profile contact.

    Client circuits are attributed exactly through an opaque per-client SOCKS
    username. Service circuits are provisionally attributed by correlating a
    locally authenticated URL-token request with the newest joined service
    circuit for that profile. ``incoming_identities`` is mutable by design so
    that this replaceable heuristic remains stable between polling snapshots.
    """
    circuits   = _built_circuits(controller)
    identities = tuple(dict.fromkeys((profile.casefold(), contact.casefold())
                                     for profile, contact in contact_identities))
    known_identities = set(identities)
    cache = relay_cache if relay_cache is not None else {}

    service_circuits = [
        circuit for circuit in circuits
        if circuit.purpose == stem.CircPurpose.HS_SERVICE_REND
        and _onion_address_from_hostname(circuit.rend_query) in {profile for profile, _contact in identities}
    ]
    active_service_ids = {str(circuit.id) for circuit in service_circuits}
    for circuit_id in tuple(incoming_identities):
        if circuit_id not in active_service_ids or incoming_identities[circuit_id] not in known_identities:
            incoming_identities.pop(circuit_id, None)

    for profile_address, contact_address in inbound_activity:
        identity = (profile_address.casefold(), contact_address.casefold())
        if identity not in known_identities:
            continue
        candidates = [
            circuit for circuit in service_circuits
            if _onion_address_from_hostname(circuit.rend_query) == identity[0]
            and str(circuit.hs_state or '') == stem.HiddenServiceState.HSSR_JOINED
        ]
        if not candidates:
            continue
        previously_attributed = [circuit for circuit in candidates if incoming_identities.get(str(circuit.id)) == identity]
        unclaimed             = [circuit for circuit in candidates if str(circuit.id) not in incoming_identities]
        previous              = (max(previously_attributed, key=_raw_circuit_rank) if previously_attributed else None)
        newer_unclaimed       = [circuit for circuit in unclaimed if previous is None or _raw_circuit_rank(circuit) > _raw_circuit_rank(previous)]
        if newer_unclaimed:
            selected = max(newer_unclaimed, key=_raw_circuit_rank)
        elif previous is not None:
            selected = previous
        else:
            # Never relabel another contact's live circuit merely because the
            # current ingress path cannot export an exact Tor circuit id.
            continue
        selected_id = str(selected.id)
        for circuit_id, attributed_identity in tuple(incoming_identities.items()):
            if attributed_identity == identity and circuit_id != selected_id:
                incoming_identities.pop(circuit_id, None)
        incoming_identities[selected_id] = identity

    selected_outgoing: dict[tuple[str, str], tuple[tuple[int, float, int], RelayOnionCircuit]] = {}
    selected_incoming: dict[tuple[str, str], tuple[tuple[int, float, int], RelayOnionCircuit]] = {}

    for circuit in circuits:
        purpose = circuit.purpose
        if purpose not in CONTACT_CIRCUIT_PURPOSES:
            continue

        circuit_id = str(circuit.id)
        if purpose == stem.CircPurpose.HS_CLIENT_REND:
            circuit_identity = socks_auth_identities.get(str(circuit.socks_username or ''))
            if circuit_identity is None:
                continue
            circuit_identity = (circuit_identity[0].casefold(), circuit_identity[1].casefold())
            if circuit_identity not in known_identities:
                continue
            destination = _onion_address_from_hostname(circuit.rend_query)
            if destination and destination != circuit_identity[1]:
                continue
            target = selected_outgoing
            onion_address = circuit_identity[1]
        else:
            circuit_identity = incoming_identities.get(circuit_id)
            if circuit_identity is None or circuit_identity not in known_identities:
                continue
            target = selected_incoming
            onion_address = circuit_identity[0]

        display = _display_circuit(controller, circuit, onion_address, cache)
        if display is None:
            continue
        rank = (_contact_circuit_priority(str(purpose), str(circuit.hs_state or '')),
                _created_timestamp(circuit.created),
                _numeric_circuit_id(circuit_id))
        previous_selection = target.get(circuit_identity)
        if previous_selection is None or rank > previous_selection[0]:
            target[circuit_identity] = (rank, display)

    contact_circuits: list[RelayContactCircuits] = []
    for profile, contact in identities:
        outgoing = selected_outgoing.get((profile, contact))
        incoming = selected_incoming.get((profile, contact))
        contact_circuits.append(RelayContactCircuits(profile,
                                                     contact,
                                                     outgoing[1] if outgoing is not None else None,
                                                     incoming[1] if incoming is not None else None))
    return tuple(contact_circuits)


def replace_socks_auth_identity(socks_auth_identities : dict[str, tuple[str, str]],
                                username              : str,
                                profile_address       : str,
                                contact_address       : str,
                                ) -> None:
    """Replace a contact's previous SOCKS isolation identity with its current one."""
    identity = (str(profile_address), str(contact_address))
    casefolded_identity = (identity[0].casefold(), identity[1].casefold())
    for old_username, old_identity in tuple(socks_auth_identities.items()):
        if (old_identity[0].casefold(), old_identity[1].casefold()) == casefolded_identity:
            socks_auth_identities.pop(old_username, None)
    socks_auth_identities[str(username)] = identity


def collect_onion_service_circuits(controller      : 'Controller',
                                   onion_addresses : tuple[str, ...],
                                   relay_cache     : O[dict[str, RelayCircuitHop]] = None,
                                   ) -> tuple[RelayOnionCircuit, ...]:
    """Return the best current local service circuit for each known address."""
    known_addresses = {address.removesuffix('.onion').casefold() for address in onion_addresses}
    if not known_addresses:
        return ()

    cache = relay_cache if relay_cache is not None else {}
    selected: dict[str, tuple[tuple[int, float, int], RelayOnionCircuit]] = {}
    for circuit in _built_circuits(controller):
        purpose = circuit.purpose
        if purpose not in SERVICE_CIRCUIT_PURPOSES:
            continue

        onion_address = _onion_address_from_hostname(circuit.rend_query)
        if onion_address not in known_addresses:
            continue

        purpose_text = str(purpose)
        display      = _display_circuit(controller, circuit, onion_address, cache)
        if display is None:
            continue
        rank = (_circuit_priority(purpose_text, str(circuit.hs_state or '')),
                _created_timestamp(circuit.created),
                _numeric_circuit_id(display.circuit_id))
        previous = selected.get(onion_address)
        if previous is None or rank > previous[0]:
            selected[onion_address] = (rank, display)

    ordered_addresses = tuple(address.removesuffix('.onion').casefold() for address in onion_addresses)
    return tuple(selected[address][1] for address in ordered_addresses if address in selected)


def _built_circuits(controller: 'Controller') -> tuple[CircuitSnapshot, ...]:
    """Read one failure-tolerant circuit-status snapshot from Stem."""
    try:
        circuits: tuple[CircuitSnapshot, ...] = tuple(controller.get_circuits())
        return tuple(circuit for circuit in circuits
                     if circuit.status == stem.CircStatus.BUILT)
    except AttributeError:
        return ()
    except stem.SocketClosed:
        raise
    except stem.ControllerError:
        return ()


def _display_circuit(controller    : 'Controller',
                     circuit       : CircuitSnapshot,
                     onion_address : str,
                     cache         : dict[str, RelayCircuitHop],
                     ) -> O[RelayOnionCircuit]:
    """Project every locally visible hop of one Tor circuit."""
    path = tuple(circuit.path or ())
    if not path:
        return None
    hops = tuple(_relay_hop(controller, str(fingerprint), str(nickname or ''), cache)
                 for fingerprint, nickname in path)
    return RelayOnionCircuit(onion_address,
                             str(circuit.id),
                             str(circuit.purpose or ''),
                             hops,
                             _created_at_utc(circuit.created))


def _onion_address_from_hostname(value: O[str]) -> str:
    """Convert Tor's hostname to a case-folded address without the .onion suffix."""
    return str(value or '').removesuffix('.onion').casefold()


def _raw_circuit_rank(circuit: CircuitSnapshot) -> tuple[float, int]:
    """Rank active circuits by creation time and numeric id."""
    return (_created_timestamp(circuit.created),
            _numeric_circuit_id(str(circuit.id)))


def _contact_circuit_priority(purpose: str, hs_state: str) -> int:
    """Prefer joined rendezvous circuits in both local directions."""
    if purpose == stem.CircPurpose.HS_CLIENT_REND and hs_state == stem.HiddenServiceState.HSCR_JOINED:
        return 3
    if purpose == stem.CircPurpose.HS_SERVICE_REND and hs_state == stem.HiddenServiceState.HSSR_JOINED:
        return 3
    return 1


def _circuit_priority(purpose: str, hs_state: str) -> int:
    """Prefer an active rendezvous route, then an established introduction route."""
    if purpose == stem.CircPurpose.HS_SERVICE_REND and hs_state == stem.HiddenServiceState.HSSR_JOINED:
        return 4
    if purpose == stem.CircPurpose.HS_SERVICE_INTRO and hs_state == stem.HiddenServiceState.HSSI_ESTABLISHED:
        return 3
    if purpose == stem.CircPurpose.HS_SERVICE_REND:
        return 2
    return 1


def _created_timestamp(created: object) -> float:
    """Return a sortable circuit creation timestamp."""
    if isinstance(created, datetime):
        return created.timestamp()
    return 0.0


def _created_at_utc(created: object) -> O[datetime]:
    """Convert Stem's circuit creation time to UTC for display."""
    if not isinstance(created, datetime):
        return None
    if created.tzinfo is None:
        return created.replace(tzinfo=timezone.utc)
    return created.astimezone(timezone.utc)


def _numeric_circuit_id(circuit_id: str) -> int:
    """Return a stable numeric tie breaker for ordinary Tor circuit ids."""
    try:
        return int(circuit_id)
    except ValueError:
        return 0


def _relay_hop(controller  : 'Controller',
               fingerprint : str,
               nickname    : str,
               cache       : dict[str, RelayCircuitHop],
               ) -> RelayCircuitHop:
    """Resolve locally cached relay metadata without performing network requests."""
    cached = cache.get(fingerprint)
    if cached is not None:
        return cached

    descriptor: O[RelayDescriptor] = None
    try:
        descriptor = controller.get_network_status(fingerprint, None)
    except AttributeError:
        pass
    except stem.SocketClosed:
        raise
    except stem.ControllerError:
        pass

    relay_nickname = nickname or (str(descriptor.nickname or '') if descriptor is not None else '')
    address = str(descriptor.address or '') if descriptor is not None else ''
    country_code = ''

    if address:
        try:
            country_code = str(controller.get_info(f'ip-to-country/{address}', '') or '').casefold()
        except AttributeError:
            pass
        except stem.SocketClosed:
            raise
        except stem.ControllerError:
            pass

    if country_code in ('??', '--') or len(country_code) != 2:
        country_code = ''

    hop = RelayCircuitHop(fingerprint  = fingerprint,
                          nickname     = relay_nickname,
                          address      = address,
                          country_code = country_code)
    cache[fingerprint] = hop
    return hop
