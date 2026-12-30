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

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

import stem

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.exceptions import ValidationError
from src.common.types_custom import IntPortNumberFlask

if TYPE_CHECKING:
    from stem.control import Controller
    from src.backend.relay.local_e2e_tor import LocalE2EController


class OnionServiceState(StrEnum):
    """Status of one user's Onion Service as observed by Relay."""
    OFFLINE       = 'offline'
    STARTING      = 'starting'
    BOOTSTRAPPING = 'bootstrapping'
    PUBLISHING    = 'publishing'
    ONLINE        = 'online'
    STOPPING      = 'stopping'
    FAILED        = 'failed'
    RECONNECTING  = 'reconnecting'


@dataclass(frozen=True, slots=True)
class OnionServiceSpec:
    """Relay-safe configuration needed to publish one profile Onion Service."""

    private_key : OnionServicePrivateKey
    target_port : IntPortNumberFlask

    def __post_init__(self) -> None:
        if not isinstance(self.target_port, int) or isinstance(self.target_port, bool):
            raise ValidationError('Onion Service target port must be an integer.')
        if not 1 <= self.target_port <= 65535:
            raise ValidationError('Onion Service target port must be between 1 and 65535.')

    @property
    def onion_address(self) -> str:
        """Return the stable public address derived from the private key."""
        return self.private_key.onion_addr


@dataclass(frozen=True, slots=True)
class OnionServiceStatus:
    """Current state and publication generation of one registered service."""
    onion_address : str
    target_port   : IntPortNumberFlask
    state         : OnionServiceState
    generation    : int


class MultiOnionServiceManager:
    """Publish independently controlled Onion Services through one Tor controller.

    The manager deliberately keys all Relay-visible state by the full user Onion
    address. Trusted profile names never enter this layer. A distinct loopback
    target port is required for every profile so the receiving server can attach
    the destination address before processing a request.
    """

    def __init__(self, controller: 'Controller | LocalE2EController') -> None:
        self._controller                                    = controller
        self._specs          : dict[str, OnionServiceSpec]  = {}
        self._states         : dict[str, OnionServiceState] = {}
        self._generations    : dict[str, int]               = {}
        self._service_ids    : dict[str, str]               = {}
        self._desired_online : set[str]                     = set()

    def register(self, spec: OnionServiceSpec) -> str:
        """Register an offline service and reserve its inbound target port."""
        onion_address = spec.onion_address
        if onion_address in self._specs:
            raise ValidationError(f'Onion Service U:{onion_address[:5]} is already registered.')

        for registered in self._specs.values():
            if registered.target_port == spec.target_port:
                raise ValidationError(f'Onion Service target port {spec.target_port} is already reserved.')

        self._specs[onion_address]       = spec
        self._states[onion_address]      = OnionServiceState.OFFLINE
        self._generations[onion_address] = 0
        return onion_address

    def unregister(self, onion_address: str) -> OnionServiceStatus:
        """Take a service offline and remove it from Relay's records."""
        self._require_registered(onion_address)
        final_status = self.take_offline(onion_address)
        self._specs.pop(onion_address)
        self._states.pop(onion_address)
        self._generations.pop(onion_address)
        return final_status

    def bring_online(self, onion_address: str) -> OnionServiceStatus:
        """Publish one registered service without disturbing any other service."""
        spec = self._require_registered(onion_address)
        if onion_address in self._service_ids:
            if self._states[onion_address] == OnionServiceState.ONLINE:
                return self.status(onion_address)
            self.take_offline(onion_address)
        self._desired_online.add(onion_address)

        self._states[onion_address] = OnionServiceState.PUBLISHING
        try:
            response = self._controller.create_ephemeral_hidden_service(ports             = {80: spec.target_port},
                                                                        key_type          = 'ED25519-V3',
                                                                        key_content       = spec.private_key.stem_compatible_expanded_private_key,
                                                                        await_publication = True)
            service_id = str(response.service_id)
            if service_id != onion_address:
                self._remove_service_id(service_id)
                raise ValidationError('Tor published an Onion Service that did not match its private key.')
        except Exception:
            self._states[onion_address] = OnionServiceState.FAILED
            raise

        self._service_ids[onion_address]  = service_id
        self._generations[onion_address] += 1
        self._states[onion_address]       = OnionServiceState.ONLINE
        return self.status(onion_address)

    def take_offline(self, onion_address: str) -> OnionServiceStatus:
        """Remove one service while leaving all other services untouched."""
        self._require_registered(onion_address)
        state_changed = (onion_address in self._desired_online
                         or onion_address in self._service_ids
                         or self._states[onion_address] != OnionServiceState.OFFLINE)
        self._desired_online.discard(onion_address)
        service_id = self._service_ids.get(onion_address)
        if service_id is not None:
            self._states[onion_address] = OnionServiceState.STOPPING
            try:
                self._remove_service_id(service_id)
            except stem.ControllerError:
                self._states[onion_address] = OnionServiceState.FAILED
                raise
            # Retain the ID on failure so retries cannot claim an unconfirmed removal.
            self._service_ids.pop(onion_address)
        if state_changed:
            self._generations[onion_address] += 1
        self._states[onion_address] = OnionServiceState.OFFLINE
        return self.status(onion_address)

    def reconnect(self, controller: 'Controller | LocalE2EController') -> tuple[OnionServiceStatus, ...]:
        """Replace a stale controller and republish all desired-online services."""
        desired = tuple(address for address in self._specs if address in self._desired_online)
        for onion_address in desired:
            self._states[onion_address] = OnionServiceState.RECONNECTING

        self._remove_all_active_services()
        self._controller = controller

        published: list[str] = []
        try:
            for onion_address in desired:
                self._states[onion_address] = OnionServiceState.PUBLISHING
                self.bring_online(onion_address)
                published.append(onion_address)
        except Exception:
            for onion_address in reversed(published):
                service_id = self._service_ids.pop(onion_address)
                self._remove_service_id(service_id)
                self._states[onion_address] = OnionServiceState.RECONNECTING
            raise

        return tuple(self.status(address) for address in desired)

    def prepare_reconnect(self) -> tuple[OnionServiceStatus, ...]:
        """Advance desired profiles before emitting the shared-controller offline observation."""
        desired = tuple(address for address in self._specs if address in self._desired_online)
        for onion_address in desired:
            self._generations[onion_address] += 1
            self._states[onion_address] = OnionServiceState.RECONNECTING
        return tuple(self.status(address) for address in desired)

    def shutdown(self) -> None:
        """Remove every active service and clear desired-online state."""
        self._desired_online.clear()
        self._remove_all_active_services()
        for onion_address in self._states:
            self._states[onion_address] = OnionServiceState.OFFLINE

    def status(self, onion_address: str) -> OnionServiceStatus:
        """Return the current state of a registered service."""
        spec = self._require_registered(onion_address)
        return OnionServiceStatus(onion_address,
                                  spec.target_port,
                                  self._states[onion_address],
                                  self._generations[onion_address])

    def statuses(self) -> tuple[OnionServiceStatus, ...]:
        """Return statuses in stable registration order."""
        return tuple(self.status(address) for address in self._specs)

    def _require_registered(self, onion_address: str) -> OnionServiceSpec:
        try:
            return self._specs[onion_address]
        except KeyError as exc:
            raise ValidationError(f'Unknown Onion Service U:{onion_address[:5]}.') from exc

    def _remove_all_active_services(self) -> None:
        for onion_address, service_id in tuple(self._service_ids.items()):
            self._remove_service_id(service_id)
            self._service_ids.pop(onion_address, None)

    def _remove_service_id(self, service_id: str) -> None:
        try:
            self._controller.remove_ephemeral_hidden_service(service_id)
        except stem.SocketClosed:
            pass
