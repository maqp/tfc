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

---

Maintain Relay-safe atomic profile setup state without trusted profile labels.
"""

from dataclasses import dataclass, field, replace
from typing import Callable, Optional as O

from src.common.crypto.algorithms.x448 import X448
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import ValidationError
from src.common.types_custom import IntPortNumberFlask
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord


@dataclass(frozen=True, slots=True)
class RelayProfileRuntimeRecord:
    """Validated Relay-only state for one local address."""

    setup       : RelayProfileSetupRecord
    target_port : IntPortNumberFlask

    blocked_contacts : frozenset[OnionPublicKeyContact] = frozenset()

    # Retain this key across snapshots and pause/resume; discard it with this runtime profile.
    url_token_private_key : X448PrivKey = field(default_factory=lambda: X448PrivKey(X448.generate_private_key()))

    @property
    def onion_address(self) -> str:
        """Return the local profile's Onion Service address."""
        return self.setup.onion_address

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the profile identity derived from the local Onion Service address."""
        return OnionPublicKeyProfile.from_onion_address(self.onion_address)

    @property
    def buffer_key(self) -> BufferKey:
        """Return the shared Relay storage key attached to this profile's runtime."""
        return self.setup.buffer_key

    @property
    def pending_contacts(self) -> frozenset[OnionPublicKeyContact]:
        """Return contacts awaiting completion of profile setup."""
        return frozenset(self.setup.pending_contacts)

    @property
    def existing_contacts(self) -> frozenset[OnionPublicKeyContact]:
        """Return contacts already present in the profile's setup state."""
        return frozenset(self.setup.existing_contacts)


class RelayProfileRegistry:
    """Atomically replace Relay profile/contact setup maps after full validation."""

    def __init__(self, port_allocator: Callable[[], IntPortNumberFlask]) -> None:
        """Create an empty profile registry using the supplied port allocator."""
        self._port_allocator = port_allocator
        self._records: dict[str, RelayProfileRuntimeRecord] = {}
        self.allow_contact_requests = False

    def __len__(self) -> int:
        """Return the number of profiles in the registry."""
        return len(self._records)

    def records(self) -> tuple[RelayProfileRuntimeRecord, ...]:
        """Return records in snapshot order."""
        return tuple(self._records.values())

    def get(self, onion_address: str) -> RelayProfileRuntimeRecord:
        """Return one Relay-safe profile by its full local address."""
        return self._records[onion_address]

    def get_by_profile_id(self, profile_pub_key: OnionPublicKeyProfile) -> RelayProfileRuntimeRecord:
        """Resolve one local public-key identity without trusted profile labels."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Relay profile lookup requires OnionPublicKeyProfile.')
        try:
            return self._records[profile_pub_key.onion_address]
        except KeyError as exc:
            raise ValidationError('Relay profile lookup referenced an unknown address.') from exc

    def add_contact(self,
                    profile_pub_key : OnionPublicKeyProfile,
                    contact         : OnionPublicKeyContact,
                    *,
                    pending         : bool,
                    ) -> None:
        """Track one live contact addition for later profile pause/resume."""
        record            = self.get_by_profile_id(profile_pub_key)
        pending_contacts  = set(record.setup.pending_contacts)
        existing_contacts = set(record.setup.existing_contacts)
        pending_contacts.discard(contact)
        existing_contacts.discard(contact)
        (pending_contacts if pending else existing_contacts).add(contact)
        self._records[record.onion_address] = replace(
            record,
            setup=replace(record.setup,
                          pending_contacts  = tuple(sorted(pending_contacts,  key=lambda item: item.public_bytes_raw)),
                          existing_contacts = tuple(sorted(existing_contacts, key=lambda item: item.public_bytes_raw))))

    def remove_contact(self, profile_pub_key: OnionPublicKeyProfile, contact: OnionPublicKeyContact) -> None:
        """Forget one live contact without changing any other profile."""
        record            = self.get_by_profile_id(profile_pub_key)
        pending_contacts  = tuple(item for item in record.setup.pending_contacts if item != contact)
        existing_contacts = tuple(item for item in record.setup.existing_contacts if item != contact)

        self._records[record.onion_address] = replace(
            record,
            blocked_contacts = record.blocked_contacts - {contact},
            setup            = replace(record.setup,
                                       pending_contacts  = pending_contacts,
                                       existing_contacts = existing_contacts))

    def set_contact_blocked(self,
                            profile_pub_key : OnionPublicKeyProfile,
                            contact         : OnionPublicKeyContact,
                            *,
                            blocked         : bool,
                            ) -> None:
        """Keep one contact's blocking state across profile pause and resume."""
        record = self.get_by_profile_id(profile_pub_key)
        if contact not in record.pending_contacts | record.existing_contacts:
            raise ValidationError('Contact blocking referenced an unknown contact.')

        blocked_contacts = (record.blocked_contacts | {contact} if blocked
                            else record.blocked_contacts - {contact})
        self._records[record.onion_address] = replace(record, blocked_contacts=blocked_contacts)

    def client_routes(self, *, pending: O[bool] = None) -> tuple[tuple[OnionPublicKeyProfile, OnionPublicKeyContact], ...]:
        """Return the explicit local-profile route for each Relay contact."""
        routes: list[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]] = []
        for record in self._records.values():
            contacts = (record.pending_contacts | record.existing_contacts if pending is None
                        else record.pending_contacts if pending
                        else record.existing_contacts)
            routes.extend((record.profile_pub_key, contact)
                          for contact in sorted(contacts, key=lambda item: item.public_bytes_raw))
        return tuple(routes)

    def apply_snapshot(self, snapshot: DatagramRelaySetupProfiles) -> None:
        """Build a complete replacement before mutating live registry maps."""
        if not isinstance(snapshot, DatagramRelaySetupProfiles):
            raise ValidationError('Relay profile registry received an invalid snapshot.')

        replacement    : dict[str, RelayProfileRuntimeRecord] = {}
        reserved_ports : set[IntPortNumberFlask]              = set()
        for setup in snapshot.profiles:
            previous    = self._records.get(setup.onion_address)
            target_port = (previous.target_port if previous is not None
                           else self._validated_port(self._port_allocator()))
            if target_port in reserved_ports:
                raise ValidationError('Relay profile registry allocated a duplicate target port.')
            reserved_ports.add(target_port)
            contacts = frozenset(setup.pending_contacts + setup.existing_contacts)
            blocked  = previous.blocked_contacts & contacts if previous is not None else frozenset()

            replacement[setup.onion_address] = (replace(previous, setup=setup, blocked_contacts=blocked)
                                                if previous is not None
                                                else RelayProfileRuntimeRecord(setup, target_port, blocked))

        self._records = replacement
        self.allow_contact_requests = bool(snapshot.allow_contact_requests)

    def restore_records(self,
                        records                : tuple[RelayProfileRuntimeRecord, ...],
                        allow_contact_requests : bool,
                        ) -> None:
        """Restore validated runtime records after failed activation, retaining ephemeral keys and ports."""
        self._records = {record.onion_address: record for record in records}
        self.allow_contact_requests = allow_contact_requests

    @staticmethod
    def _validated_port(port: object) -> IntPortNumberFlask:
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValidationError('Relay profile registry allocated an invalid target port.')
        return IntPortNumberFlask(port)
