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

import json
import os

from collections.abc import Iterator
from typing import TYPE_CHECKING, TypeAlias

from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, DBName, ProgramID, SettingLimitsInt
from src.common.utils.validators import validate_onion_addr
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey


RelayGroupMembers     : TypeAlias = tuple[str, ...]
RelayGroupActorClaims : TypeAlias = dict[str, RelayGroupMembers]


class RelayGroupStructures:
    """Store and query one profile's Relay-visible group membership claims.

    Each group contains one complete member-list claim from the local user and
    zero or more claims received from contacts. The empty actor string identifies
    the local claim. Group events replace, extend, reduce, or remove these claims
    before the updated state is written to a BufferKey-encrypted database.

    Local groups and remote-only groups each have a separate group-count budget,
    so contacts cannot consume capacity reserved for Source-authored groups.

    The database uses the current JSON layout only. Group IDs, actors, and members
    must match their stored formats. Reject records that would need to be
    skipped, coerced, de-duplicated, or otherwise repaired.
    """

    LOCAL_ACTOR = ''

    COMPLETE_CLAIM_HEADERS = (DatagramHeader.GROUP_STRUCTURE,
                              DatagramHeader.GROUP_INVITE,
                              DatagramHeader.GROUP_JOIN)

    SUPPORTED_EVENT_HEADERS = (*COMPLETE_CLAIM_HEADERS,
                               DatagramHeader.GROUP_ADD_MEMBER,
                               DatagramHeader.GROUP_REM_MEMBER,
                               DatagramHeader.GROUP_EXIT_GROUP)

    def __init__(self,
                 buffer_key      : 'BufferKey',
                 program_id      : ProgramID,
                 profile_pub_key : 'OnionPublicKeyProfile',
                 create          : bool = True,
                 ) -> None:
        """Load the profile's group claims or create an empty database."""
        group_structure_database = TFCBufferKeyDatabase(
            profile_buffer_database_name(DBName.RELAY_GROUPS, profile_pub_key),
            buffer_key,
            program_id)

        self.__database : TFCBufferKeyDatabase                 = group_structure_database
        self.__claims   : dict[GroupID, RelayGroupActorClaims] = {}

        if os.path.isfile(self.__database.path_to_db):
            self._load_group_structures()
        elif create:
            self.store_group_structures()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Group Membership Changes                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_event(self,
                    group_id : str,
                    actor    : str,
                    header   : DatagramHeader,
                    members  : RelayGroupMembers,
                    ) -> None:
        """Apply one complete or incremental membership event."""
        group_identity = self._parse_group_id(group_id)
        self._validate_actor(actor)
        self._validate_members(members)
        self._validate_event_header(header)

        if header in self.COMPLETE_CLAIM_HEADERS:
            self._set_membership_claim(group_identity, actor, members)
            return

        if header == DatagramHeader.GROUP_ADD_MEMBER:
            current_members = list(self._get_membership_claim(group_identity, actor))
            for member in members:
                if member not in current_members:
                    current_members.append(member)

            self._set_membership_claim(group_identity, actor, tuple(current_members))
            return

        if header == DatagramHeader.GROUP_REM_MEMBER:
            removed_members  = set(members)
            claimed_members  = self._get_membership_claim(group_identity, actor)
            retained_members = tuple(member for member in claimed_members if member not in removed_members)

            self._set_membership_claim(group_identity, actor, retained_members)
            return

        if actor == self.LOCAL_ACTOR:
            self._remove_group(group_identity)
        else:
            self._remove_membership_claim(group_identity, actor)

    def _set_membership_claim(self,
                              group_id : GroupID,
                              actor    : str,
                              members  : RelayGroupMembers,
                              ) -> None:
        """Replace one actor's validated membership claim and store it."""
        if len(members) > SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX:
            raise ValidationError('Relay group membership claim exceeded the member limit.')

        actor_claims = self.__claims.get(group_id, {})
        if actor == self.LOCAL_ACTOR and actor not in actor_claims:
            local_groups = sum(self.LOCAL_ACTOR in claims for claims in self.__claims.values())
            if local_groups >= SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX:
                raise ValidationError('Relay group cache exceeded the local group limit.')
        elif group_id not in self.__claims:
            remote_groups = sum(self.LOCAL_ACTOR not in claims for claims in self.__claims.values())
            if remote_groups >= SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX:
                raise ValidationError('Relay group cache exceeded the remote group limit.')

        if actor != self.LOCAL_ACTOR and actor not in actor_claims:
            remote_actors = len(actor_claims) - (self.LOCAL_ACTOR in actor_claims)
            if remote_actors >= SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX:
                raise ValidationError('Relay group exceeded the actor claim limit.')

        self.__claims.setdefault(group_id, {})[actor] = members
        self.store_group_structures()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Group Membership Deletion                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _remove_membership_claim(self,
                                 group_id : GroupID,
                                 actor    : str,
                                 ) -> None:
        """Remove one actor's membership claim when it exists."""
        actor_claims = self.__claims.get(group_id)
        if actor_claims is None or actor not in actor_claims:
            return

        del actor_claims[actor]
        if not actor_claims:
            del self.__claims[group_id]

        self.store_group_structures()

    def _remove_group(self, group_id: GroupID) -> None:
        """Remove every membership claim for a validated group ID."""
        claims = self.__claims.pop(group_id, None)
        if claims is None:
            return

        try:
            self.store_group_structures()
        except OSError:
            self.__claims[group_id] = claims
            raise

    def remove_group(self, group_id: str) -> None:
        """Remove every membership claim for a group."""
        self._remove_group(self._parse_group_id(group_id))

    def reconcile_groups(self, authoritative_group_ids: set[str]) -> tuple[str, ...]:
        """Remove local groups absent from setup while retaining remote invitations."""
        if not isinstance(authoritative_group_ids, set):
            raise ValidationError('Relay group snapshot IDs were not provided as a set.')

        authoritative_groups = {
            self._parse_group_id(group_id)
            for group_id in authoritative_group_ids
        }
        # Transmitter's snapshot cannot address for invitations only Relay received.
        local_groups = {group_id for group_id, claims in self.__claims.items() if self.LOCAL_ACTOR in claims}

        removed_groups = local_groups - authoritative_groups
        if not removed_groups:
            return ()

        for group_id in removed_groups:
            del self.__claims[group_id]
        self.store_group_structures()

        return tuple(group_id.hr_value
                     for group_id in sorted(removed_groups, key=lambda identity: identity.hr_value))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Group Membership Queries                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def get_claim(self,
                  group_id : str,
                  actor    : str,
                  ) -> tuple[str, ...]:
        """Return one actor's cached membership claim for a group."""
        group_identity = self._parse_group_id(group_id)
        self._validate_actor(actor)
        return self._get_membership_claim(group_identity, actor)

    def _get_membership_claim(self,
                              group_id : GroupID,
                              actor    : str,
                              ) -> RelayGroupMembers:
        """Return one validated membership claim or an empty tuple."""
        return self.__claims.get(group_id, {}).get(actor, ())

    def local_members(self, group_id: str) -> tuple[str, ...]:
        """Return the local user's cached member list for one group."""
        return self.get_claim(group_id, self.LOCAL_ACTOR)

    def requester_is_local_group_member(self,
                                        group_id  : str,
                                        requester : str,
                                        ) -> bool:
        """Return True when the requesting contact is in the local member list."""
        self._validate_actor(requester)
        if requester == self.LOCAL_ACTOR:
            return False
        return requester in self.local_members(group_id)

    def iter_claims(self) -> Iterator[tuple[str, str, RelayGroupMembers]]:
        """Iterate over cached claims as group ID, actor, member tuple."""
        group_ids = sorted(self.__claims, key=lambda identity: identity.hr_value)
        for group_id in group_ids:
            for actor in sorted(self.__claims[group_id]):
                yield group_id.hr_value, actor, self.__claims[group_id][actor]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Database Storage                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def store_group_structures(self) -> None:
        """Write the group membership claims to the encrypted database."""
        payload = {
            'groups': {
                group_id.hr_value: {
                    actor: list(members)
                    for actor, members in actor_claims.items()
                }
                for group_id, actor_claims in self.__claims.items()
            }
        }
        data = json.dumps(payload,
                          separators = (',', ':'),
                          sort_keys  = True).encode()
        self.__database.store_database(data)

    def _load_group_structures(self) -> None:
        """Load group membership claims from the encrypted database."""
        try:
            payload = json.loads(self.__database.load_database().decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError('Relay group database contained invalid JSON.') from exc

        if not isinstance(payload, dict) or set(payload) != {'groups'}:
            raise ValidationError('Relay group database had an invalid layout.')

        groups = payload['groups']
        if not isinstance(groups, dict):
            raise ValidationError('Relay group database had an invalid group collection.')
        if len(groups) > 2 * SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX:
            raise ValidationError('Relay group database exceeded the group limit.')

        loaded_claims: dict[GroupID, RelayGroupActorClaims] = {}

        local_groups  = 0
        remote_groups = 0
        for group_id_value, actor_claims in groups.items():
            if (not isinstance(group_id_value, str)
                    or not isinstance(actor_claims, dict)
                    or not actor_claims):
                raise ValidationError('Relay group database contained an invalid group record.')

            if self.LOCAL_ACTOR in actor_claims:
                local_groups += 1
            else:
                remote_groups += 1
            if max(local_groups, remote_groups) > SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX:
                raise ValidationError('Relay group database exceeded the local or remote group limit.')

            remote_actors = len(actor_claims) - (self.LOCAL_ACTOR in actor_claims)
            if remote_actors > SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX:
                raise ValidationError('Relay group database exceeded the actor claim limit.')

            group_id = self._parse_group_id(group_id_value)
            if group_id in loaded_claims:
                raise ValidationError('Relay group database contained a duplicate group ID.')

            loaded_actor_claims: RelayGroupActorClaims = {}
            for actor, member_values in actor_claims.items():
                if not isinstance(actor, str) or not isinstance(member_values, list):
                    raise ValidationError('Relay group database contained an invalid actor claim.')
                if not all(isinstance(member, str) for member in member_values):
                    raise ValidationError('Relay group database contained an invalid member address.')

                members = tuple(member_values)
                self._validate_actor(actor)
                self._validate_members(members)
                loaded_actor_claims[actor] = members

            loaded_claims[group_id] = loaded_actor_claims

        self.__claims = loaded_claims

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Group Structure Validation                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _parse_group_id(group_id: str) -> GroupID:
        """Parse a group ID in its printable form."""
        if not isinstance(group_id, str):
            raise ValidationError('Relay group ID was not a string.')

        try:
            group_identity = GroupID.from_string(group_id)
        except (ValueError, ValidationError) as exc:
            raise ValidationError('Relay group ID was invalid.') from exc

        if group_identity.hr_value != group_id:
            raise ValidationError('Relay group ID did not match its printable format.')

        return group_identity

    @classmethod
    def _validate_actor(cls, actor: str) -> None:
        """Validate an actor address or the local actor sentinel."""
        if not isinstance(actor, str):
            raise ValidationError('Relay group actor was not a string.')
        if actor == cls.LOCAL_ACTOR:
            return

        try:
            validate_onion_addr(actor)
        except (CheckInputError, ValidationError) as exc:
            raise ValidationError('Relay group actor address was invalid.') from exc

    @staticmethod
    def _validate_members(members: RelayGroupMembers) -> None:
        """Check that the tuple contains valid, unique group-member addresses."""
        if not isinstance(members, tuple):
            raise ValidationError('Relay group members were not provided as a tuple.')
        if len(members) > SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX:
            raise ValidationError('Relay group membership claim exceeded the member limit.')

        seen_members: set[str] = set()
        for member in members:
            if not isinstance(member, str):
                raise ValidationError('Relay group member address was not a string.')

            try:
                validate_onion_addr(member)
            except (CheckInputError, ValidationError) as exc:
                raise ValidationError('Relay group member address was invalid.') from exc

            if member in seen_members:
                raise ValidationError('Relay group membership claim contained a duplicate member.')

            seen_members.add(member)

    @classmethod
    def _validate_event_header(cls, header: DatagramHeader) -> None:
        """Validate a group event header accepted by the cache."""
        if not isinstance(header, DatagramHeader) or header not in cls.SUPPORTED_EVENT_HEADERS:
            raise ValidationError('Relay group event had an unsupported header.')
