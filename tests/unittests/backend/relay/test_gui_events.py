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
from typing import cast
from unittest import mock

# noinspection PyProtectedMember
from src.backend.relay.gui_events import (
    _profile_log_prefix,
    ONION_SERVICE_LAUNCHING,
    ONION_SERVICE_RUNNING,
    onion_service_setup_status,
    ONION_SERVICES_LAUNCHING,
    ONION_SERVICES_RUNNING,
    public_key_rotation_accepted_instruction,
    queue_relay_gui_address,
    queue_relay_gui_confirmation_code_consumed,
    queue_relay_gui_contact_card,
    queue_relay_gui_contact_request,
    queue_relay_gui_contact_update,
    queue_relay_gui_deleted_public_key,
    queue_relay_gui_fingerprints,
    queue_relay_gui_group_event,
    queue_relay_gui_group_refresh_event,
    queue_relay_gui_log,
    queue_relay_gui_partial_tfc_address,
    queue_relay_gui_profile_status,
    queue_relay_gui_profiles,
    queue_relay_gui_public_key,
    queue_relay_gui_setup_completed,
    queue_relay_gui_status,
    queue_relay_gui_tor_status,
)
from src.common.entities.group_id import GroupID
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, FieldLength, QueueSignal
from tests.factories import nick_to_contact_pub_key
from tests.utils import group_name_to_group_id


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW             = datetime(2026, 1, 2, 3, 4, 5)
PROFILE_ACCOUNT = 'p' * FieldLength.ONION_ADDRESS
ALICE_ACCOUNT   = 'a' * FieldLength.ONION_ADDRESS
BOB_ACCOUNT     = 'b' * FieldLength.ONION_ADDRESS


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestRelayGUIFormatting(unittest.TestCase):
    """Test deterministic user-facing Relay status text."""

    def test_onion_service_status_handles_singular_plural_and_known_stages(self) -> None:
        """Render exact setup text for one or multiple Onion Services."""
        self.assertEqual(onion_service_setup_status(75, 1),  ONION_SERVICE_LAUNCHING)
        self.assertEqual(onion_service_setup_status(75, 2),  ONION_SERVICES_LAUNCHING)
        self.assertEqual(onion_service_setup_status(100, 1), ONION_SERVICE_RUNNING)
        self.assertEqual(onion_service_setup_status(100, 2), ONION_SERVICES_RUNNING)

    def test_onion_service_status_rejects_unknown_stage(self) -> None:
        """Reject percentages without an established GUI message."""
        with self.assertRaisesRegex(ValueError, 'Unsupported Onion Service setup percentage: 50'):
            onion_service_setup_status(50, 1)

    def test_profile_log_prefix_uses_only_the_short_account_address(self) -> None:
        """Use only the fixed short local-account discriminator in unified logs."""
        self.assertEqual(_profile_log_prefix(''), '')
        self.assertEqual(_profile_log_prefix(PROFILE_ACCOUNT),
                         f'for U:{PROFILE_ACCOUNT[:FieldLength.ONION_ADDRESS_TRUNC]} ')

    def test_rotation_acceptance_instruction_uses_truncated_contact_address(self) -> None:
        """Name the contact without exposing unrelated key material."""
        instruction = public_key_rotation_accepted_instruction(ALICE_ACCOUNT)

        self.assertTrue(instruction.startswith(f'{ALICE_ACCOUNT[:FieldLength.ONION_ADDRESS_TRUNC]} has accepted'))
        self.assertIn("when it's your turn to type it", instruction)


class TestRelayGUIEvents(unittest.TestCase):
    """Test exact GUI queue contracts with explicit profile fields."""

    def setUp(self) -> None:
        """Create fresh synchronous Relay queues."""
        self.queues = relay_queues()

    def test_log_uses_supplied_or_current_timestamp_and_string_conversion(self) -> None:
        """Queue log tuples with fixed test timestamps."""
        queue_relay_gui_log(self.queues, cast(str, cast(object, 123)), NOW)
        with mock.patch('src.backend.relay.gui_events.datetime') as dt:
            dt.now.return_value = NOW
            queue_relay_gui_log(self.queues, 'current')

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(), (NOW, '123'))
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(), (NOW, 'current'))

    def test_status_and_tor_status_share_timestamp_with_log(self) -> None:
        """Publish setting and Tor status through dedicated and unified channels."""
        queue_relay_gui_status(self.queues, 'setting', NOW)
        queue_relay_gui_tor_status(self.queues, 'tor', NOW)

        self.assertEqual(self.queues.relay_gui_status_messages.get_nowait(), (NOW, 'setting'))
        self.assertEqual(self.queues.relay_gui_tor_status.get_nowait(), (NOW, 'tor'))
        self.assertEqual([self.queues.relay_gui_log_messages.get_nowait() for _ in range(2)],
                         [(NOW, 'setting'), (NOW, 'tor')])

    def test_status_helpers_generate_current_timestamp_when_omitted(self) -> None:
        """Use one generated timestamp for each status event and its log copy."""
        with mock.patch('src.backend.relay.gui_events.datetime') as dt:
            dt.now.return_value = NOW
            queue_relay_gui_status(self.queues, 'setting')
            queue_relay_gui_tor_status(self.queues, 'tor')

        self.assertEqual(self.queues.relay_gui_status_messages.get_nowait()[0], NOW)
        self.assertEqual(self.queues.relay_gui_tor_status.get_nowait()[0], NOW)

    def test_address_and_profile_snapshots_convert_values_to_field_types(self) -> None:
        """Queue immutable Relay-safe account and profile projections."""
        queue_relay_gui_address(self.queues, ALICE_ACCOUNT, '7f')
        queue_relay_gui_profiles(self.queues,
                                 ((ALICE_ACCOUNT, '7f', True),
                                  (BOB_ACCOUNT,   '8a', False)))

        self.assertEqual(self.queues.relay_gui_address.get_nowait(), (ALICE_ACCOUNT, '7f'))
        self.assertEqual(self.queues.relay_gui_profiles.get_nowait(),
                         ((ALICE_ACCOUNT, '7f', True),
                          (BOB_ACCOUNT,   '8a', False)))

    def test_profile_status_uses_current_time_and_requires_its_queue(self) -> None:
        """Queue attributed profile status and reject an incomplete queue object."""
        with mock.patch('src.backend.relay.gui_events.datetime') as dt:
            dt.now.return_value = NOW
            queue_relay_gui_profile_status(self.queues, ALICE_ACCOUNT, True, 'online')

        self.assertEqual(self.queues.relay_gui_profile_statuses.get_nowait(),
                         (NOW, ALICE_ACCOUNT, True, 'online'))
        with self.assertRaises(AttributeError):
            queue_relay_gui_profile_status(cast(RelayQueue, cast(object, SimpleNamespace())),
                                           ALICE_ACCOUNT,
                                           False,
                                           'offline',
                                           NOW)

    def test_confirmation_and_completion_use_supplied_or_current_time(self) -> None:
        """Queue exact setup milestones for GUI state transitions."""
        queue_relay_gui_confirmation_code_consumed(self.queues, NOW)
        with mock.patch('src.backend.relay.gui_events.datetime') as dt:
            dt.now.return_value = NOW
            queue_relay_gui_setup_completed(self.queues)

        self.assertEqual(self.queues.relay_gui_confirmation_code_consumed.get_nowait(), NOW)
        self.assertEqual(self.queues.relay_gui_setup_completed.get_nowait(), NOW)

    def test_contact_request_emits_empty_and_named_profile_fields(self) -> None:
        """Retain explicit profile fields even for empty profile text."""
        queue_relay_gui_contact_request(self.queues, '', ALICE_ACCOUNT, NOW)
        queue_relay_gui_contact_request(self.queues, PROFILE_ACCOUNT, ALICE_ACCOUNT, NOW)

        self.assertEqual(self.queues.relay_gui_contact_requests.get_nowait(), (NOW, '', ALICE_ACCOUNT, ''))
        self.assertEqual(self.queues.relay_gui_contact_requests.get_nowait(),
                         (NOW, PROFILE_ACCOUNT, ALICE_ACCOUNT, ''))
        self.assertEqual([self.queues.relay_gui_log_messages.get_nowait()[1] for _ in range(2)],
                         [f'New contact request from {ALICE_ACCOUNT[:5]}',
                          f'New contact request for U:{PROFILE_ACCOUNT[:5]} from {ALICE_ACCOUNT[:5]}'])

    def test_contact_card_emits_empty_and_named_profile_fields(self) -> None:
        """Preserve sender/shared identities and explicit local-profile attribution."""
        queue_relay_gui_contact_card(self.queues, '', ALICE_ACCOUNT, BOB_ACCOUNT, NOW)
        queue_relay_gui_contact_card(self.queues, PROFILE_ACCOUNT, ALICE_ACCOUNT, BOB_ACCOUNT, NOW)

        self.assertEqual(self.queues.relay_gui_contact_requests.get_nowait(),
                         (NOW, '', ALICE_ACCOUNT, BOB_ACCOUNT))
        self.assertEqual(self.queues.relay_gui_contact_requests.get_nowait(),
                         (NOW, PROFILE_ACCOUNT, ALICE_ACCOUNT, BOB_ACCOUNT))
        self.assertEqual([self.queues.relay_gui_log_messages.get_nowait()[1] for _ in range(2)],
                         [f'{ALICE_ACCOUNT[:5]} shared contact {BOB_ACCOUNT[:5]}',
                          f'for U:{PROFILE_ACCOUNT[:5]} {ALICE_ACCOUNT[:5]} shared contact {BOB_ACCOUNT[:5]}'])

    def test_partial_address_events_always_include_profile_field(self) -> None:
        """Queue partial account input with an explicit profile field."""
        queue_relay_gui_partial_tfc_address(self.queues, '', 'address', NOW)
        queue_relay_gui_partial_tfc_address(self.queues, PROFILE_ACCOUNT, 'address', NOW)
        self.assertEqual(self.queues.relay_gui_partial_tfc_addresses.get_nowait(), (NOW, 'address', ''))
        self.assertEqual(self.queues.relay_gui_partial_tfc_addresses.get_nowait(),
                         (NOW, 'address', PROFILE_ACCOUNT))

    def test_public_key_and_deletion_events_include_scope_and_matching_logs(self) -> None:
        """Queue key material or deletion with role labels and profile attribution."""
        queue_relay_gui_public_key(self.queues, '', ALICE_ACCOUNT, 'key', NOW)
        queue_relay_gui_public_key(self.queues,
                                   PROFILE_ACCOUNT,
                                   ALICE_ACCOUNT,
                                   'key',
                                   NOW,
                                   'response public key',
                                   'instruction')

        queue_relay_gui_deleted_public_key(self.queues, '', ALICE_ACCOUNT, NOW)
        queue_relay_gui_deleted_public_key(self.queues,
                                           PROFILE_ACCOUNT,
                                           ALICE_ACCOUNT,
                                           NOW,
                                           'response public key')

        self.assertEqual(self.queues.relay_gui_public_keys.get_nowait(),
                         (NOW, ALICE_ACCOUNT, 'key', '', ''))
        self.assertEqual(self.queues.relay_gui_public_keys.get_nowait(),
                         (NOW, ALICE_ACCOUNT, 'key', 'instruction', PROFILE_ACCOUNT))
        self.assertEqual(self.queues.relay_gui_deleted_public_keys.get_nowait(), (NOW, ALICE_ACCOUNT, ''))
        self.assertEqual(self.queues.relay_gui_deleted_public_keys.get_nowait(),
                         (NOW, ALICE_ACCOUNT, PROFILE_ACCOUNT))

        self.assertEqual([self.queues.relay_gui_log_messages.get_nowait()[1] for _ in range(4)],
                         [f'Received public key from {ALICE_ACCOUNT[:5]}',
                          f'Received response public key for U:{PROFILE_ACCOUNT[:5]} from {ALICE_ACCOUNT[:5]}',
                          f'Deleted cached public key for contact {ALICE_ACCOUNT[:5]}',
                          f'Deleted cached response public key for U:{PROFILE_ACCOUNT[:5]} '
                          f'for contact {ALICE_ACCOUNT[:5]}'])

    def test_fingerprint_export_queues_bytes_and_matching_log(self) -> None:
        """Copy fingerprint values and timestamp into GUI output."""
        queue_relay_gui_fingerprints(self.queues, cast(bytes, cast(object, bytearray(b'user'))), cast(bytes, cast(object, bytearray(b'contact'))), NOW)

        self.assertEqual(self.queues.relay_gui_fingerprints.get_nowait(), (NOW, b'user', b'contact'))
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, 'Exported fingerprint pair'))

    def test_group_event_preserves_member_order_and_profile_fields(self) -> None:
        """Project typed group data without losing actor, order, or profile attribution."""
        group   = GroupID(group_name_to_group_id('Cypherpunks'))
        members = [nick_to_contact_pub_key('Alice'), nick_to_contact_pub_key('Bob')]

        queue_relay_gui_group_event(self.queues,
                                    '',
                                    DatagramHeader.GROUP_JOIN,
                                    group,
                                    ALICE_ACCOUNT,
                                    members,
                                    NOW)

        queue_relay_gui_group_event(self.queues,
                                    PROFILE_ACCOUNT,
                                    DatagramHeader.GROUP_JOIN,
                                    group,
                                    ALICE_ACCOUNT,
                                    members,
                                    NOW)

        member_addresses = tuple(member.onion_address for member in members)

        self.assertEqual(self.queues.relay_gui_group_events.get_nowait(),
                         (NOW, DatagramHeader.GROUP_JOIN, group.hr_value, ALICE_ACCOUNT, member_addresses, ''))
        self.assertEqual(self.queues.relay_gui_group_events.get_nowait(),
                         (NOW, DatagramHeader.GROUP_JOIN, group.hr_value, ALICE_ACCOUNT,
                          member_addresses, PROFILE_ACCOUNT))

    def test_group_refresh_and_contact_update_always_include_profile_fields(self) -> None:
        """Queue completion and graph updates with explicit local-profile attribution."""
        queue_relay_gui_group_refresh_event(self.queues, '', 'group', ALICE_ACCOUNT, NOW)
        queue_relay_gui_group_refresh_event(self.queues, PROFILE_ACCOUNT, 'group', ALICE_ACCOUNT, NOW)

        queue_relay_gui_contact_update(self.queues, '', QueueSignal.RP_ADD_CONTACT_HEADER, ALICE_ACCOUNT)
        queue_relay_gui_contact_update(self.queues,
                                       PROFILE_ACCOUNT,
                                       QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                       ALICE_ACCOUNT)

        self.assertEqual(self.queues.relay_gui_group_refresh_events.get_nowait(),
                         (NOW, 'group', ALICE_ACCOUNT, ''))
        self.assertEqual(self.queues.relay_gui_group_refresh_events.get_nowait(),
                         (NOW, 'group', ALICE_ACCOUNT, PROFILE_ACCOUNT))
        self.assertEqual(self.queues.relay_gui_contact_updates.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, ALICE_ACCOUNT, ''))
        self.assertEqual(self.queues.relay_gui_contact_updates.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, ALICE_ACCOUNT, PROFILE_ACCOUNT))
