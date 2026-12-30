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

from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.manage_relay_setup import PendingRelaySetup, RelaySetupBackend
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.group_id import GroupID
from src.common.entities.profile import Profile
from src.common.entities.profile_policy import ProfilePolicyDecision
from src.common.types_custom import BoolContactIsBlocked, BoolTrafficMasking
from src.database.db_groups import GroupList
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.change_setting import DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from tests.factories import create_contact


def profile(seed: int, name: str, *, online: bool = False) -> Profile:
    """Create a deterministic real profile."""
    return Profile(name, OnionServicePrivateKey(bytes([seed]) * 32), desired_online=online)


class Profiles:
    """In-memory persistence boundary retaining real profiles."""

    def __init__(self, *items: Profile, delivered: bool = False) -> None:
        self.items                  = items
        self.has_delivered_profiles = delivered
        self.stores                 = 0
        self.deliveries             = 0

    def __iter__(self):
        return iter(self.items)

    def get_profile(self, public_key: Any) -> Profile:
        """Resolve a real profile by public key."""
        return next(item for item in self.items if item.profile_pub_key == public_key)

    def store_profiles(self) -> None:
        """Record one persistence operation."""
        self.stores += 1

    def mark_snapshot_delivered(self) -> None:
        """Commit successful delivery state."""
        self.deliveries += 1
        self.has_delivered_profiles = True


class Backend(RelaySetupBackend):
    """Compose Relay setup with deterministic state and a gateway recorder."""

    settings      : Any
    gateway       : Any
    contact_list  : Any
    onion_service : Any

    def __init__(self, *, masking: bool = False, delivered: bool = False) -> None:
        work = profile(0x41, 'Work')
        self.settings = SimpleNamespace(traffic_masking        = BoolTrafficMasking(masking),
                                        allow_contact_requests = True,
                                        require_resends        = True,
                                        autoreplay_times       = 2)
        self.gateway      = Mock()
        self.contact_list = SimpleNamespace(get_list_of_contacts=lambda: [])

        self.group_list = cast(GroupList, cast(object, ()))
        self.onion_service = SimpleNamespace(profiles          = Profiles(work, delivered=delivered),
                                             confirmation_code = ConfirmationCode(b'7'),
                                             onion_addr_user   = work.onion_address,
                                             buffer_key        = BufferKey(b'B' * 32))
        self._pending_relay_setup = None
        self._relay_setup_accent_color = '#4f8cff'


class TestRelaySetupBackend(unittest.TestCase):
    """Test ordered setup projection, replay authorization, and confirmation."""

    def test_begin_and_resend_replace_pending_projection(self) -> None:
        """Return the account and replace a pending snapshot with each replay."""
        backend = Backend()
        first, second = Mock(), Mock()
        with patch.object(RelaySetupBackend, '_send_relay_setup_projection',
                          side_effect=[first, second]):
            self.assertEqual(backend.begin_relay_setup(), backend.onion_service.onion_addr_user)
            self.assertIs(backend._pending_relay_setup, first)  # noqa: SLF001
            backend.resend_relay_setup()
            self.assertIs(backend._pending_relay_setup, second)  # noqa: SLF001

    def test_resend_requires_started_setup(self) -> None:
        """Reject an ordinary replay when no pending setup exists."""
        with self.assertRaisesRegex(RuntimeError, 'has not been started'):
            Backend().resend_relay_setup()

    def test_masked_recovery_requires_explicit_consent(self) -> None:
        """Require deliberate consent for Relay-visible recovery during masking."""
        backend = Backend(masking=True, delivered=True)
        with patch.object(RelaySetupBackend, '_send_relay_setup_projection') as send:
            with self.assertRaisesRegex(RuntimeError, 'reveals active endpoint use'):
                backend.begin_relay_setup()
            with self.assertRaisesRegex(RuntimeError, 'reveals active endpoint use'):
                backend.resend_initial_relay_setup()
            self.assertEqual(backend.resend_initial_relay_setup(
                confirmed_traffic_masking_recovery=True), backend.onion_service.onion_addr_user)
            self.assertIs(backend._pending_relay_setup, send.return_value)  # noqa: SLF001
        Backend()._require_traffic_masking_recovery_consent(False)  # noqa: SLF001

    def test_completion_requires_authorized_matching_pending_code(self) -> None:
        """Authenticate the pending batch before gateway output or delivery commit."""
        backend = Backend(masking=True)
        with self.assertRaisesRegex(RuntimeError, 'was not authorized'):
            backend.complete_relay_setup('00')

        snapshot = Mock()
        code     = ConfirmationCode(b'7')
        backend._pending_relay_setup = PendingRelaySetup(snapshot, code)  # noqa: SLF001
        wrong = ConfirmationCode(b'8').hr_code.replace(' ', '')
        self.assertFalse(backend.complete_relay_setup(wrong))
        backend.gateway.write.assert_not_called()
        self.assertEqual(backend.onion_service.profiles.deliveries, 0)

        self.assertTrue(backend.complete_relay_setup(code.hr_code.replace(' ', '')))
        self.assertIsInstance(backend.gateway.write.call_args.args[0], DatagramRelaySetupConfirmation)
        self.assertEqual(backend.onion_service.profiles.deliveries, 1)
        self.assertIsNone(backend._pending_relay_setup)  # noqa: SLF001

    def test_projection_writes_runtime_accent_profiles_groups_and_marker_in_order(self) -> None:
        """Rebuild the complete ordered batch and bind its confirmation code."""
        backend   = Backend()
        group_one = SimpleNamespace(group_id=GroupID(b'GRP1'), profile_pub_key=profile(0x42, 'P').profile_pub_key,
                                    get_list_of_member_pub_keys=lambda: [])
        backend.group_list = cast(GroupList, cast(object, (group_one,)))
        snapshot = Mock()
        with patch('src.backend.transmitter.commands.management.manage_relay_setup.relay_profile_snapshot',
                   return_value=snapshot), \
                patch.object(RelaySetupBackend, '_synchronize_relay_login_states'):
            pending = backend._send_relay_setup_projection()  # noqa: SLF001

        writes = [call.args[0] for call in backend.gateway.write.call_args_list]
        self.assertEqual(len(writes), 6)
        self.assertIsInstance(writes[0], DatagramRelayBufferKey)
        self.assertEqual(writes[0].buffer_key, backend.onion_service.buffer_key)
        self.assertEqual(type(writes[1]).__name__, 'DatagramRelayRuntimeSettings')
        self.assertEqual(type(writes[2]).__name__, 'DatagramSetAccentColor')
        self.assertIs(writes[3], snapshot)
        self.assertEqual(type(writes[4]).__name__, 'DatagramRelayGroupStructure')
        self.assertEqual(type(writes[5]).__name__, 'DatagramRelaySetupComplete')
        self.assertIs(pending.profile_snapshot, snapshot)
        self.assertEqual(pending.confirmation_code, backend.onion_service.confirmation_code)

    def test_login_policy_persists_only_changed_profile_states(self) -> None:
        """Apply policy decisions and avoid a write when the persisted values already match."""
        backend        = Backend()
        stored_profile = backend.onion_service.profiles.items[0]
        decision       = ProfilePolicyDecision(stored_profile.profile_pub_key, True)
        timestamp      = datetime(2026, 7, 13, 12, tzinfo=timezone.utc)
        with patch('src.backend.transmitter.commands.management.manage_relay_setup.ProfileOnlinePolicy') as policy:
            policy.return_value.begin_session.return_value = (decision,)
            backend._synchronize_relay_login_states(timestamp)  # noqa: SLF001
            self.assertTrue(stored_profile.desired_online)
            self.assertEqual(backend.onion_service.profiles.stores, 1)
            backend._synchronize_relay_login_states(timestamp)  # noqa: SLF001
            self.assertEqual(backend.onion_service.profiles.stores, 1)

    def test_setup_and_replay_send_current_scoped_blocking_states_before_profile_snapshot(self) -> None:
        """Establish each contact's access restrictions before Relay starts its clients."""
        backend = Backend()
        work    = backend.onion_service.profiles.items[0]
        family  = profile(0x42, 'Family')
        backend.onion_service.profiles = Profiles(work, family)
        contacts = (create_contact(profile_pub_key=work.profile_pub_key),
                    create_contact(profile_pub_key=family.profile_pub_key))
        backend.contact_list = SimpleNamespace(get_list_of_contacts=lambda: list(contacts))
        snapshot = Mock()

        with patch('src.backend.transmitter.commands.management.manage_relay_setup.relay_profile_snapshot',
                   return_value=snapshot), \
                patch('src.backend.transmitter.commands.management.manage_relay_setup.SystemRandom') as random:
            random.return_value.shuffle.side_effect = list.reverse
            for replay in (False, True):
                with self.subTest(replay=replay):
                    contacts[0].is_blocked = BoolContactIsBlocked(not replay)
                    contacts[1].is_blocked = BoolContactIsBlocked(replay)
                    backend.gateway.reset_mock()
                    if replay:
                        backend.resend_relay_setup()
                    else:
                        self.assertEqual(backend.begin_relay_setup(), work.onion_address)

                    writes = [call.args[0] for call in backend.gateway.write.call_args_list]
                    self.assertEqual(len(writes), 7)
                    self.assertIsInstance(writes[0], DatagramRelayBufferKey)
                    self.assertEqual(writes[0].buffer_key, backend.onion_service.buffer_key)
                    self.assertIsInstance(writes[1], DatagramRelayRuntimeSettings)
                    self.assertIsInstance(writes[2], DatagramSetAccentColor)
                    for datagram, contact in zip(writes[3:5], reversed(contacts), strict=True):
                        self.assertIsInstance(datagram, DatagramBlockContact)
                        self.assertEqual((datagram.profile_pub_key, datagram.onion_pub_key, datagram.is_blocked),
                                         (contact.profile_pub_key, contact.onion_pub_key, contact.is_blocked))
                    self.assertIs(writes[5], snapshot)
                    self.assertIsInstance(writes[6], DatagramRelaySetupComplete)
                    pending = backend._pending_relay_setup  # noqa: SLF001
                    assert pending is not None
                    self.assertIs(pending.profile_snapshot, snapshot)
                    self.assertEqual(pending.confirmation_code, backend.onion_service.confirmation_code)


if __name__ == '__main__':
    unittest.main()
