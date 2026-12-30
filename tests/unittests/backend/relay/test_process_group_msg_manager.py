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

from datetime import datetime, timezone
from unittest import mock

from src.backend.relay.entities import RelayGroupDeletion, RelayGroupSnapshotBegin, RelayGroupSnapshotComplete
from src.backend.relay.process_group_msg_manager import (
    cache_group_event,
    create_relay_group_cache,
    drain_existing_contact_updates,
    handle_group_management_message,
    handle_group_structure_claim,
    process_group_msg_manager,
    reconcile_group_setup_snapshot,
    replay_cached_group_structures,
    update_relay_group_caches,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.queues import RelayQueue
from src.common.statics import DatagramHeader, ProgramID, QueueSignal, SettingLimitsInt
from src.common.types_custom import BoolUnitTesting, BytesGroupMsgData
from src.database.db_relay_groups import RelayGroupStructures
from src.datagrams.rp_rx.group_notification import DatagramReceiverNotifyGroupJoin
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


NOW = datetime(2026, 9, 20, 12, tzinfo=timezone.utc)


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestGroupManagementMessages(unittest.TestCase):
    """Test validation, display text, cache mutation, and profile attribution."""

    def setUp(self) -> None:
        """Create typed group identities and synchronous output queues."""
        self.queues  = relay_queues()
        self.group   = GroupID(b'grp1')
        self.alice   = nick_to_contact_pub_key('Alice')
        self.bob     = nick_to_contact_pub_key('Bob')
        self.profile = nick_to_profile_pub_key('Work')

    def test_invite_and_join_log_sender_and_publish_exact_event(self) -> None:
        """Log the sender and retain membership and profile details in the group event."""
        data = BytesGroupMsgData(self.bob.onion_address.encode())
        for header in (DatagramHeader.GROUP_INVITE, DatagramHeader.GROUP_JOIN):
            with self.subTest(header=header), \
                 mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
                 mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
                handle_group_management_message(data, self.group, header, self.alice,
                                                self.queues, profile_pub_key=self.profile)
            log.assert_called_once_with(
                self.queues,
                f'Group management message from {self.alice.short_address}')
            event.assert_called_once_with(self.queues, self.profile.onion_address, header, self.group,
                                          self.alice.onion_address, [self.bob])

    def test_empty_invite_and_member_delta_messages_use_precise_logging_rules(self) -> None:
        """Log the sender for invites and joins and suppress empty add/remove notices."""
        cases = ((DatagramHeader.GROUP_INVITE,     True),
                 (DatagramHeader.GROUP_JOIN,       True),
                 (DatagramHeader.GROUP_ADD_MEMBER, False),
                 (DatagramHeader.GROUP_REM_MEMBER, False))
        for header, should_log in cases:
            with self.subTest(header=header), \
                 mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
                mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event'):
                handle_group_management_message(BytesGroupMsgData(b''), self.group, header, self.alice, self.queues,
                                                profile_pub_key=self.profile)
            if should_log:
                log.assert_called_once_with(self.queues, f'Group management message from {self.alice.short_address}')
            else:
                log.assert_not_called()

    def test_add_remove_and_exit_messages_update_cache_before_gui_publication(self) -> None:
        """Cache valid member deltas and log only the sender in the global log."""
        cache = mock.Mock()
        data  = BytesGroupMsgData(self.bob.onion_address.encode())
        cases = ((DatagramHeader.GROUP_ADD_MEMBER, (self.bob.onion_address,)),
                 (DatagramHeader.GROUP_REM_MEMBER, (self.bob.onion_address,)),
                 (DatagramHeader.GROUP_EXIT_GROUP, ()))
        for header, members in cases:
            with self.subTest(header=header), \
                 mock.patch('src.backend.relay.process_group_msg_manager.cache_group_event') as apply, \
                 mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
                 mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event'):
                payload = data if members else BytesGroupMsgData(b'')
                handle_group_management_message(payload, self.group, header, self.alice, self.queues, cache,
                                                profile_pub_key=self.profile)

            apply.assert_called_once_with(cache, self.queues, self.group.hr_value, self.alice.onion_address, header, members)

            log.assert_called_once_with(self.queues, f'Group management message from {self.alice.short_address}')

    def test_malformed_member_addresses_are_rejected_without_side_effects(self) -> None:
        """Reject malformed member encodings before cache, log, or GUI effects."""
        malformed = BytesGroupMsgData(b'!' * 56)
        with mock.patch('src.backend.relay.process_group_msg_manager.cache_group_event') as cache, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
            handle_group_management_message(malformed, self.group, DatagramHeader.GROUP_INVITE,
                                            self.alice, self.queues, mock.Mock(), profile_pub_key=self.profile)
        cache.assert_not_called()
        log.assert_not_called()
        event.assert_not_called()

    def test_invalid_member_list_sizes_are_rejected_without_side_effects(self) -> None:
        """Reject incomplete addresses and oversized member lists before publishing an invite."""
        address  = self.bob.onion_address.encode()
        too_many = SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX + 1
        cache    = mock.Mock(spec=RelayGroupStructures)

        for payload in (address[:-1], address * too_many):
            with self.subTest(payload_length=len(payload)):
                handle_group_management_message(BytesGroupMsgData(payload), self.group, DatagramHeader.GROUP_INVITE,
                                                self.alice, self.queues, cache, profile_pub_key=self.profile)

                cache.apply_event.assert_not_called()
                self.assertTrue(self.queues.relay_gui_log_messages.empty())
                self.assertTrue(self.queues.relay_gui_group_events.empty())
                self.assertTrue(self.queues.from_gmm_to_rxp_group_notifications.empty())

    def test_full_receiver_queue_keeps_pending_group_notification_and_logs_warning(self) -> None:
        """Retain the first join notification and log a warning when the next cannot be queued."""
        notifications: queue.Queue[DatagramReceiverNotifyGroupJoin] = queue.Queue(maxsize=1)
        with mock.patch.object(self.queues, 'from_gmm_to_rxp_group_notifications', notifications):
            for actor in (self.alice, self.bob):
                handle_group_management_message(BytesGroupMsgData(b''), self.group, DatagramHeader.GROUP_JOIN,
                                                actor, self.queues, profile_pub_key=self.profile, timestamp=NOW)

        self.assertEqual(notifications.get_nowait(),
                         DatagramReceiverNotifyGroupJoin(self.group, self.profile, self.alice, NOW))
        self.assertTrue(notifications.empty())

        logs = [self.queues.relay_gui_log_messages.get_nowait()[1] for _ in range(3)]
        self.assertEqual(logs, [f'Group management message from {self.alice.short_address}',
                                f'Group management message from {self.bob.short_address}',
                                'Warning: Receiver group notification queue is full.'])
        self.assertTrue(self.queues.relay_gui_log_messages.empty())

    def test_optional_queues_allow_message_format_validation_without_output(self) -> None:
        """Accept valid input when the caller requests no cache or GUI effects."""
        handle_group_management_message(BytesGroupMsgData(b''),                             self.group, DatagramHeader.GROUP_EXIT_GROUP, self.alice, profile_pub_key=self.profile)
        handle_group_management_message(BytesGroupMsgData(b''),                             self.group, DatagramHeader.GROUP_INVITE,     self.alice, profile_pub_key=self.profile)
        handle_group_management_message(BytesGroupMsgData(self.bob.onion_address.encode()), self.group, DatagramHeader.GROUP_ADD_MEMBER, self.alice, profile_pub_key=self.profile)

        with mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
            handle_group_management_message(BytesGroupMsgData(b''), self.group,
                                            DatagramHeader.GROUP_STRUCTURE,
                                            self.alice, self.queues, profile_pub_key=self.profile)
        log.assert_not_called()
        event.assert_called_once()

    def test_cache_failure_prevents_management_event_publication(self) -> None:
        """Keep an unpersisted membership change out of the GUI."""
        cache = mock.Mock()
        cache.apply_event.side_effect = OSError('disk')
        with mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
            handle_group_management_message(BytesGroupMsgData(b''), self.group, DatagramHeader.GROUP_EXIT_GROUP,
                                            self.alice, self.queues, cache, profile_pub_key=self.profile)

        cache.apply_event.assert_called_once_with(self.group.hr_value, self.alice.onion_address,
                                                  DatagramHeader.GROUP_EXIT_GROUP, ())
        log.assert_any_call(self.queues, f'Failed to update Relay group cache for group {self.group.hr_value}: disk')
        event.assert_not_called()


class TestGroupCacheHelpers(unittest.TestCase):
    """Test cache construction, replay, reconciliation, and validation failures."""

    def setUp(self) -> None:
        """Create typed identities and deterministic queues."""
        self.queues  = relay_queues()
        self.profile = nick_to_profile_pub_key('Work')
        self.alice   = nick_to_contact_pub_key('Alice')
        self.group   = GroupID(b'grp1')

    def test_replaces_profile_caches_and_replays_each_generation_once(self) -> None:
        """Replace the profile projection and replay each new cache once."""
        profile_cache = mock.Mock()
        self.queues.from_txp_to_gmm_profile_buffer_keys.put({self.profile: mock.sentinel.profile_key,
                                                             nick_to_profile_pub_key('Personal'): mock.sentinel.bad_key})
        with mock.patch('src.backend.relay.process_group_msg_manager.create_relay_group_cache', side_effect=(profile_cache, None)) as create, \
             mock.patch('src.backend.relay.process_group_msg_manager.replay_cached_group_structures') as replay:
            caches, replayed = update_relay_group_caches(self.queues, ProgramID.RP, {}, set())

        self.assertEqual(caches, {self.profile: profile_cache})
        self.assertEqual(replayed, {self.profile})
        self.assertEqual(create.call_count, 2)
        replay.assert_called_once_with(self.queues, profile_cache, self.profile)

        with mock.patch('src.backend.relay.process_group_msg_manager.replay_cached_group_structures') as replay:
            self.assertEqual(update_relay_group_caches(
                self.queues, ProgramID.RP, caches, replayed), (caches, replayed))
        replay.assert_not_called()

    def test_create_cache_returns_store_and_logs_initialization_failure(self) -> None:
        """Return a constructed store or log its exact initialization failure."""
        cache = mock.sentinel.cache
        with mock.patch('src.backend.relay.process_group_msg_manager.RelayGroupStructures',
                        return_value=cache) as cache_type:
            self.assertIs(create_relay_group_cache(
                self.queues, mock.sentinel.key, ProgramID.RP, self.profile), cache)
        cache_type.assert_called_once_with(mock.sentinel.key, ProgramID.RP,
                                           profile_pub_key=self.profile)

        with mock.patch('src.backend.relay.process_group_msg_manager.RelayGroupStructures',
                        side_effect=OSError('broken')), \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log:
            self.assertIsNone(create_relay_group_cache(
                self.queues, mock.sentinel.key, ProgramID.RP, self.profile))
        log.assert_called_once_with(self.queues, 'Failed to load Relay group cache: broken')

    def test_reconciles_removed_groups_and_isolates_missing_or_failed_profiles(self) -> None:
        """Publish exits only for removed groups while continuing after cache failures."""
        removed_cache = mock.Mock()
        removed_cache.reconcile_groups.return_value = ('gone',)

        failed_cache = mock.Mock()
        failed_cache.reconcile_groups.side_effect = OSError('locked')

        other   = nick_to_profile_pub_key('Personal')
        missing = nick_to_profile_pub_key('Unknown')

        with mock.patch('src.backend.relay.process_group_msg_manager.handle_group_structure_claim') as handle, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log:
            reconcile_group_setup_snapshot(
                self.queues,
                {self.profile: removed_cache, other : failed_cache                 },
                {self.profile: {'keep'},      other : set(),         missing: set()}, NOW)
        removed_cache.reconcile_groups.assert_called_once_with({'keep'})
        handle.assert_called_once_with('gone', '', (), self.queues,
                                       group_cache     = None,
                                       ts              = NOW,
                                       profile_pub_key = self.profile,
                                       header          = DatagramHeader.GROUP_EXIT_GROUP)
        log.assert_called_once_with(
            self.queues,
            f'Failed to reconcile Relay group cache for profile U:{other.onion_address[:5]}: locked')

    def test_replays_claims_with_one_timestamp_and_profile(self) -> None:
        """Replay every stored claim without writing it back into the same cache."""
        cache = mock.Mock()
        cache.iter_claims.return_value = [('grp1', '', (self.alice.onion_address,)),
                                          ('grp2'     , self.alice.onion_address, ())]
        with mock.patch('src.backend.relay.process_group_msg_manager.datetime') as clock, \
             mock.patch('src.backend.relay.process_group_msg_manager.handle_group_structure_claim') as handle:
            clock.now.return_value = NOW
            replay_cached_group_structures(self.queues, cache, self.profile)
        self.assertEqual(handle.call_args_list, [
            mock.call('grp1', '', (self.alice.onion_address,),   self.queues, group_cache=None, ts=NOW, profile_pub_key=self.profile),
            mock.call('grp2',      self.alice.onion_address, (), self.queues, group_cache=None, ts=NOW, profile_pub_key=self.profile),
        ])

    def test_structure_claim_validates_addresses_then_caches_and_publishes(self) -> None:
        """Convert valid addresses to domain objects before cache and GUI output."""
        cache = mock.Mock()
        with mock.patch('src.backend.relay.process_group_msg_manager.cache_group_event') as apply, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
            handle_group_structure_claim(self.group.hr_value, self.alice.onion_address,
                                         (self.alice.onion_address,), self.queues, cache,
                                         NOW, self.profile, DatagramHeader.GROUP_EXIT_GROUP)
        apply.assert_called_once_with(cache,
                                      self.queues,
                                      self.group.hr_value,
                                      self.alice.onion_address,
                                      DatagramHeader.GROUP_EXIT_GROUP,
                                      (self.alice.onion_address,))
        event.assert_called_once_with(self.queues,
                                      self.profile.onion_address,
                                      DatagramHeader.GROUP_EXIT_GROUP,
                                      self.group,
                                      self.alice.onion_address,
                                      [self.alice],
                                      NOW)

        with mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
            handle_group_structure_claim(self.group.hr_value, '', (), self.queues, None, NOW, self.profile)
        event.assert_called_once_with(self.queues, self.profile.onion_address,
                                      DatagramHeader.GROUP_STRUCTURE, self.group, '', [], NOW)

    def test_structure_claim_rejects_invalid_group_actor_and_member(self) -> None:
        """Reject each malformed identity before cache or GUI mutation."""
        cases = (
            ('bad',               '',    ()),
            (self.group.hr_value, 'bad', ()),
            (self.group.hr_value, '',    ('bad',))
        )
        for group_id, actor, members in cases:
            with self.subTest(group_id=group_id, actor=actor, members=members), \
                 mock.patch('src.backend.relay.process_group_msg_manager.cache_group_event') as cache, \
                 mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
                handle_group_structure_claim(group_id, actor, members, self.queues,
                                             mock.Mock(), NOW, self.profile)
            cache.assert_not_called()
            event.assert_not_called()

    def test_cache_failure_prevents_structure_claim_publication(self) -> None:
        """Suppress a valid structure claim when storing it fails."""
        cache = mock.Mock()
        cache.apply_event.side_effect = OSError('disk')
        with mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_group_event') as event:
            handle_group_structure_claim(self.group.hr_value, '', (), self.queues, cache, NOW, self.profile)

        cache.apply_event.assert_called_once_with(self.group.hr_value, '', DatagramHeader.GROUP_STRUCTURE, ())
        log.assert_called_once_with(
            self.queues, f'Failed to update Relay group cache for group {self.group.hr_value}: disk')
        event.assert_not_called()

    def test_cache_event_logs_store_failure_and_contact_updates_are_fully_drained(self) -> None:
        """Contain cache failures and consume every pending contact-management signal."""
        cache = mock.Mock()
        cache.apply_event.side_effect = OSError('disk')

        with mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log:
            cache_group_event(cache, self.queues, self.group.hr_value, '',
                              DatagramHeader.GROUP_STRUCTURE, ())

        log.assert_called_once_with(self.queues, f'Failed to update Relay group cache for group {self.group.hr_value}: disk')

        cache.apply_event.side_effect = None
        cache_group_event(cache, self.queues, self.group.hr_value, '', DatagramHeader.GROUP_STRUCTURE, ())
        self.queues.from_rec_to_gmm_group_mgmt.put((QueueSignal.RP_ADD_CONTACT_HEADER, self.alice))
        self.queues.from_rec_to_gmm_group_mgmt.put((QueueSignal.RP_REMOVE_CONTACT_HEADER, self.alice))

        drain_existing_contact_updates(self.queues)
        self.assertTrue(self.queues.from_rec_to_gmm_group_mgmt.empty())


class TestGroupMessageManagerProcess(unittest.TestCase):
    """Test accepted queue shapes, deferred profiles, snapshots, and idle control."""

    def setUp(self) -> None:
        """Create synchronous queues and typed identities."""
        self.queues  = relay_queues()
        self.profile = nick_to_profile_pub_key('Work')
        self.alice   = nick_to_contact_pub_key('Alice')
        self.group   = GroupID(b'grp1')

    def test_deletion_acknowledges_only_a_successful_cache_write(self) -> None:
        """Route deletion to its profile's cache and retain the tab on storage failure."""
        other       = nick_to_profile_pub_key('Other')
        cache       = mock.Mock(spec=RelayGroupStructures)
        other_cache = mock.Mock(spec=RelayGroupStructures)
        deletion    = RelayGroupDeletion(self.profile, self.group)
        caches      = {self.profile: cache, other: other_cache}
        self.queues.unit_test.put(BoolUnitTesting(True))

        for error in (OSError('read only'), None):
            cache.remove_group.side_effect = error
            self.queues.from_any_to_gmm_group_structures.put(deletion)
            with mock.patch('src.backend.relay.process_group_msg_manager.update_relay_group_caches',
                            return_value=(caches, set(caches))):
                process_group_msg_manager(self.queues, BoolUnitTesting(True))
            if error is not None:
                self.assertTrue(self.queues.relay_gui_group_events.empty())
                _timestamp, message = self.queues.relay_gui_log_messages.get_nowait()
                self.assertIn('read only', message)
            else:
                self.assertEqual(self.queues.relay_gui_group_events.get_nowait(), deletion)

        self.assertEqual(cache.remove_group.call_args_list, [mock.call(self.group.hr_value)] * 2)
        other_cache.remove_group.assert_not_called()
        self.assertTrue(self.queues.from_gmm_to_rxp_group_notifications.empty())

        with mock.patch('src.backend.relay.process_group_msg_manager.update_relay_group_caches',
                        return_value=({}, set())):
            self.queues.from_any_to_gmm_group_structures.put(deletion)
            process_group_msg_manager(self.queues, BoolUnitTesting(True))
        self.assertTrue(self.queues.relay_gui_group_events.empty())
        _timestamp, message = self.queues.relay_gui_log_messages.get_nowait()
        self.assertIn('cache unavailable', message)

    def test_processes_profile_scoped_structures_messages_and_snapshot(self) -> None:
        """Process profile events and reconcile a completed setup snapshot."""
        cache = mock.sentinel.cache
        self.queues.from_txp_to_gmm_profile_buffer_keys.put({self.profile: mock.sentinel.key})

        structures = self.queues.from_any_to_gmm_group_structures
        structures.put(RelayGroupSnapshotComplete(NOW))
        structures.put(RelayGroupSnapshotBegin(NOW, (self.profile,)))
        structures.put((NOW, self.profile, self.group.hr_value, '', (self.alice.onion_address,), DatagramHeader.GROUP_EXIT_GROUP))
        structures.put((NOW, self.profile, self.group.hr_value, '', (self.alice.onion_address,), DatagramHeader.GROUP_STRUCTURE))
        structures.put(RelayGroupSnapshotComplete(NOW))

        messages = self.queues.from_cli_to_gmm_group_mgmt_messages
        payload  = self.group.raw_bytes + b'data'
        messages.put((DatagramHeader.GROUP_EXIT_GROUP, payload, self.alice, self.profile, NOW))
        messages.put((DatagramHeader.GROUP_EXIT_GROUP, b'bad', self.alice, self.profile, NOW))
        self.queues.from_rec_to_gmm_group_mgmt.put((QueueSignal.RP_ADD_CONTACT_HEADER, self.alice))
        self.queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_group_msg_manager.update_relay_group_caches', return_value=({self.profile: cache}, {self.profile})), \
             mock.patch('src.backend.relay.process_group_msg_manager.handle_group_structure_claim') as structure, \
             mock.patch('src.backend.relay.process_group_msg_manager.handle_group_management_message') as message, \
             mock.patch('src.backend.relay.process_group_msg_manager.reconcile_group_setup_snapshot') as reconcile:
            process_group_msg_manager(self.queues, BoolUnitTesting(True))

        self.assertEqual(structure.call_count, 2)
        self.assertEqual(structure.call_args_list[0].args,
                         (self.group.hr_value, '', (self.alice.onion_address,),
                          self.queues, cache, NOW, self.profile, DatagramHeader.GROUP_EXIT_GROUP))

        reconcile.assert_called_once_with(self.queues, {self.profile: cache}, {self.profile: {self.group.hr_value}}, NOW)
        self.assertEqual(message.call_count, 1)
        self.assertIs(message.call_args_list[0].args[5], cache)
        self.assertTrue(self.queues.from_rec_to_gmm_group_mgmt.empty())

    def test_defers_unknown_profile_events_until_its_projection_arrives(self) -> None:
        """Retain early profile events and replay them after the owning key is loaded."""
        payload         = self.group.raw_bytes
        structure_event = (NOW, self.profile, self.group.hr_value, '', (), DatagramHeader.GROUP_STRUCTURE)
        message_event   = (DatagramHeader.GROUP_EXIT_GROUP, payload, self.alice, self.profile, NOW)

        self.queues.from_any_to_gmm_group_structures.put(structure_event)
        self.queues.from_cli_to_gmm_group_mgmt_messages.put(message_event)
        cache: RelayGroupStructures = mock.Mock(spec=RelayGroupStructures)
        calls = 0

        def update(queues   : RelayQueue,
                   _program : ProgramID,
                   caches   : dict[OnionPublicKeyProfile, RelayGroupStructures],
                   replayed : set[OnionPublicKeyProfile],
                   ) -> tuple[dict[OnionPublicKeyProfile, RelayGroupStructures], set[OnionPublicKeyProfile]]:
            """Expose a profile cache on the second polling iteration."""
            nonlocal calls
            calls += 1
            if calls == 2:
                queues.unit_test.put(BoolUnitTesting(True))
                return {self.profile: cache}, {self.profile}
            return caches, replayed

        def make_projection(_delay: float) -> None:
            """Publish the owning profile key after the deferred first iteration."""
            self.queues.from_txp_to_gmm_profile_buffer_keys.put({self.profile: mock.sentinel.key})

        with mock.patch('src.backend.relay.process_group_msg_manager.update_relay_group_caches', side_effect=update), \
             mock.patch('src.backend.relay.process_group_msg_manager.time.sleep',                side_effect=make_projection), \
             mock.patch('src.backend.relay.process_group_msg_manager.handle_group_structure_claim') as structure, \
             mock.patch('src.backend.relay.process_group_msg_manager.handle_group_management_message') as message:
            process_group_msg_manager(self.queues, BoolUnitTesting(True))
        structure.assert_called_once()
        message.assert_called_once()
        self.assertIs(structure.call_args.args[4], cache)
        self.assertIs(message.call_args.args[5], cache)

    def test_drops_unknown_profile_events_after_projection_is_established(self) -> None:
        """Reject structure and message events for profiles absent from a loaded projection."""
        self.queues.from_txp_to_gmm_profile_buffer_keys.put({})
        self.queues.from_any_to_gmm_group_structures   .put((NOW, self.profile, self.group.hr_value, '', (), DatagramHeader.GROUP_STRUCTURE))
        self.queues.from_cli_to_gmm_group_mgmt_messages.put(
            (DatagramHeader.GROUP_EXIT_GROUP, self.group.raw_bytes, self.alice, self.profile, NOW))
        self.queues.unit_test                          .put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_group_msg_manager.update_relay_group_caches', return_value=({}, set())), \
             mock.patch('src.backend.relay.process_group_msg_manager.queue_relay_gui_log') as log:
            process_group_msg_manager(self.queues, BoolUnitTesting(True))

        self.assertEqual(log.call_args_list, [
            mock.call(self.queues, f'Dropped group structure for unknown profile U:{self.profile.onion_address[:5]}.'),
            mock.call(self.queues, f'Dropped group event for unknown profile U:{self.profile.onion_address[:5]}.'),
        ])

    def test_idle_production_iteration_sleeps_and_continues_after_interrupt(self) -> None:
        """Sleep when idle, ignore a keyboard interrupt, and begin the next iteration."""
        with mock.patch('src.backend.relay.process_group_msg_manager.update_relay_group_caches', side_effect=lambda *_: ({}, set())), \
             mock.patch('src.backend.relay.process_group_msg_manager.time.sleep', side_effect=(KeyboardInterrupt, RuntimeError('stop'))) as sleep:
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_group_msg_manager(self.queues, BoolUnitTesting(False))
        self.assertEqual(sleep.call_count, 2)


if __name__ == '__main__':
    unittest.main()
